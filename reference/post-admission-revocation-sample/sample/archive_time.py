"""Offline RFC 3161 evidence for the optional notice reader. No authority discovery."""
from __future__ import annotations

import base64
import calendar
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import cached_property, lru_cache
import hashlib
import os
from pathlib import Path
import re
import subprocess

from contract import OPENSSL, VerificationUnavailable, exact, integer, need, sha, unb64

US = 1_000_000
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_SECOND = 253402300799


class Missing(ValueError):
    """An identified piece of archive evidence is unavailable."""


class DifferentTarget(ValueError):
    """The decoded record covers other bytes or a different selected policy."""


class Unsupported(ValueError):
    """The sample cannot evaluate this cryptographic profile."""


def second(value):
    need(integer(value) <= MAX_SECOND, "timestamp outside the UTC calendar")
    return value


def utc(micros):
    return (EPOCH + timedelta(microseconds=micros)).isoformat().replace("+00:00", "Z")


def history(entries, as_of):
    need(isinstance(entries, list) and len(entries) <= 64, "invalid key history")
    last = -1
    visible = []
    for event in entries:
        exact(event, ("reason", "known_at", "effective_at"))
        known = second(event["known_at"])
        cutoff = event["effective_at"]
        need(known >= last and event["reason"] in ("retired", "compromised"), "invalid key disclosure")
        if cutoff is None:
            need(event["reason"] == "compromised", "retirement needs an effective date")
        elif event["reason"] == "compromised":
            need(second(cutoff) <= known, "future compromise onset")
        else:
            second(cutoff)
        last = known
        if known <= as_of:
            visible.append(event)
    return visible


def run(*args, check=True, cwd=None):
    if not OPENSSL:
        raise VerificationUnavailable("executable_missing")
    # A caller's openssl.cnf may name local OIDs or default to another trust store.
    env = {**os.environ, "LC_ALL": "C", "TZ": "UTC", "OPENSSL_CONF": os.devnull}
    try:
        # Anchor a relative tool path before changing directories. Preserve ".."
        # after symlinks so the child runs the same executable as the other checks.
        executable = str(Path(OPENSSL).absolute()) if cwd is not None else OPENSSL
        cp = subprocess.run([executable, *map(str, args)], cwd=cwd, capture_output=True, timeout=10, env=env)
    except subprocess.TimeoutExpired as exc:
        raise VerificationUnavailable("timeout") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise VerificationUnavailable("launch_failed") from exc
    # The same nonzero exit and diagnostic (even "Verification: FAILED")
    # can mean that the tool never opened its input. Only a completed check
    # can disqualify evidence independently of local availability.
    if cp.returncode < 0 or (check and cp.returncode):
        raise VerificationUnavailable("process_failed")
    return cp


def decoded_output(*args):
    """A successful decoder must supply the material its caller requested."""
    result = run(*args)
    if result.returncode or not result.stdout.strip():
        raise VerificationUnavailable("process_failed")
    return result.stdout


def command_options(command):
    result = run(command, "-help", check=False)
    options = set(re.findall(rb"(?<![\w-])-[A-Za-z][\w-]*", result.stdout + b"\n" + result.stderr))
    return result.returncode, options


def timestamp_verifier(check_crl=False):
    """Describe the local CLI before judging any of the auditor's evidence."""
    required = {
        "ts": "-reply -query -verify -config -text -in -token_out -queryfile -data -auth_level -CAfile -untrusted -attime",
        "verify": "-no-CApath -no-CAstore -auth_level -purpose -CAfile -attime",
        "cms": "-cmsout -print -verify -binary -inform -in -nointern -certfile -noverify -out",
        "x509": "-in -pubkey -noout",
        "pkey": "-pubin -in -outform",
    }
    version = None
    try:
        result = run("version", check=False)
        if result.returncode or not result.stdout.strip():
            raise VerificationUnavailable("version_unavailable")
        version = result.stdout.decode("ascii", errors="replace").splitlines()[0][:256]
        for command, options in required.items():
            code, advertised = command_options(command)
            missing = [opt for opt in options.split() if opt.encode() not in advertised]
            if missing:
                return {"status": "unavailable", "version": version, "reason": "required_options_missing",
                        "command": command, "missing_options": missing}
            if code:
                raise VerificationUnavailable("capability_probe_failed")
            if command == "verify":
                verify_crl = {b"-CRLfile", b"-crl_check"} <= advertised
    except VerificationUnavailable as exc:
        return {"status": "unavailable", "version": version, "reason": exc.code}
    report = {"status": "available", "version": version}
    if check_crl:
        try:
            code, options = command_options("crl")
            report["crl_options_available"] = verify_crl and code == 0 and {b"-in", b"-noout"} <= options
        except VerificationUnavailable:
            report["crl_options_available"] = False
    return report


def verify_result(*args, success, cwd=None):
    result = run(*args, cwd=cwd)
    if result.returncode or success not in (result.stdout + b"\n" + result.stderr).splitlines():
        raise VerificationUnavailable("process_failed")


def decoded_field(text, name):
    values = re.findall("^" + re.escape(name) + ": (.+)$", text, re.MULTILINE)
    if len(values) != 1:
        raise VerificationUnavailable("process_failed")
    return values[0]


def decoded_imprint(text, size):
    """Read a complete OpenSSL hex dump, never the printable column beside it."""
    marker = "Message data:\n"
    if text.count(marker) != 1:
        return None
    rows = text.split(marker)[1].splitlines()
    digest = bytearray()
    for line in rows:
        if not line.startswith(" "):
            break
        row = re.fullmatch(r" +([0-9a-fA-F]{4}) - ((?:[0-9a-fA-F]{2}[ -]){15}[0-9a-fA-F]{2})   .*", line)
        if not row or int(row[1], 16) != len(digest):
            return None
        digest.extend(bytes.fromhex(row[2].replace("-", " ")))
    return bytes(digest) if len(digest) == size else None


def check_binding(text, target, oid):
    """An independently decoded request or response can rule out this target."""
    algorithm = decoded_field(text, "Hash Algorithm")
    if algorithm not in ("sha256", "sha384", "sha512"):
        raise Unsupported("timestamp_imprint_unsupported")
    expected = hashlib.new(algorithm, target).digest()
    imprint = decoded_imprint(text, len(expected))
    # A different display format leaves the comparison to ts -verify.
    if imprint is not None and imprint != expected:
        raise DifferentTarget("timestamp covers different bytes")
    policy = decoded_field(text, "Policy OID")
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", policy) and policy != oid:
        raise DifferentTarget("timestamp policy mismatch")
    nonce = decoded_field(text, "Nonce")
    if nonce == "unspecified":
        raise Unsupported("timestamp_nonce_required")
    if not re.fullmatch(r"0x[0-9A-Fa-f]+", nonce):
        raise VerificationUnavailable("process_failed")
    return algorithm, int(nonce, 16)


def tst_info(text):
    # OpenSSL uses English month names in its C-locale text output. Parse without
    # changing the Python process locale. Keep fractional times as integers.
    m = re.fullmatch(r"([A-Z][a-z]{2}) +([0-9]{1,2}) ([0-9:]{8})(?:\.([0-9]+))? ([0-9]{4}) GMT",
                     decoded_field(text, "Time stamp"))
    if m is None:
        raise VerificationUnavailable("process_failed")
    if len(m[4] or "") > 6:
        raise Unsupported("timestamp_precision_unsupported")
    month = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split().index(m[1]) + 1
    hour, minute, sec = map(int, m[3].split(":"))
    dt = datetime(int(m[5]), month, int(m[2]), hour, minute, sec, tzinfo=timezone.utc)
    center = calendar.timegm(dt.utctimetuple()) * US + int((m[4] or "").ljust(6, "0"))
    accuracy = decoded_field(text, "Accuracy")
    if accuracy == "unspecified":
        return decoded_field(text, "Policy OID"), center, None
    number = r"(unspecified|0x[0-9A-Fa-f]+|[0-9]+)"
    parts = re.fullmatch(number + " seconds, " + number + " millis, " + number + " micros", accuracy)
    need(parts is not None and any(x != "unspecified" for x in parts.groups()), "unknown timestamp accuracy")
    seconds, millis, micros = [0 if x == "unspecified" else int(x, 16 if x.startswith("0x") else 10)
                               for x in parts.groups()]
    need(millis <= 999 and micros <= 999, "invalid timestamp accuracy")
    return decoded_field(text, "Policy OID"), center, seconds * US + millis * 1000 + micros


def cms_algorithms(description):
    # OpenSSL has decoded the ASN.1. Read the two algorithms of the single
    # SignerInfo, not the algorithms in an embedded certificate or message imprint.
    sections = re.split(rb"^    signerInfos:[ \t]*$", description, flags=re.MULTILINE)
    if len(sections) != 2:
        raise VerificationUnavailable("process_failed")
    signers = sections[1]
    if signers.strip() == b"<EMPTY>" or len(re.findall(rb"^        version: [0-9]+$", signers, re.MULTILINE)) > 1:
        raise Unsupported("timestamp_signer_count_unsupported")

    def oid(name):
        matches = re.findall(rb"^        " + name + rb":[ \t]*\n          algorithm: [^\n]+ \(([0-9.]+)\)$",
                             sections[1], re.MULTILINE)
        if len(matches) != 1:
            raise VerificationUnavailable("process_failed")
        return matches[0].decode("ascii")
    digest, signature = oid(b"digestAlgorithm"), oid(b"signatureAlgorithm")
    allowed = {
        "2.16.840.1.101.3.4.2.1": ("sha256", "1.2.840.10045.4.3.2", "1.2.840.113549.1.1.11"),
        "2.16.840.1.101.3.4.2.2": ("sha384", "1.2.840.10045.4.3.3", "1.2.840.113549.1.1.12"),
        "2.16.840.1.101.3.4.2.3": ("sha512", "1.2.840.10045.4.3.4", "1.2.840.113549.1.1.13"),
    }
    if digest not in allowed or signature not in (*allowed[digest][1:], "1.2.840.113549.1.1.1"):
        raise Unsupported("timestamp_signature_unsupported")
    return allowed[digest][0], signature


def check_signed_envelope(der):
    """A certificate or CRL encloses a body, signature algorithm and signature.

    Check just that framing for definite lengths. Leave other encodings and
    all validation of the contents to the selected decoder.
    """
    pos, end = 0, len(der)
    for field, tag in enumerate((0x30, 0x30, 0x30, 0x03)):
        need(pos + 2 <= end and der[pos] == tag, "invalid signed object")
        size = der[pos + 1]
        pos += 2
        if size == 0x80:
            return
        if size > 0x80:
            width = size & 0x7f
            need(pos + width <= end, "truncated signed object")
            size = int.from_bytes(der[pos:pos + width], "big")
            pos += width
        need(0 < size <= end - pos, "invalid signed object length")
        if field == 0:
            need(pos + size == end, "expected one signed object")
        else:
            pos += size
    need(pos == end, "unexpected signed object contents")


def write_pem(path, value, label):
    raw = unb64(value).strip()
    begin, end = (b"-----BEGIN " + label + b"-----", b"-----END " + label + b"-----")
    need(raw.startswith(begin) and raw.endswith(end) and raw.count(b"-----BEGIN ") == 1 and
         raw.count(b"-----END ") == 1, "expected one selected PEM object")
    body = b"".join(raw[len(begin):-len(end)].split())
    check_signed_envelope(base64.b64decode(body, validate=True))
    path.write_bytes(raw + b"\n")
    return path


def signer_identity(leaf):
    """Identify the pinned public key even if its policy or CRL cannot be used."""
    public = leaf.with_name("public")
    public.write_bytes(decoded_output("x509", "-in", leaf, "-pubkey", "-noout"))
    return sha(decoded_output("pkey", "-pubin", "-in", public, "-outform", "DER"))


class Authority:
    def __init__(self, value, as_of):
        # The auditor's time limits survive a failed certificate read.
        scope = {"require_crl", "oid", "control", "from", "until", "history"}
        need(isinstance(value, dict) and scope <= value.keys() <= scope | {"leaf", "root", "crl"},
             "invalid TSA selection")
        self.start, self.end = second(value["from"]), second(value["until"])
        need(self.start < self.end and isinstance(value["control"], str) and value["control"] and
             isinstance(value["oid"], str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", value["oid"]) and
             type(value["require_crl"]) is bool, "invalid TSA selection")
        self.history, self.control, self.oid = history(value["history"], as_of), value["control"], value["oid"]
        # An explicit null declines CRL evidence. Missing pin fields instead
        # fail load_pins and leave the selected time window unresolved.
        self.crl_excluded = value["require_crl"] and "crl" in value and value["crl"] is None
        self.validity = {}

    def load_pins(self, leaf, value):
        self.leaf = leaf
        self.root = write_pem(leaf.with_name("root"), value["root"], b"CERTIFICATE")
        self.crl = None if value["crl"] is None else write_pem(leaf.with_name("crl"), value["crl"], b"X509 CRL")

    def check_material(self):
        run("x509", "-in", self.root, "-noout")
        if self.crl is not None:
            run("crl", "-in", self.crl, "-noout")

    def valid_at(self, at):
        if self.crl_excluded:
            return False
        if at not in self.validity:
            args = ["verify", "-no-CApath", "-no-CAstore", "-auth_level", "2", "-purpose", "timestampsign", "-CAfile", self.root]
            if self.crl is not None:
                args += ["-CRLfile", self.crl, "-crl_check"]
            result = run(*args, "-attime", at, self.leaf, check=False)
            if result.returncode == 0 and result.stdout.strip() == os.fsencode(self.leaf) + b": OK":
                self.validity[at] = True
            elif result.returncode == 2 and re.search(rb"^error [0-9]+ at [0-9]+ depth lookup:", result.stderr, re.MULTILINE):
                self.validity[at] = False
            else:
                raise VerificationUnavailable("process_failed")
        return self.validity[at]


def interval_policy(authority, lower, upper, known_at, as_of):
    """Check the auditor's interval and disclosures without a certificate tool."""
    if lower > known_at * US:
        return "timestamp_after_recorded_receipt", None
    if lower < authority.start * US or upper >= authority.end * US or upper > as_of * US:
        return "outside_selected_interval", None
    cutoffs = []
    for event in authority.history:
        cutoff = event["effective_at"]
        if cutoff is None or upper >= cutoff * US:
            return "key_history_excludes_claimed_time", None
        if event["reason"] == "compromised":
            cutoffs.append(cutoff * US)
    return None, min(cutoffs, default=None)


@dataclass
class Stamp:
    id: str
    ancestors: tuple
    authority: Authority
    token: Path
    center: int
    error: int | None
    known_at: int
    digest: str
    signature_oid: str

    @cached_property
    def token_sha256(self):
        return sha(self.token.read_bytes())

    @property
    def lower(self):
        return self.center - self.error

    @property
    def upper(self):
        return self.center + self.error

    def clock_policy(self, as_of):
        a = self.authority
        if self.error is None:
            return "no_numeric_accuracy", None
        exclusion, cutoff = interval_policy(a, self.lower, self.upper, self.known_at, as_of)
        if exclusion:
            return exclusion, None
        lo, hi = self.lower // US, (self.upper + US - 1) // US
        try:
            if not a.valid_at(lo) or not a.valid_at(hi):
                return "signer_status_unestablished_at_issue", None
            if cutoff is not None or not a.valid_at(as_of):
                return "checkpoint_required", cutoff
        except VerificationUnavailable:
            return "verifier_unavailable", cutoff
        return "supported", None


def stamp_material(authority, target, query_bytes, response_bytes, work):
    """Rule out contradictions in the records before signature verification."""
    work.mkdir()
    query, response = work / "request", work / "response"
    response.write_bytes(response_bytes)
    subject = target.read_bytes()
    bindings = {}
    for mode, path in (("-reply", response), ("-query", query)):
        if mode == "-query":
            if query_bytes is None:
                raise Missing("object_missing")
            query.write_bytes(query_bytes)
        try:
            text = decoded_output("ts", mode, "-config", os.devnull, "-in", path, "-text").decode("ascii")
            bindings[mode] = check_binding(text, subject, authority.oid), text
        except DifferentTarget as exc:
            if mode == "-reply":
                raise
            # A misplaced request rules out the pair, not the signed response.
            raise ValueError("timestamp request mismatch") from exc
        except (UnicodeDecodeError, VerificationUnavailable):
            # The other record can still independently contradict the pair.
            continue
    if len(bindings) != 2:
        raise VerificationUnavailable("process_failed")
    response_binding, info = bindings["-reply"]
    need(response_binding == bindings["-query"][0], "timestamp request mismatch")
    try:
        oid, center, error = tst_info(info)
    except Unsupported:
        raise
    except (ValueError, OverflowError) as exc:
        raise VerificationUnavailable("process_failed") from exc
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", oid):
        raise VerificationUnavailable("process_failed")
    return center, error


def verify_stamp(item, authority, ancestors, target, work, timing):
    center, error = timing
    query, response, token = work / "request", work / "response", work / "token"
    token.write_bytes(decoded_output("ts", "-reply", "-in", response, "-token_out"))
    digest, signature = cms_algorithms(decoded_output("cms", "-cmsout", "-print", "-inform", "DER", "-in", token))
    # OpenSSL can split -untrusted on whitespace even in one argument. Pass the
    # fixed leaf filename from the private directory for this selected authority.
    leaf = authority.leaf
    opts = ["-auth_level", "2", "-in", response, "-CAfile", authority.root,
            "-untrusted", leaf.name, "-attime", center // US]
    for binding, source in (("-queryfile", query), ("-data", target)):
        verify_result("ts", "-verify", binding, source, *opts, cwd=leaf.parent, success=b"Verification: OK")
    verify_result("cms", "-verify", "-binary", "-inform", "DER", "-in", token, "-nointern", "-certfile",
                  leaf.name, "-noverify", "-out", os.devnull, cwd=leaf.parent, success=b"CMS Verification successful")
    return Stamp(item["id"], ancestors, authority, token, center, error, item["known_at"], digest, signature)


@dataclass(frozen=True)
class ClockWindow:
    """Limits on a possible ordering conflict. Only verified clocks can date bytes."""
    control: str
    ancestors: tuple
    earliest_upper: int
    latest_lower: int
    checkpoint_before: int | None = None

    @classmethod
    def pending(cls, authority, ancestors, known, as_of, *, same_response=None):
        # A second record for the same authenticated bytes cannot introduce
        # a different time. It still needs its own request and token path.
        if same_response is not None:
            if same_response.error is None:
                return None
            lower, upper = same_response.lower, same_response.upper
            excluded, cutoff = interval_policy(authority, lower, upper, known, as_of)
            return None if excluded else cls(authority.control, ancestors, upper, lower, cutoff)

        first = authority.start * US
        excluded, cutoff = interval_policy(authority, first, first, known, as_of)
        if excluded or authority.crl_excluded:
            return None
        # Receipt caps the lower endpoint, never the upper endpoint.
        last = min(known * US, as_of * US, authority.end * US - 1)
        for event in authority.history:
            last = min(last, event["effective_at"] * US - 1)
        return cls(authority.control, ancestors, first, last, cutoff)

    @classmethod
    def authenticated(cls, stamp):
        return cls(stamp.authority.control, stamp.ancestors, stamp.upper, stamp.lower)


def select_clocks(verified, as_of, pending, *, witness_only=None):
    """Select supported clocks and track what unfinished checks could change."""
    policy = {name: stamp.clock_policy(as_of) for name, stamp in verified.items()}
    candidates = {name: ClockWindow.authenticated(stamp) for name, stamp in verified.items()
                  if policy[name][0] in ("supported", "checkpoint_required", "verifier_unavailable")}

    def include_possible(additional):
        candidates.update(additional)
        for name, window in additional.items():
            policy[name] = "verifier_unavailable", window.checkpoint_before

    include_possible(pending)

    def resolve(disputed_controls):
        @lru_cache(maxsize=None)
        def clock_path(name, excluded_controls):
            # A tuple names verified support, () excludes the clock and None
            # means an unfinished check could supply the missing support.
            reason, cutoff = policy[name]
            if reason == "supported":
                return (name,)
            if reason == "verifier_unavailable" and cutoff is None:
                return None

            # Even a pending clock needs an independent path before any
            # known compromise. Check every alternative until one verifies.
            unavailable_controls = excluded_controls | {candidates[name].control}
            possible = False
            for later, clock in candidates.items():
                if name not in clock.ancestors or clock.control in unavailable_controls:
                    continue
                if cutoff is not None and clock.earliest_upper >= cutoff:
                    continue
                rest = clock_path(later, unavailable_controls)
                if rest == ():
                    continue
                if name not in verified or later not in verified:
                    possible = True
                    continue
                try:
                    if not verified[name].authority.valid_at((verified[later].upper + US - 1) // US):
                        continue
                except VerificationUnavailable:
                    possible = True
                    continue
                if rest and reason == "checkpoint_required":
                    return (name, *rest)
                possible = True
            return None if possible else ()

        paths, unresolved = {}, set()
        reasons = {name: policy[name][0] for name in verified if name not in candidates}
        for name, clock in candidates.items():
            if clock.control in disputed_controls:
                continue
            path = clock_path(name, disputed_controls)
            if path is None:
                unresolved.add(name)
                if name in verified:
                    reasons[name] = "verifier_unavailable"
            elif path:
                paths[name] = path
                reasons[name] = "supported" if len(path) == 1 else "supported_by_token_checkpoint"
            elif name in verified:
                reasons[name] = "no_eligible_independent_token_checkpoint"
        return paths, reasons, unresolved

    # An unverified descendant can put a clock in doubt but can never
    # establish a conflict. Compare intervals only for viable clocks.
    paths, reasons, unresolved = resolve(frozenset())
    windows = {name: window for name, window in candidates.items() if name in paths or name in unresolved}
    conflicts, disputed, uncertain = {}, set(), set()
    for name, child in windows.items():
        for ancestor in child.ancestors:
            parent = windows.get(ancestor)
            if parent is None or child.earliest_upper >= parent.latest_lower:
                continue
            if name in paths and ancestor in paths:
                conflicts.setdefault(name, []).append(ancestor)
                conflicts.setdefault(ancestor, []).append(name)
                disputed.update((parent.control, child.control))
            else:
                uncertain.update((parent.control, child.control))

    # Remove whole clock domains, including their checkpoint support. A
    # separate path may still establish the same deadline through token links.
    if disputed:
        for name in paths:
            if windows[name].control in disputed:
                reasons[name] = "inconsistent_timestamp_order" if name in conflicts else "disputed_clock_control"
        paths, remaining, unresolved = resolve(frozenset(disputed))
        reasons.update(remaining)

    # Remember any bound that may emerge on retry, including a verified
    # parent's upper endpoint if only its independent checkpoint is pending.
    if uncertain:
        stable, remaining, _ = resolve(frozenset(disputed | uncertain))
        for name in paths.keys() - stable.keys():
            unresolved.add(name)
            reasons[name] = "timestamp_order_unverified"
        for name in stable:
            reasons[name] = remaining[name]
        paths = stable
    # A rejected pair cannot supply or dispute a clock in this audit. Its
    # response can still raise a question about an earlier signing, directly
    # or through a checkpoint. Apply the same eligibility and cutoff rules.
    if witness_only:
        include_possible(witness_only)
        _, _, possible = resolve(frozenset(disputed))
        unresolved.update(possible)
    earliest = min((candidates[name].earliest_upper for name in unresolved), default=None)
    return paths, reasons, conflicts, earliest


@dataclass(frozen=True)
class TimestampEvidence:
    report: dict
    earliest_pending_upper: int | None

    def could_predate(self, witness_start):
        return self.earliest_pending_upper is not None and self.earliest_pending_upper < witness_start * US


def select_authorities(configs, verifier, as_of, work):
    """Keep key identity distinct from eligibility to verify a token."""
    authorities, keys, unidentified, failures = {}, {}, {}, {}
    for idx, (tsa, config) in enumerate(configs.items()):
        try:
            authorities[tsa] = Authority(config, as_of)
        except (ValueError, TypeError, KeyError):
            # Still inventory the leaf so a bad policy cannot hide an alias.
            failures[tsa] = "invalid_authority"
        try:
            directory = work / ("tsa" + str(idx))
            directory.mkdir()
            leaf = write_pem(directory / "leaf", config["leaf"], b"CERTIFICATE")
            if verifier["status"] == "available":
                try:
                    keys[tsa] = signer_identity(leaf)
                except VerificationUnavailable:
                    unidentified[tsa] = "verifier_unavailable"
            else:
                unidentified[tsa] = "verifier_unavailable"
            if tsa not in authorities:
                continue
            authority = authorities[tsa]
            authority.load_pins(leaf, config)
            if verifier["status"] != "available":
                failures[tsa] = "verifier_unavailable"
                continue
            if authority.crl is not None and not verifier["crl_options_available"]:
                raise VerificationUnavailable("crl_options_missing")
            authority.check_material()
            if tsa not in keys:
                failures[tsa] = "verifier_unavailable"
        except VerificationUnavailable:
            failures[tsa] = "verifier_unavailable"
        except (ValueError, TypeError, KeyError):
            failures[tsa] = "invalid_authority"
            if tsa not in keys:
                unidentified.setdefault(tsa, "invalid_authority")
    return authorities, keys, unidentified, failures


def single_timestamp_record(raw, limit):
    """Require one bounded DER SEQUENCE. OpenSSL checks the inner structure."""
    if not 2 <= len(raw) <= limit or raw[0] != 0x30:
        return False
    if raw[1] < 128:
        return len(raw) == 2 + raw[1]
    count = raw[1] & 127
    if not 1 <= count <= 3 or len(raw) < 2 + count or raw[2] == 0:
        return False
    size = int.from_bytes(raw[2:2 + count], "big")
    return size >= 128 and len(raw) == 2 + count + size


def timestamp_record(objects, digest):
    try:
        return objects(digest), None
    except Missing as exc:
        return None, str(exc)
    except (ValueError, TypeError, KeyError, OverflowError):
        return None, "timestamp_material_unverified"


def existence(raw, policy, objects, deadline, as_of, work, notice_keys):
    configs, stamps = policy["authorities"], policy["stamps"]
    need(isinstance(configs, dict) and len(configs) <= 16 and isinstance(stamps, list) and len(stamps) <= 32,
         "invalid timestamp inventory")
    # Verification runs from each authority's directory. Keep all evidence
    # paths anchored to the caller's directory even for a relative work path.
    work = work.absolute()
    subject = work / "notice"
    subject.write_bytes(raw)
    verifier = timestamp_verifier(any(isinstance(a, dict) and a.get("crl") is not None for a in configs.values()))
    authorities, keys, unidentified, failures = select_authorities(configs, verifier, as_of, work)
    key_ids = list(keys.values())
    verified, reasons, visible = {}, {}, {}
    links = {}
    for idx, item in enumerate(stamps):
        exact(item, ("id", "parent", "tsa", "query", "response", "known_at"))
        name, parent, tsa = item["id"], item["parent"], item["tsa"]
        need(isinstance(name, str) and 0 < len(name) <= 128 and name not in reasons and
             (parent is None or parent in reasons), "invalid parent or repeated timestamp ID")
        known = second(item["known_at"])
        reasons[name] = "not_yet_available"
        if known > as_of:
            continue
        visible[name] = item
        if tsa not in configs:
            reasons[name] = "authority_or_parent_unavailable"
            continue
        if tsa not in authorities:
            reasons[name] = "invalid_authority"
            continue
        # Two names for one key cannot give an incident two different histories.
        if tsa in keys and (key_ids.count(keys[tsa]) != 1 or "sha256:" + keys[tsa] in notice_keys):
            reasons[name] = "authority_key_not_distinct"
            continue
        if not isinstance(item["response"], str) or not re.fullmatch(r"[a-f0-9]{64}", item["response"]):
            reasons[name] = "timestamp_material_unverified"
            continue
        if parent is not None and parent not in links:
            # Offline the selected child has no independent verification result.
            reasons[name] = ("authority_or_parent_unavailable" if verifier["status"] == "available"
                             else "verifier_unavailable")
            continue

        # Only a complete path can authenticate a clock. Keep the ancestry
        # of a rejected pair separately in case its response still matters
        # to the signing witness, including through a later renewal.
        ancestors, rejected = ((), False) if parent is None else links[parent]
        authority = authorities[tsa]
        response, error = timestamp_record(objects, item["response"])
        if response is None or not single_timestamp_record(response, 262144):
            reasons[name] = error or "timestamp_material_unverified"
            links[name] = ((*ancestors, name), True)
            continue
        query, query_error = timestamp_record(objects, item["query"])
        if query is not None and not single_timestamp_record(query, 8192):
            query, query_error = None, "timestamp_material_unverified"
        rejected = rejected or query_error is not None or failures.get(tsa) == "invalid_authority"
        try:
            if verifier["status"] != "available":
                reasons[name] = failures.get(tsa, "verifier_unavailable")
            elif parent is not None and parent not in verified:
                reasons[name] = "authority_or_parent_unavailable"
            else:
                target = subject if parent is None else verified[parent].token
                directory = work / ("stamp" + str(idx))
                timing = stamp_material(authority, target, query, response, directory)
                if tsa in failures:
                    reasons[name] = failures[tsa]
                elif unidentified:
                    reasons[name] = "authority_key_uniqueness_unestablished"
                else:
                    verified[name] = verify_stamp(item, authority, ancestors, target, directory, timing)
                    links[name] = ((*ancestors, name), False)
                    continue
        except DifferentTarget:
            reasons[name] = "timestamp_material_unverified"
            continue
        except Unsupported as exc:
            reasons[name] = str(exc)
        except VerificationUnavailable:
            reasons[name] = "verifier_unavailable"
        except (Missing, ValueError, TypeError, KeyError, OverflowError):
            reasons[name] = "timestamp_material_unverified"
            rejected = True
        if query_error:
            reasons[name] = query_error
        links[name] = ((*ancestors, name), rejected)

    # Resolve repeated responses after reading the entire inventory. The
    # order of sibling records must not change the possible signing times.
    # Renewal targets are the authenticated parent token bytes, independent
    # of the local record name. Never infer a target through an unverified parent.
    def identity(item):
        parent = item["parent"]
        if parent is not None and parent not in verified:
            return None
        target = None if parent is None else verified[parent].token_sha256
        return item["tsa"], target, item["response"]

    authenticated = {identity(visible[name]): stamp for name, stamp in verified.items()}
    pending, witness_only = {}, {}
    for name, (path, rejected) in links.items():
        if name in verified:
            continue
        item = visible[name]
        window = ClockWindow.pending(authorities[item["tsa"]], path[:-1], item["known_at"], as_of,
                                     same_response=authenticated.get(identity(item)))
        if window is not None:
            windows = witness_only if rejected else pending
            windows[name] = window

    paths, clocks, conflicts, earliest = select_clocks(verified, as_of, pending, witness_only=witness_only)
    result = clock_report(verified, visible, reasons, deadline, paths, clocks, conflicts)
    result["verifier"] = verifier
    if unidentified and verifier["status"] == "available":
        result["unidentified_authorities"] = unidentified
    return TimestampEvidence(result, earliest)


def clock_report(verified, visible, material_reasons, deadline, paths, clock_reasons, conflicts):
    """Report what the authenticated token links and selected clocks establish."""
    reasons = {**material_reasons, **clock_reasons}
    best = min((verified[n] for n in paths), key=lambda s: (s.upper, s.id), default=None)
    last = verified[paths[best.id][-1]] if best else None
    details = []
    for name, v in visible.items():
        item = {"id": name, "authority": v["tsa"], "known_at": v["known_at"], "response_sha256": v["response"],
                "basis": reasons[name]}
        if name in conflicts:
            item["conflicts_with"] = sorted(conflicts[name])
        if name in verified:
            stamp = verified[name]
            item.update(control=stamp.authority.control, signed_time=utc(stamp.center), accuracy_microseconds=stamp.error,
                        token_sha256=stamp.token_sha256, key_history=stamp.authority.history,
                        signer_digest=stamp.digest, signature_oid=stamp.signature_oid)
        details.append(item)
    return {"by_deadline": "established" if best and best.upper <= deadline * US else "unproven",
            "earliest_supported_upper": utc(best.upper) if best else None,
            "path": [*last.ancestors, last.id] if last else [],
            "relied_on_clocks": list(paths[best.id]) if best else [],
            "stamps": details}

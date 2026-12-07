"""Offline RFC 3161 evidence for the optional notice reader. No authority discovery."""
from __future__ import annotations

import calendar
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache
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


def run(*args, check=True):
    if not OPENSSL:
        raise VerificationUnavailable("executable_missing")
    # A caller's openssl.cnf may name local OIDs or default to another trust store.
    env = {**os.environ, "LC_ALL": "C", "TZ": "UTC", "OPENSSL_CONF": os.devnull}
    try:
        cp = subprocess.run([OPENSSL, *map(str, args)], capture_output=True, timeout=10, env=env)
    except subprocess.TimeoutExpired as exc:
        raise VerificationUnavailable("timeout") from exc
    except OSError as exc:
        raise VerificationUnavailable("launch_failed") from exc
    if cp.returncode < 0:
        raise VerificationUnavailable("process_failed")
    if check:
        need(cp.returncode == 0, "timestamp verification failed")
    return cp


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


def verify_result(*args, success, failure):
    result = run(*args, check=False)
    lines = (result.stdout + b"\n" + result.stderr).splitlines()
    if result.returncode == 0 and success in lines:
        return
    if result.returncode != 0 and failure in lines:
        raise ValueError("timestamp verification failed")
    raise VerificationUnavailable("process_failed")


def tst_info(text):
    def field(name):
        values = re.findall("^" + name + ": (.+)$", text, re.MULTILINE)
        need(len(values) == 1, "unreadable timestamp field")
        return values[0]
    if field("Hash Algorithm") not in ("sha256", "sha384", "sha512"):
        raise Unsupported("timestamp_imprint_unsupported")
    need(re.fullmatch(r"0x[0-9A-Fa-f]+", field("Nonce")), "timestamp nonce missing")
    # OpenSSL uses English month names in its C-locale text output. Parse without
    # changing the Python process locale. Keep fractional times as integers.
    m = re.fullmatch(r"([A-Z][a-z]{2}) +([0-9]{1,2}) ([0-9:]{8})(?:\.([0-9]{1,6}))? ([0-9]{4}) GMT",
                     field("Time stamp"))
    need(m is not None, "unsupported timestamp precision")
    month = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split().index(m[1]) + 1
    hour, minute, sec = map(int, m[3].split(":"))
    dt = datetime(int(m[5]), month, int(m[2]), hour, minute, sec, tzinfo=timezone.utc)
    center = calendar.timegm(dt.utctimetuple()) * US + int((m[4] or "").ljust(6, "0"))
    accuracy = field("Accuracy")
    if accuracy == "unspecified":
        return field("Policy OID"), center, None
    number = r"(unspecified|0x[0-9A-Fa-f]+|[0-9]+)"
    parts = re.fullmatch(number + " seconds, " + number + " millis, " + number + " micros", accuracy)
    need(parts is not None and any(x != "unspecified" for x in parts.groups()), "unknown timestamp accuracy")
    seconds, millis, micros = [0 if x == "unspecified" else int(x, 16 if x.startswith("0x") else 10)
                               for x in parts.groups()]
    need(millis <= 999 and micros <= 999, "invalid timestamp accuracy")
    return field("Policy OID"), center, seconds * US + millis * 1000 + micros


def cms_algorithms(description):
    # OpenSSL has decoded the ASN.1. Read the two algorithms of the single
    # SignerInfo, not the algorithms in an embedded certificate or message imprint.
    sections = re.split(rb"^    signerInfos:[ \t]*$", description, flags=re.MULTILINE)
    need(len(sections) == 2, "unreadable CMS signer set")
    def oid(name):
        matches = re.findall(rb"^        " + name + rb":[ \t]*\n          algorithm: [^\n]+ \(([0-9.]+)\)$",
                             sections[1], re.MULTILINE)
        need(len(matches) == 1, "expected a single CMS signer algorithm")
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


def write_pem(path, value, label):
    raw = unb64(value).strip()
    begin, end = (b"-----BEGIN " + label + b"-----", b"-----END " + label + b"-----")
    need(raw.startswith(begin) and raw.endswith(end) and raw.count(b"-----BEGIN ") == 1 and
         raw.count(b"-----END ") == 1, "expected one selected PEM object")
    path.write_bytes(raw + b"\n")
    return path


def signer_identity(value, directory):
    """Identify the pinned public key even if its policy or CRL cannot be used."""
    directory.mkdir()
    leaf = write_pem(directory / "leaf", value["leaf"], b"CERTIFICATE")
    public = directory / "public"
    public.write_bytes(run("x509", "-in", leaf, "-pubkey", "-noout").stdout)
    der = run("pkey", "-pubin", "-in", public, "-outform", "DER").stdout
    if not der:
        raise VerificationUnavailable("process_failed")
    return leaf, sha(der)


class Authority:
    def __init__(self, value, leaf, as_of):
        exact(value, ("leaf", "root", "crl", "require_crl", "oid", "control", "from", "until", "history"))
        self.start, self.end = second(value["from"]), second(value["until"])
        need(self.start < self.end and isinstance(value["control"], str) and value["control"] and
             isinstance(value["oid"], str) and re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", value["oid"]) and
             type(value["require_crl"]) is bool, "invalid TSA selection")
        self.history, self.control, self.oid = history(value["history"], as_of), value["control"], value["oid"]
        self.leaf = leaf
        self.root = write_pem(leaf.with_name("root"), value["root"], b"CERTIFICATE")
        self.crl = None if value["crl"] is None else write_pem(leaf.with_name("crl"), value["crl"], b"X509 CRL")
        self.require_crl, self.validity = value["require_crl"], {}
        run("x509", "-in", self.root, "-noout")
        if self.crl is not None:
            run("crl", "-in", self.crl, "-noout")

    def valid_at(self, at):
        if self.require_crl and self.crl is None:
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
        lower = self.lower
        if lower > self.known_at * US:
            return "timestamp_after_recorded_receipt", None
        lo, hi = lower // US, (self.upper + US - 1) // US
        if lower < a.start * US or self.upper >= a.end * US or self.upper > as_of * US:
            return "outside_selected_interval", None
        if not a.valid_at(lo) or not a.valid_at(hi):
            return "signer_status_unestablished_at_issue", None
        cutoffs = []
        for event in a.history:
            cutoff = event["effective_at"]
            if cutoff is None or self.upper >= cutoff * US:
                return "key_history_excludes_claimed_time", None
            if event["reason"] == "compromised":
                cutoffs.append(cutoff * US)
        if cutoffs or not a.valid_at(as_of):
            return "checkpoint_required", min(cutoffs, default=None)
        return "supported", None


def verify_stamp(item, authority, ancestors, target, query_bytes, response_bytes, work):
    need(len(query_bytes) <= 8192 and len(response_bytes) <= 262144, "timestamp record too large")
    work.mkdir()
    query, response, token = work / "request", work / "response", work / "token"
    query.write_bytes(query_bytes)
    response.write_bytes(response_bytes)
    info = run("ts", "-reply", "-config", os.devnull, "-in", response, "-text").stdout.decode("ascii")
    oid, center, error = tst_info(info)
    need(oid == authority.oid, "timestamp policy mismatch")
    request_info = run("ts", "-query", "-config", os.devnull, "-in", query, "-text").stdout
    need(re.search(rb"^Nonce: 0x[0-9A-Fa-f]+$", request_info, re.MULTILINE), "request nonce missing")
    opts = ["-auth_level", "2", "-in", response, "-CAfile", authority.root, "-untrusted", authority.leaf, "-attime", center // US]
    for binding, source in (("-queryfile", query), ("-data", target)):
        verify_result("ts", "-verify", binding, source, *opts, success=b"Verification: OK", failure=b"Verification: FAILED")
    token.write_bytes(run("ts", "-reply", "-in", response, "-token_out").stdout)
    digest, signature = cms_algorithms(run("cms", "-cmsout", "-print", "-inform", "DER", "-in", token).stdout)
    verify_result("cms", "-verify", "-binary", "-inform", "DER", "-in", token, "-nointern", "-certfile",
                  authority.leaf, "-noverify", "-out", os.devnull,
                  success=b"CMS Verification successful", failure=b"CMS Verification failure")
    return Stamp(item["id"], ancestors, authority, token, center, error, item["known_at"], digest, signature)


def select_clocks(verified, as_of):
    """Select time bounds separately from the verified links between token bytes."""
    clocks = {}
    for name, stamp in verified.items():
        try:
            clocks[name] = stamp.clock_policy(as_of)
        except VerificationUnavailable:
            clocks[name] = ("verifier_unavailable", None)

    def resolve(disputed_controls):
        @lru_cache(maxsize=None)
        def clock_path(name, excluded_controls):
            stamp = verified[name]
            authority = stamp.authority
            reason, cutoff = clocks[name]
            if reason == "supported":
                return (name,)
            if reason != "checkpoint_required":
                return ()
            outage = None
            unavailable_controls = excluded_controls | {authority.control}
            for later in verified.values():
                if (name not in later.ancestors or later.authority.control in unavailable_controls or
                        later.error is None or (cutoff is not None and later.upper >= cutoff)):
                    continue
                try:
                    if authority.valid_at((later.upper + US - 1) // US):
                        rest = clock_path(later.id, unavailable_controls)
                        if rest:
                            return (name, *rest)
                except VerificationUnavailable as exc:
                    outage = exc
            if outage is not None:
                raise outage
            return ()

        paths, reasons = {}, {}
        for name, stamp in verified.items():
            if stamp.authority.control in disputed_controls:
                continue
            try:
                path = clock_path(name, disputed_controls)
            except VerificationUnavailable:
                reasons[name] = "verifier_unavailable"
                continue
            if path:
                paths[name] = path
                reasons[name] = "supported" if len(path) == 1 else "supported_by_token_checkpoint"
            else:
                reason = clocks[name][0]
                reasons[name] = "no_eligible_independent_token_checkpoint" if reason == "checkpoint_required" else reason
        return paths, reasons

    # Only clocks that could supply a bound under the selected key histories can
    # dispute each other. The exact-token links establish the causal order even
    # when intervals overlap or an intermediate token supplies no clock.
    paths, reasons = resolve(frozenset())
    conflicts = {}
    for name in paths:
        stamp = verified[name]
        for ancestor in stamp.ancestors:
            if ancestor in paths and stamp.upper < verified[ancestor].lower:
                conflicts.setdefault(name, []).append(ancestor)
                conflicts.setdefault(ancestor, []).append(name)
    if conflicts:
        # Either clock could be wrong. For this audit neither control can date
        # the bytes or preserve another clock's bound. Its token links survive.
        disputed_controls = frozenset(verified[name].authority.control for name in conflicts)
        for name in paths:
            if verified[name].authority.control in disputed_controls:
                reasons[name] = "inconsistent_timestamp_order" if name in conflicts else "disputed_clock_control"
        paths, remaining_reasons = resolve(disputed_controls)
        reasons.update(remaining_reasons)
    return paths, reasons, conflicts


def existence(raw, policy, objects, deadline, as_of, work, notice_keys):
    configs, stamps = policy["authorities"], policy["stamps"]
    need(isinstance(configs, dict) and len(configs) <= 16 and isinstance(stamps, list) and len(stamps) <= 32,
         "invalid timestamp inventory")
    subject = work / "notice"
    subject.write_bytes(raw)
    verifier = timestamp_verifier(any(isinstance(a, dict) and a.get("crl") is not None for a in configs.values()))
    verified, authorities, reasons, visible = {}, {}, {}, {}
    keys, unidentified = {}, {}
    if verifier["status"] == "available":
        for idx, (tsa, config) in enumerate(configs.items()):
            try:
                leaf, key = signer_identity(config, work / ("tsa" + str(idx)))
                keys[tsa] = key
                if config.get("crl") is not None and not verifier["crl_options_available"]:
                    raise VerificationUnavailable("crl_options_missing")
                authorities[tsa] = Authority(config, leaf, as_of)
            except VerificationUnavailable:
                authorities[tsa] = "verifier_unavailable"
            except (ValueError, TypeError, KeyError):
                authorities[tsa] = "invalid_authority"
        unidentified = {tsa: authorities[tsa] for tsa in configs if tsa not in keys}
    # Two names for one key cannot give an incident two different histories.
    key_ids = list(keys.values())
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
        if verifier["status"] == "unavailable":
            reasons[name] = "verifier_unavailable"
            continue
        if tsa not in configs or parent is not None and parent not in verified:
            reasons[name] = "authority_or_parent_unavailable"
            continue
        try:
            a = authorities[tsa]
            if isinstance(a, str):
                reasons[name] = a
                continue
            if key_ids.count(keys[tsa]) != 1 or "sha256:" + keys[tsa] in notice_keys:
                reasons[name] = "authority_key_not_distinct"
                continue
            if unidentified:
                reasons[name] = "authority_key_uniqueness_unestablished"
                continue
            target = subject if parent is None else verified[parent].token
            ancestry = () if parent is None else (*verified[parent].ancestors, parent)
            st = verify_stamp(item, a, ancestry, target, objects(item["query"]), objects(item["response"]),
                              work / ("stamp" + str(idx)))
            verified[name] = st
        except (Missing, Unsupported) as exc:
            reasons[name] = str(exc)
        except VerificationUnavailable:
            reasons[name] = "verifier_unavailable"
        except (ValueError, TypeError, KeyError, OverflowError):
            reasons[name] = "timestamp_material_unverified"
    result = {"verifier": verifier, **clock_report(verified, visible, reasons, deadline, as_of)}
    if unidentified:
        result["unidentified_authorities"] = unidentified
    return result


def clock_report(verified, visible, material_reasons, deadline, as_of):
    """Report what the authenticated token links and selected clocks establish."""
    paths, clock_reasons, conflicts = select_clocks(verified, as_of)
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
                        token_sha256=sha(stamp.token.read_bytes()), key_history=stamp.authority.history,
                        signer_digest=stamp.digest, signature_oid=stamp.signature_oid)
        details.append(item)
    return {"by_deadline": "established" if best and best.upper <= deadline * US else "unproven",
            "earliest_supported_upper": utc(best.upper) if best else None,
            "path": [*last.ancestors, last.id] if last else [],
            "relied_on_clocks": list(paths[best.id]) if best else [],
            "stamps": details}

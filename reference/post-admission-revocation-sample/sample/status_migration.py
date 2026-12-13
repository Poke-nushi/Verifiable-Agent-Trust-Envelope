"""Receiver rules for runtime-status notices during a signature migration.

Covers one status authority moving from an ES256 key to one ML-DSA-65 successor
key. A notice carries one signature (compact JWS) or two signatures over one
shared payload (general JWS JSON). The runtime's possession proof and the status
payload keep the formats of ``local-runtime-revocation-demo-v1``.

Nothing here creates keys, contacts an authority, or writes a store. Signature
arithmetic uses the selected OpenSSL executable; issuing authority comes only
from the receiver's own policy or from a registration it accepted earlier.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
import tempfile
from pathlib import Path

import contract
from contract import (PROOF_TYP, ROOT, STATUS_TYP, Selection, VerificationUnavailable, decode, exact, integer, need,
                      raw_to_der, safe_read, sha, unb64, unurl64, Verified)
from profiles import MIGRATION_PROFILE

ES, PQ = "ES256", "ML-DSA-65"
REGISTRATION_TYP = "vate-local-status-key-registration+jws"
STATUS_PURPOSE = "runtime-status"
REGISTRATION_PURPOSE = "status-key-registration"
REGISTRATION_OBJECT = "status-key-registration"
KEY_FORMAT = "spki-sha256"
MAX_NOTICE = 65536
MAX_KEY = 4096
PQ_SIGNATURE_BYTES = 3309
KNOWN_ANSWER = "fixtures/ml-dsa-65/known-answer.json"
# Fixed SubjectPublicKeyInfo templates: id-ecPublicKey/prime256v1 uncompressed, and
# id-ml-dsa-65 with absent parameters. Other encodings are outside this profile.
SPKI = {ES: (bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004"), 91),
        PQ: (bytes.fromhex("308207b2300b0609608648016503040312038207a100"), 1974)}
P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
P256_FIELD = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
REGISTRATION_FIELDS = {"profile", "object_type", "receiver", "provider", "issuer", "purpose", "runtime",
                       "runtime_spki_sha256", "epoch", "predecessor", "successor", "not_before", "expires_at"}
CHECK_FIELDS = {"alg", "protected", "signing_input_sha256", "result", "key", "tried", "unavailable"}
CHECK_RESULTS = {"valid", "invalid", "unsupported", "unavailable", "no_candidate_key", "algorithm_not_in_profile"}
# A required signature that did not count, in the order a single reason is reported.
HOLD_REASONS = (("invalid", "status_signature_invalid"), ("unsupported", "status_algorithm_unsupported"),
                ("no_candidate_key", "status_key_unknown"), ("key_not_authorized", "status_key_not_authorized"),
                ("key_grant_not_current", "status_key_grant_not_current"),
                ("issued_outside_key_grant", "status_issued_outside_key_grant"),
                ("missing", "status_signature_missing"))
REGISTRATION_OUTCOMES = {"registered", "already_registered", "successor_already_assigned",
                         "registration_not_current", "registration_malformed", "registration_purpose_mismatch",
                         "registration_scope_mismatch", "registration_key_mismatch",
                         "registration_key_role_conflict"}


class Declined(ValueError):
    """A registration was not accepted. ``authenticated`` says whether the registrar signed it."""
    def __init__(self, reason, authenticated=False):
        self.reason, self.authenticated = reason, authenticated
        super().__init__(reason)


# ---- Key identity -------------------------------------------------------------------------

def spki_fingerprint(der: bytes, alg: str) -> str:
    """Fingerprint a supported SPKI, checking the uncompressed point for P-256."""
    prefix, size = SPKI[alg]
    need(len(der) == size and der.startswith(prefix), "public key is not the selected SPKI type")
    if alg == ES:
        x, y = int.from_bytes(der[-64:-32], "big"), int.from_bytes(der[-32:], "big")
        need(x < P256_FIELD and y < P256_FIELD and
             (y * y - (x * x * x - 3 * x + P256_B)) % P256_FIELD == 0, "invalid P-256 point")
    return sha(der)


def public_key(pem: bytes, alg: str) -> dict:
    """Identify one public SPKI by its algorithm and the SHA-256 of its DER bytes.

    The PEM must be the canonical 64-column armor of exactly one key, so the same
    key has one byte representation in a policy, a registration, and an export.
    """
    need(type(pem) is bytes and 0 < len(pem) <= MAX_KEY and alg in SPKI, "unsupported public key input")
    lines = pem.decode("ascii").split("\n")
    need(len(lines) >= 4 and lines[0] == "-----BEGIN PUBLIC KEY-----" and
         lines[-2] == "-----END PUBLIC KEY-----" and lines[-1] == "", "expected one public-key PEM")
    body = lines[1:-2]
    need(all(len(line) == 64 for line in body[:-1]) and 0 < len(body[-1]) <= 64, "noncanonical PEM")
    der = unb64("".join(body))
    return {"alg": alg, "format": KEY_FORMAT, "value": spki_fingerprint(der, alg)}


def key_id(value, alg=None) -> dict:
    """A key identifier names its algorithm and representation. A JWK thumbprint is computed
    over different bytes and is refused rather than compared with an SPKI digest."""
    exact(value, {"alg", "format", "value"})
    need(type(value["alg"]) is str and value["format"] == KEY_FORMAT and type(value["value"]) is str and
         re.fullmatch(r"[0-9a-f]{64}", value["value"]) is not None, "unsupported key identifier")
    need(alg is None or value["alg"] == alg, "key identifier names another algorithm")
    return value


def key_label(key: dict) -> str:
    return key["alg"] + ":" + key["format"] + ":" + key["value"]


# ---- Signed originals -----------------------------------------------------------------------

@dataclass(frozen=True)
class Entry:
    alg: str
    kid: str
    protected: str
    signature: str


@dataclass(frozen=True)
class Signed:
    """One payload and its signature entries, exactly as received."""
    raw: bytes
    serialization: str
    payload_segment: str
    body: bytes
    payload: object
    entries: tuple

    def signing_input(self, entry: Entry) -> bytes:
        return (entry.protected + "." + self.payload_segment).encode("ascii")

    def compact(self, entry: Entry) -> bytes:
        return (entry.protected + "." + self.payload_segment + "." + entry.signature).encode("ascii")


def parse_jws(raw: bytes, typ: str, *, general=True) -> Signed:
    """Read a compact JWS, or a general JWS JSON with one shared payload.

    The encoded protected header and payload are kept as received and are the bytes
    that get verified; nothing is re-serialized. Unprotected headers, repeated JSON
    members, and two signatures with the same algorithm are refused.
    """
    need(type(raw) is bytes and 0 < len(raw) <= MAX_NOTICE, "invalid JWS size/type")
    if raw.lstrip(b" \t\r\n").startswith(b"{"):
        need(general, "compact JWS required")
        outer = decode(raw)
        exact(outer, {"payload", "signatures"})
        items = outer["signatures"]
        need(type(outer["payload"]) is str and type(items) is list and 1 <= len(items) <= 2,
             "unsupported general JWS")
        pairs = []
        for item in items:
            exact(item, {"protected", "signature"})
            need(type(item["protected"]) is str and type(item["signature"]) is str, "invalid signature entry")
            pairs.append((item["protected"], item["signature"]))
        payload_segment, serialization = outer["payload"], "general"
    else:
        parts = raw.decode("ascii").split(".")
        need(len(parts) == 3, "compact JWS requires three segments")
        payload_segment, pairs, serialization = parts[1], [(parts[0], parts[2])], "compact"
    body = unurl64(payload_segment)
    entries = []
    for protected, signature in pairs:
        header = decode(unurl64(protected))
        exact(header, {"alg", "typ", "kid"})
        need(type(header["alg"]) is str and 0 < len(header["alg"]) <= 64 and header["typ"] == typ,
             "unsupported algorithm/type")
        need(type(header["kid"]) is str and 0 < len(header["kid"]) <= 128, "invalid key label")
        need(all(entry.alg != header["alg"] for entry in entries), "repeated signature algorithm")
        unurl64(signature)
        entries.append(Entry(header["alg"], header["kid"], protected, signature))
    return Signed(raw, serialization, payload_segment, body, decode(body), tuple(entries))


def parse_notice(raw: bytes) -> Signed:
    return parse_jws(raw, STATUS_TYP)


def check_es256_scalars(signature):
    need(len(signature) == 64 and
         all(0 < int.from_bytes(part, "big") < P256_ORDER for part in (signature[:32], signature[32:])),
         "invalid ES256 signature")


def parse_es256(raw, typ):
    """Read the frozen compact format up to, but not including, signature verification."""
    message = parse_jws(raw, typ, general=False)
    entry = message.entries[0]
    need(entry.alg == ES and len(unurl64(entry.signature)) == 64, "expected an ES256 signature")
    return message


def require_es256_verdict(result):
    """Only a matching exit status and explicit dgst verdict settle verification."""
    if result.returncode == 1 and result.stdout.strip() == b"Verification failure":
        raise ValueError("signature_invalid")
    if result.returncode != 0 or result.stdout.strip() != b"Verified OK" or result.stderr:
        raise VerificationUnavailable("process_failed")


def verify_jws(raw, pem, typ):
    """Keep the original compact signing input and require a positive verifier result."""
    message = parse_es256(raw, typ)
    entry = message.entries[0]
    signing_input = message.signing_input(entry)
    try:
        with tempfile.TemporaryDirectory(prefix="vate-verify-") as tmp:
            directory = Path(tmp)
            key, signature, data = (directory / name for name in ("key.pem", "signature", "input"))
            key.write_bytes(pem)
            signature.write_bytes(raw_to_der(unurl64(entry.signature)))
            data.write_bytes(signing_input)
            result = contract.openssl("dgst", "-sha256", "-verify", key, "-signature", signature, data, check=False)
    except OSError as exc:
        raise VerificationUnavailable("io_failed") from exc
    require_es256_verdict(result)
    return Verified(message.payload, raw, signing_input)


def check_proof_outage_input(raw: bytes) -> None:
    """A reported runtime-proof outage requires an input that could reach the ES256 verifier."""
    try:
        parse_es256(raw, PROOF_TYP)
    except ValueError as exc:
        raise ValueError("proof verifier outage inconsistent with original format") from exc


def legacy_compact(raw: bytes) -> bytes:
    """The ES256 compact JWS inside a notice, rebuilt from its three encoded segments.

    A ``local-runtime-revocation-demo-v1`` receiver reads this value. It is the
    issuer's original ES256 signature, not a new one.
    """
    notice = parse_notice(raw)
    for entry in notice.entries:
        if entry.alg == ES:
            return notice.compact(entry)
    raise ValueError("notice has no ES256 signature")


# ---- ML-DSA-65 through the selected OpenSSL -------------------------------------------------

_KNOWN_ANSWER = None
_CAPABLE = set()


def known_answer() -> dict:
    """Fixed public key, message, and signature used to check the local tool before trusting it."""
    global _KNOWN_ANSWER
    if _KNOWN_ANSWER is None:
        try:
            value = decode(safe_read(ROOT / KNOWN_ANSWER))
            exact(value, {"algorithm", "context", "public_key_pem", "message", "altered_message", "signature",
                          "provenance"})
            need(value["algorithm"] == PQ and value["context"] == "", "unexpected known-answer vector")
            pem = value["public_key_pem"].encode("ascii")
            public_key(pem, PQ)
            _KNOWN_ANSWER = {"pem": pem, "message": unb64(value["message"]),
                             "altered_message": unb64(value["altered_message"]),
                             "signature": unb64(value["signature"])}
        except (ValueError, OSError) as exc:
            raise VerificationUnavailable("io_failed") from exc
    return _KNOWN_ANSWER


def _pq_run(message: bytes, signature: bytes, pem: bytes) -> str:
    """One pure ML-DSA-65 verification with an empty context string (the OpenSSL default)."""
    try:
        with tempfile.TemporaryDirectory(prefix="vate-verify-pq-") as td:
            d = Path(td)
            (d / "key.pem").write_bytes(pem)
            (d / "input").write_bytes(message)
            (d / "signature").write_bytes(signature)
            result = contract.openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", d / "key.pem",
                                      "-in", d / "input", "-sigfile", d / "signature", check=False)
    except OSError as exc:
        raise VerificationUnavailable("io_failed") from exc
    output = result.stdout.strip()
    if result.returncode == 0 and output == b"Signature Verified Successfully":
        return "valid"
    if result.returncode == 1 and output == b"Signature Verification Failure":
        return "invalid"
    # pkeyutl's key/algorithm diagnostic on the bundled vector is capability evidence.
    # An unexplained exit (including a provider or process fault) supplies no verdict.
    if result.returncode == 1 and not output and any(
            hint in result.stderr.lower() for hint in (b"unsupported", b"not supported", b"error loading key",
                                                       b"could not read public key", b"unknown option")):
        return "other"
    raise VerificationUnavailable("process_failed")


def pq_capability() -> str:
    """``supported`` only after the tool verifies a known signature and rejects a changed message.

    A tool that runs but cannot do either is ``unsupported``: that is a statement about
    the local tool, never about a received signature. A tool that cannot run at all
    raises ``VerificationUnavailable`` instead.
    """
    tool = contract.OPENSSL
    if tool in _CAPABLE:
        return "supported"
    vector = known_answer()
    good = _pq_run(vector["message"], vector["signature"], vector["pem"])
    if good == "other":
        return "unsupported"
    if good != "valid" or _pq_run(vector["altered_message"], vector["signature"], vector["pem"]) != "invalid":
        raise VerificationUnavailable("process_failed")
    _CAPABLE.add(tool)
    return "supported"


def pq_verify(signing_input: bytes, signature: bytes, pem: bytes) -> str:
    """``valid``, ``invalid``, or ``unsupported``. An unusable tool raises instead."""
    if len(signature) != PQ_SIGNATURE_BYTES:
        return "invalid"
    if pq_capability() != "supported":
        return "unsupported"
    outcome = _pq_run(signing_input, signature, pem)
    if outcome == "other":
        raise VerificationUnavailable("process_failed")
    return outcome


# ---- Receiver policy -------------------------------------------------------------------------

def _period(value):
    need(integer(value["not_before"]) < integer(value["expires_at"]), "empty key period")


class StatusPolicyInputs:
    """Check policy inputs without granting authority to use a receiver selection."""

    def __init__(self, raw: bytes, selection_raw: bytes, selection_data: dict):
        self.raw, self.sha256 = raw, sha(raw)
        p = self.data = decode(raw)
        exact(p, {"profile", "selection_sha256", "purpose", "predecessor", "schedule", "successor"})
        need(p["profile"] == MIGRATION_PROFILE and p["purpose"] == STATUS_PURPOSE, "unsupported status policy")
        need(p["selection_sha256"] == sha(selection_raw), "status policy selects another receiver selection")
        c = self._selection_data = selection_data
        runtime = {"alg": ES, "format": KEY_FORMAT, "value": c["runtime_spki_sha256"].removeprefix("sha256:")}
        exact(p["predecessor"], {"key", "not_before", "expires_at"})
        need(key_id(p["predecessor"]["key"], ES)["value"] ==
             c["authority_spki_sha256"].removeprefix("sha256:"), "predecessor is not the selected authority key")
        _period(p["predecessor"])
        self.predecessor = {**p["predecessor"], "pem": unb64(c["authority_public_pem"])}
        exact(p["schedule"], {"overlap_from", "pq_required_from", "overlap_rule"})
        need(integer(p["schedule"]["overlap_from"]) < integer(p["schedule"]["pq_required_from"]) and
             p["schedule"]["overlap_rule"] in ("both", "either"), "invalid migration schedule")
        self.schedule = p["schedule"]
        s = p["successor"]
        need(isinstance(s, dict) and s.get("mode") in ("preselected", "registrar"), "unsupported successor mode")
        self.mode, self.successor, self.registrar = s["mode"], None, None
        if self.mode == "preselected":
            exact(s, {"mode", "key", "public_pem", "not_before", "expires_at"})
            pem = unb64(s["public_pem"])
            need(public_key(pem, PQ) == key_id(s["key"], PQ), "successor key does not match its identifier")
            _period(s)
            self.successor = {"key": s["key"], "pem": pem, "not_before": s["not_before"],
                              "expires_at": s["expires_at"]}
            other = self.successor["key"]
        else:
            exact(s, {"mode", "registrar"})
            exact(s["registrar"], {"key", "public_pem", "purpose"})
            pem = unb64(s["registrar"]["public_pem"])
            need(s["registrar"]["purpose"] == REGISTRATION_PURPOSE and
                 public_key(pem, PQ) == key_id(s["registrar"]["key"], PQ), "invalid registrar selection")
            self.registrar = {"key": s["registrar"]["key"], "pem": pem}
            other = self.registrar["key"]
        # A key selected for one role is not accepted in another.
        self.reserved = {key_label(runtime), key_label(self.predecessor["key"]), key_label(other)}
        need(len(self.reserved) == 3, "one key is selected for two roles")

    def phase(self, now: int):
        """Which signatures an adopted notice needs at the receiver's decision time."""
        if now < self.schedule["overlap_from"]:
            return "legacy", (ES,), "all"
        if now < self.schedule["pq_required_from"]:
            return "overlap", (ES, PQ), "all" if self.schedule["overlap_rule"] == "both" else "any"
        return "pq_required", (PQ,), "all"

    def grant_for(self, key: dict, registration):
        """The receiver's reason to treat ``key`` as a status issuer, if it has one."""
        if key == self.predecessor["key"]:
            return {"source": "receiver_policy_predecessor", "receiver_context": "receiver_configuration",
                    "not_before": self.predecessor["not_before"], "expires_at": self.predecessor["expires_at"],
                    "registration_payload_sha256": None}
        if self.successor is not None and key == self.successor["key"]:
            return {"source": "receiver_policy_successor", "receiver_context": "receiver_configuration",
                    "not_before": self.successor["not_before"], "expires_at": self.successor["expires_at"],
                    "registration_payload_sha256": None}
        if registration is not None and key == registration["key"]:
            # The notice does not name the receiver, provider, purpose, or predecessor.
            # Those come from the registration statement and this receiver's configuration.
            return {"source": "registration", "receiver_context": "registration_and_receiver_configuration",
                    "not_before": registration["not_before"], "expires_at": registration["expires_at"],
                    "registration_payload_sha256": registration["payload_sha256"]}
        return None

    def registration_scope(self) -> dict:
        c = self._selection_data
        return {"profile": MIGRATION_PROFILE, "object_type": REGISTRATION_OBJECT, "receiver": c["receiver"],
                "provider": c["provider"], "issuer": c["authority"], "runtime": c["runtime"],
                "runtime_spki_sha256": c["runtime_spki_sha256"], "epoch": c["epoch"],
                "predecessor": self.predecessor["key"]}

    def candidates(self, registered, offered_pem):
        """ML-DSA-65 keys a signature may be checked against. Being a candidate grants nothing."""
        found = []
        if self.successor is not None:
            found.append((self.successor["key"], self.successor["pem"]))
        if registered is not None:
            found.append((registered["key"], registered["pem"]))
        if offered_pem is not None:
            try:
                offered = public_key(offered_pem, PQ)
            except ValueError:
                offered = None
            if offered is not None and all(key != offered for key, _ in found):
                found.append((offered, offered_pem))
        return found


class StatusPolicy(StatusPolicyInputs):
    """Receiver-owned migration policy, bound to one receiver selection.

    It names the keys that may issue runtime status, the period each may be used,
    the dates that change which signatures are required, and either the successor
    key itself or the registrar that may approve one successor later.
    """
    def __init__(self, raw: bytes, selection: Selection):
        super().__init__(raw, selection.raw, selection.data)
        self.selection = selection


# ---- Signature checks (outside the store's write lock) -----------------------------------------

def ordered_candidates(entry, policy, pq_candidates):
    """The provider and reader derive the same candidate order at the recorded basis."""
    if entry.alg == ES:
        return [(policy.predecessor["key"], policy.predecessor["pem"])]
    if entry.alg == PQ:
        return sorted(pq_candidates, key=lambda item: key_label(item[0]) != entry.kid)
    return []


def check_signatures(notice: Signed, policy: StatusPolicy, candidates) -> list:
    """Verify every signature entry against its candidate keys. Arithmetic only.

    ``kid`` orders the candidates and nothing else. A check that could not run is
    recorded as ``unavailable``; it is never turned into ``invalid``.
    """
    return [check_signature(notice, entry, policy, candidates) for entry in notice.entries]


def check_signature(notice, entry, policy, candidates):
    """Check one entry so other algorithms remain checkable during a key outage."""
    signing_input = notice.signing_input(entry)
    row = {"alg": entry.alg, "protected": entry.protected, "signing_input_sha256": sha(signing_input),
           "result": "algorithm_not_in_profile", "key": None, "tried": [], "unavailable": None}
    try:
        if entry.alg == ES:
            row["tried"] = [key_label(policy.predecessor["key"])]
            try:
                verify_jws(notice.compact(entry), policy.predecessor["pem"], STATUS_TYP)
                row["result"], row["key"] = "valid", policy.predecessor["key"]
            except ValueError:
                row["result"] = "invalid"
        elif entry.alg == PQ:
            signature = unurl64(entry.signature)
            row["result"] = "no_candidate_key"
            for key, pem in ordered_candidates(entry, policy, candidates):
                row["tried"].append(key_label(key))
                row["result"] = pq_verify(signing_input, signature, pem)
                if row["result"] == "valid":
                    row["key"] = key
                if row["result"] != "invalid":
                    break
    except VerificationUnavailable as exc:
        row["result"], row["unavailable"] = "unavailable", exc.code
    return row


# ---- Adoption (inside the store's write lock, at the receiver's decision time) ------------------

@dataclass(frozen=True)
class _Claims:
    payload: object


def assess(selection: Selection, policy: StatusPolicy, notice: Signed, checks: list, registration,
           now: int, clock_ok: bool = True) -> dict:
    """Decide whether one notice is adopted as the authority's statement at ``now``.

    ``registration`` is the successor grant stored before this decision, or None.
    Adoption needs the signatures the policy requires at ``now``, each made by a key
    whose grant covers both the notice's issue time and ``now``. Whether the adopted
    state permits an operation is a separate question for the caller.
    """
    phase, required, rule = policy.phase(now)
    payload = notice.payload
    try:
        selection.status_at(_Claims(payload), now)
        claims = "accepted"
    except ValueError:
        claims = "rejected"
    rows = []
    for check in checks:
        row = {**check, "authority": None, "grant": None}
        if check["result"] == "valid" and claims == "accepted":
            grant = policy.grant_for(check["key"], registration)
            if grant is None:
                row["authority"] = "key_not_authorized"
            elif not grant["not_before"] <= now < grant["expires_at"]:
                row["authority"] = "key_grant_not_current"
            elif not grant["not_before"] <= payload["generated_at"] < grant["expires_at"]:
                row["authority"] = "issued_outside_key_grant"
            else:
                row["authority"] = "authorized"
            row["grant"] = grant
        rows.append(row)
    by_algorithm = {row["alg"]: row for row in rows}

    def condition(alg):
        row = by_algorithm.get(alg)
        if row is None:
            return "missing"
        if row["result"] == "valid":
            return "satisfied" if row["authority"] == "authorized" else row["authority"]
        return row["result"]

    conditions = {alg: condition(alg) for alg in required}
    satisfied = [alg for alg in required if conditions[alg] == "satisfied"]
    met = bool(satisfied) if rule == "any" else len(satisfied) == len(required)
    hold, verification = None, "complete"
    if not clock_ok:
        hold = "clock_uncertain"
    elif claims != "accepted":
        hold = "status_claims_rejected"
    elif not met:
        pending = [conditions[alg] for alg in required if conditions[alg] != "satisfied"]
        definite = [value for value in pending if value != "unavailable"]
        if ("unavailable" in pending) if rule == "any" else not definite:
            # A required check could not run. No refusal reason is inferred from it.
            hold, verification = "status_verification_unavailable", "unavailable"
        else:
            hold = next(reason for value, reason in HOLD_REASONS if value in definite)
    described = None
    if claims == "accepted":
        described = {"sequence": payload["sequence"], "state": payload["state"],
                     "generated_at": payload["generated_at"], "next_update_at": payload["next_update_at"],
                     "fresh": selection.fresh(payload, now)}
    return {"checked_at": now, "payload_sha256": sha(notice.body), "serialization": notice.serialization,
            "phase": phase, "rule": rule, "required": list(required), "claims": claims, "signatures": rows,
            "satisfied": satisfied, "adopted": hold is None, "hold_reason": hold, "verification": verification,
            "notice": described}


# ---- Successor-key registration ---------------------------------------------------------------

def check_registration(policy: StatusPolicyInputs, statement_raw: bytes, offered_pem: bytes) -> dict:
    """Check the registrar's signature and what the statement approves.

    Returns the approved claims. Whether the period is current and whether another
    successor is already registered are decided in the store's write order.
    """
    if policy.mode != "registrar":
        raise Declined("registration_not_enabled")
    try:
        statement = parse_jws(statement_raw, REGISTRATION_TYP, general=False)
        entry = statement.entries[0]
        need(entry.alg == PQ, "registration is not signed with the registrar's algorithm")
        offered = public_key(offered_pem, PQ)
        signature = unurl64(entry.signature)
    except ValueError as exc:
        raise Declined("registration_malformed") from exc
    result = pq_verify(statement.signing_input(entry), signature, policy.registrar["pem"])
    if result == "unsupported":
        raise Declined("registration_algorithm_unsupported")
    if result != "valid":
        raise Declined("registration_signature_invalid")
    return registration_claims(policy, statement, offered)


def registration_claims(policy, statement, offered):
    """Apply the scope and key rules under the premise of a registrar signature."""
    claims = statement.payload
    try:
        exact(claims, REGISTRATION_FIELDS)
        _period(claims)
        for name in ("predecessor", "successor"):
            exact(claims[name], {"alg", "format", "value"})
    except ValueError as exc:
        raise Declined("registration_malformed", True) from exc
    if claims["purpose"] != STATUS_PURPOSE:
        raise Declined("registration_purpose_mismatch", True)
    if any(claims[name] != value for name, value in policy.registration_scope().items()):
        raise Declined("registration_scope_mismatch", True)
    if claims["successor"] != offered:
        raise Declined("registration_key_mismatch", True)
    if key_label(offered) in policy.reserved:
        raise Declined("registration_key_role_conflict", True)
    return claims


def registration_outcome(claims: dict, existing, now: int) -> str:
    """One successor per store. The same approval again is not a second registration."""
    if existing == claims:
        return "already_registered"
    if not claims["not_before"] <= now < claims["expires_at"]:
        return "registration_not_current"
    return "registered" if existing is None else "successor_already_assigned"


def registration_grant(claims: dict, statement_raw: bytes, offered_pem: bytes) -> dict:
    return {"key": claims["successor"], "pem": offered_pem, "not_before": claims["not_before"],
            "expires_at": claims["expires_at"], "claims": claims,
            "payload_sha256": sha(unurl64(statement_raw.decode("ascii").split(".")[1]))}


def refusal_before_output(selection, attempt, now, *, accepted, clock_bad, proof_valid, state,
                          status, missing_reason):
    """First applicable refusal. Only a remaining candidate can inspect the output."""
    if accepted:
        return "already_accepted"
    if clock_bad:
        return "clock_uncertain"
    if not proof_valid:
        return "proof_invalid"
    if not selection.admission_current(now):
        return "admission_expired"
    if not attempt["created"] <= now < attempt["created"] + 60:
        return "attempt_expired"
    if state["conflict"]:
        return "authority_conflict"
    if state["revoked"]:
        return "revoked"
    if status is None:
        need(missing_reason is not None, "missing status refusal")
        return missing_reason
    if status["sequence"] != state["sequence"]:
        return "status_rollback"
    if not selection.fresh(status, now):
        return "status_stale"
    if status["state"] != "active":
        return "status_not_active"
    return None


def decision_reason(refusal, output):
    if refusal is not None:
        need(output is None, "unreached output observation")
        return refusal
    need(isinstance(output, list), "invalid file inventory: missing output observation")
    return "output_not_empty" if output else "accepted"

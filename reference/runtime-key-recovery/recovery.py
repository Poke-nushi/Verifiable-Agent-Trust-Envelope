"""Receiver and read-back rules for one post-revocation execution-key replacement.

The receiver selects trust and an action policy independently of all signed inputs.
This module can replay a portable journal without opening a database or writing files.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import os
import re
import stat
import sys
import tempfile
import uuid

# Reuse the signed-original parser, canonical P-256 key format and file-action admission.
SAMPLE = Path(__file__).resolve().parents[1] / "post-admission-revocation-sample" / "sample"
sys.path.insert(0, str(SAMPLE))
from contract import (VerificationUnavailable, b64, decode, encode, exact, integer, need, openssl,
                      raw_to_der, sha, time_microseconds, unb64, unurl64)
from status_migration import ES, parse_jws, public_key
from admission import evaluate
from demo_contract import RUNTIME

PROFILE = "local-runtime-key-recovery-v1"
STATUS = "vate-recovery-key-status+jws"
GRANT = "vate-runtime-key-replacement+jws"
ENROLL_PROOF = "vate-replacement-possession+jws"
PERMIT = "vate-recovery-action-permit+jws"
ACTION_PROOF = "vate-recovery-action-possession+jws"
AGENT = "urn:vate:demo:requester"  # Actor in the reused file-set admission.
WINDOW = 60
MAX_EVENT = 1024 * 1024
MAX_JSON_DEPTH = 32  # Maximum number of nested objects/arrays in an operation or signed payload.
JOURNAL_FORMAT = 2  # Source status commits separately before submissions and registrations.
P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
P256_FIELD = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b


def key_hash(pem):
    need(isinstance(pem, str) and len(pem) <= 4096, "invalid public key")
    raw = pem.encode("ascii")
    fingerprint = public_key(raw, ES)["value"]  # Exactly one canonical P-256 SPKI.
    # The fixed SPKI ends in an uncompressed SEC 1 point. Validate its two
    # affine coordinates here so local OpenSSL availability cannot change key identity.
    der = unb64("".join(pem.splitlines()[1:-1]))
    x, y = int.from_bytes(der[-64:-32], "big"), int.from_bytes(der[-32:], "big")
    need(x < P256_FIELD and y < P256_FIELD and
         (y * y - (x * x * x - 3 * x + P256_B)) % P256_FIELD == 0, "invalid P-256 point")
    return fingerprint


def is_hash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def token(value):
    need(isinstance(value, str) and str(uuid.UUID(value)) == value, "invalid receiver nonce")
    return value


def timestamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def check_json_depth(value):
    pending = [(value, 1)]
    while pending:
        node, depth = pending.pop()
        if isinstance(node, (dict, list)):
            need(depth <= MAX_JSON_DEPTH, "JSON nesting exceeds the sample limit")
            children = node.values() if isinstance(node, dict) else node
            pending.extend((child, depth + 1) for child in children if isinstance(child, (dict, list)))


def signed(raw, pem, purpose):
    """Only malformed or cryptographically invalid inputs become a negative result.
    A local verification outage propagates without authorizing work."""
    if not isinstance(raw, str) or len(raw) > 65536:
        return None
    try:
        message = parse_jws(raw.encode("ascii"), purpose, general=False)
        entry = message.entries[0]
        signature = unurl64(entry.signature)
        need(entry.alg == ES and len(signature) == 64, "expected an ES256 signature")
        need(all(0 < int.from_bytes(part, "big") < P256_ORDER for part in (signature[:32], signature[32:])),
             "invalid ECDSA scalar")
        if not isinstance(message.payload, dict):
            return None
        check_json_depth(message.payload)
        # Supply the SHA-256 digest of the original JWS signing input to ECDSA.
        with tempfile.TemporaryDirectory(prefix="vate-recovery-verify-") as tmp:
            digest, sig, key = (Path(tmp) / name for name in ("digest", "signature", "key.pem"))
            digest.write_bytes(hashlib.sha256(message.signing_input(entry)).digest())
            sig.write_bytes(raw_to_der(signature))
            key.write_bytes(pem.encode("ascii"))
            result = openssl("pkeyutl", "-verify", "-pubin", "-inkey", key, "-in", digest,
                             "-sigfile", sig, "-pkeyopt", "digest:sha256", check=False)
    except ValueError:
        return None
    except OSError as exc:
        raise VerificationUnavailable("io_failed") from exc
    if result.returncode == 0 and result.stdout == b"Signature Verified Successfully\n" and not result.stderr:
        return message.payload
    # OpenSSL and LibreSSL emit different secondary diagnostics for an ECDSA mismatch.
    mismatch = result.stderr in (b"", b"Public Key operation error\n") or re.fullmatch(
        rb"[0-9a-fA-F]+:error:030000EA:digital envelope routines:EVP_PKEY_verify:provider signature failure:"
        rb"(?:\.\./)?crypto/evp/signature\.c:[0-9]+:ECDSA verify:\n", result.stderr)
    if result.returncode == 1 and result.stdout == b"Signature Verification Failure\n" and mismatch:
        return None
    raise VerificationUnavailable("process_failed")


class Trust:
    def __init__(self, raw):
        self.raw = bytes(raw)
        self.digest = sha(self.raw)
        data = self.data
        exact(data, {"profile", "lineage", "agent", "runtime", "receiver", "provider", "resource",
                     "policy", "initial_key", "status_authority", "recovery_authority", "permit_authority"})
        need(data["profile"] == PROFILE and data["agent"] == AGENT and data["runtime"] == RUNTIME,
             "unsupported agent/runtime or profile")
        token(data["lineage"])
        for name in ("provider", "receiver", "resource"):
            need(isinstance(data[name], str) and 0 < len(data[name]) <= 256, "invalid receiver scope")
        self.initial = key_hash(data["initial_key"])
        self.authorities = frozenset(key_hash(data[name]) for name in
                                     ("status_authority", "recovery_authority", "permit_authority"))
        need(len(self.authorities) == 3 and self.initial not in self.authorities, "keys must have distinct roles")

    @property
    def data(self):
        """Give callers a copy; later policy edits cannot change the digest-selected inputs."""
        return decode(self.raw)


def approval_claims(trust, store_id, old, new, revocation, issued_at, expires_at):
    return {"context": trust.digest, "store_id": store_id, "receiver": trust.data["receiver"], "agent": trust.data["agent"],
            "from_generation": 0, "to_generation": 1, "previous_key": old, "replacement_key": new,
            "revocation_sha256": revocation, "issued_at": issued_at, "expires_at": expires_at}


def possession(challenge, key, **bindings):
    return {"challenge": challenge, "runtime_key": key, **bindings}


def current_window(start, end, now):
    return type(start) is int and type(end) is int and 0 <= start <= now < end <= start + WINDOW


@dataclass
class KeyStatus:
    versions: dict = field(default_factory=dict)
    revoked_by: str | None = None
    conflict: bool = False


@dataclass(frozen=True)
class StatusObservation:
    index: int
    key: str
    outcome: str
    active_until: int | None

    def at(self, now):
        if self.active_until is not None and now >= self.active_until:
            return "status_stale"
        return self.outcome


class History:
    """Recompute enrollment, decisions and consumed operations in receipt order."""
    def __init__(self, trust):
        self.trust = trust
        self.store_id = None
        self.boot = None
        self.boots = set()
        self.at = 0
        self.generations = [trust.initial]
        self.enrollment = trust.digest
        self.enrolled_at = 0
        self.recovery_grant_sha256 = None
        self.registration_status_event = None
        self.statuses = {}
        self.journal_format = 1
        self.journal_formats = set()
        self.last_observation = None
        self.tickets = {}
        self.used = set()
        self.accepted = {}
        self.completed = set()

    def status(self, raw, claims, now, expected_key=None):
        fields = {"context", "runtime_key", "sequence", "state", "issued_at", "expires_at"}
        if raw is None:
            return "status_unavailable"
        if claims is None or set(claims) != fields:
            return "status_invalid"
        key = claims["runtime_key"]
        seq, issued, expires = claims["sequence"], claims["issued_at"], claims["expires_at"]
        if (claims["context"] != self.trust.digest or not is_hash(key) or
                (expected_key is not None and key != expected_key) or
                type(seq) is not int or seq < 1 or type(issued) is not int or type(expires) is not int or
                not (0 <= issued <= now and issued < expires <= issued + WINDOW) or
                claims["state"] not in ("active", "suspended", "revoked")):
            return "status_invalid"
        status = self.statuses.setdefault(key, KeyStatus())
        identity = sha(encode(claims))
        if status.versions.setdefault(seq, identity) != identity:
            status.conflict = True
        if claims["state"] == "revoked" and status.revoked_by is None:
            status.revoked_by = sha(raw.encode("ascii"))
        if status.revoked_by:
            return "key_revoked"
        if status.conflict:
            return "status_conflict"
        if seq < max(status.versions) or now >= expires:
            return "status_stale"
        return "active" if claims["state"] == "active" else "key_suspended"

    def take_ticket(self, nonce, purpose, now):
        ticket = self.tickets.get(nonce)
        if ticket is None or nonce in self.used:
            return None
        self.used.add(nonce)
        if (ticket["purpose"] != purpose or ticket["boot"] != self.boot or
                ticket["generation"] != len(self.generations) - 1 or now >= ticket["issued_at"] + WINDOW):
            return None
        return ticket

    def recover(self, data, checked, now, observed):
        ticket = self.take_ticket(data["nonce"], "recovery", now)
        if ticket is None:
            return {"outcome": "challenge_unavailable"}
        if len(self.generations) != 1:
            return {"outcome": "replacement_already_registered"}
        old, new = self.generations[0], checked["key"]
        status = self.statuses.get(old)
        if status is None or status.revoked_by is None or status.conflict:
            return {"outcome": "confirmed_revocation_required"}
        if new is None or new == old or new in self.trust.authorities:
            return {"outcome": "replacement_key_ineligible"}
        new_status = self.statuses.get(new)
        if new_status and (new_status.revoked_by or new_status.conflict):
            return {"outcome": "replacement_key_ineligible"}
        grant = checked["grant"]
        if grant is None or not current_window(grant.get("issued_at"), grant.get("expires_at"), now):
            return {"outcome": "recovery_approval_invalid"}
        expected = approval_claims(self.trust, self.store_id, old, new, status.revoked_by,
                                   grant["issued_at"], grant["expires_at"])
        if encode(grant) != encode(expected):
            return {"outcome": "recovery_approval_invalid"}
        grant_digest = sha(data["grant"].encode("ascii"))
        if encode(checked["proof"]) != encode(possession(ticket, new, grant_sha256=grant_digest)):
            return {"outcome": "replacement_possession_invalid"}
        if self.journal_format == JOURNAL_FORMAT and observed != "active":
            return {"outcome": observed}
        self.generations.append(new)
        self.recovery_grant_sha256 = grant_digest
        self.registration_status_event = data.get("status_event")
        # A fresh permit identifies this receiver's actual enrollment, including
        # the successor's proof on this particular receiver nonce.
        self.enrollment = sha(encode({"grant_sha256": grant_digest, "proof_sha256": sha(data["proof"].encode("ascii")),
                                      "registered_at": now}))
        self.enrolled_at = now
        return {"outcome": "replacement_registered", "generation": 1, "key": new,
                "revocation_sha256": status.revoked_by, "grant_sha256": grant_digest, "enrollment": self.enrollment}

    def submit(self, data, checked, now, observed):
        ticket = self.take_ticket(data["nonce"], "operation", now)
        if ticket is None:
            return {"outcome": "challenge_unavailable"}
        key = checked["key"]
        if key is None:
            return {"outcome": "runtime_key_invalid"}
        operation = data["operation"]
        expected = possession(ticket, key, operation_sha256=sha(encode(operation)),
                              permit_sha256=sha(data["permit"].encode("utf-8")))
        if encode(checked["proof"]) != encode(expected):
            return {"outcome": "runtime_possession_invalid"}
        known = self.statuses.get(key)
        if known and known.revoked_by:
            return {"outcome": "key_revoked"}
        if key != self.generations[-1]:
            return {"outcome": "runtime_key_not_enrolled"}
        if observed != "active":
            return {"outcome": observed}
        claims = checked["permit"]
        if claims is None or set(claims) != {"context", "store_id", "generation", "enrollment", "runtime_key", "permit"}:
            return {"outcome": "action_permit_invalid"}
        binding = {"context": self.trust.digest, "store_id": self.store_id, "generation": ticket["generation"],
                   "enrollment": self.enrollment, "runtime_key": key}
        if any(encode(claims[k]) != encode(v) for k, v in binding.items()):
            return {"outcome": "action_permit_binding_mismatch"}
        try:
            permit = claims["permit"]
            need(isinstance(permit, dict), "invalid permit")
            start, end = (time_microseconds(permit.get(k)) for k in ("issued_at", "expires_at"))
            if not self.enrolled_at * 1_000_000 <= start <= now * 1_000_000 < end:
                return {"outcome": "action_permit_not_current"}
            # The VATE evidence digest covers the inner permit. Its address also
            # identifies the exact signed original that binds the permit to this key.
            permit_uri = "urn:vate:demo:recovery:action-permit:" + expected["permit_sha256"] + ":permit"
            auth = evaluate(operation, permit, self.trust.data["policy"], resource=self.trust.data["resource"],
                            permit_uri=permit_uri, evaluated_at=timestamp(now))
        except (ValueError, KeyError, TypeError, OverflowError):
            return {"outcome": "action_permit_invalid"}
        receipt = decode(auth.receipt)
        result = {"outcome": "action_not_allowed", "admission_receipt": b64(auth.receipt),
                  "receipt_sha256": sha(auth.receipt)}
        if receipt["decision"]["outcome"] != "allow" or auth.effective != encode(operation):
            return result
        op = operation["operation_key"]
        if op in self.accepted:
            result["outcome"] = "operation_already_accepted"
            return result
        self.accepted[op] = {"operation": operation, "key": key, "generation": ticket["generation"],
                             "receipt_sha256": result["receipt_sha256"], "nonce": data["nonce"]}
        result["outcome"] = "accepted"
        return result

    def request_status(self, kind, data, checked, now, index):
        key = checked["key"]
        if self.journal_format == 1:
            # Older registrations did not record a lookup. Older submissions
            # retained their signed notice even when their challenge was unusable.
            if kind == "submit" and key is not None:
                return self.status(data["status"], checked["status"], now, expected_key=key)
            return None
        if key is None:
            need(data["status_event"] is None, "invalid key has a status observation")
            return None
        source = self.last_observation
        need(source is not None and source.key == key and
             integer(data["status_event"]) == source.index == index - 1, "unbound status observation")
        return source.at(now)

    def apply(self, kind, data, checked, now, index):
        need(integer(now) >= self.at, "clock moved backwards")
        self.at = now
        if kind == "open":
            fields = {"boot", "context", "store_id"}
            if "journal_format" in data:
                exact(data, fields | {"journal_format"})
                need(integer(data["journal_format"]) == JOURNAL_FORMAT, "unknown journal format")
                self.journal_format = JOURNAL_FORMAT
            else:
                exact(data, fields)
                need(self.journal_format == 1, "journal format downgrade")
            boot = token(data["boot"])
            store = token(data["store_id"])
            need(data["context"] == self.trust.digest and boot not in self.boots, "invalid receiver instance")
            need(self.store_id in (None, store), "different store in same journal")
            self.store_id = store
            self.boots.add(boot)
            self.boot = boot
            self.journal_formats.add(self.journal_format)
            return {"outcome": "opened"}
        need(self.boot is not None, "missing initial receiver event")
        if kind == "challenge":
            exact(data, {"nonce", "purpose", "boot"})
            nonce = token(data["nonce"])
            need(data["boot"] == self.boot and data["purpose"] in ("recovery", "operation") and
                 nonce not in self.tickets, "invalid or repeated challenge")
            ticket = {**data, "context": self.trust.digest, "store_id": self.store_id,
                      "generation": len(self.generations) - 1,
                      "enrollment": self.enrollment, "issued_at": now}
            self.tickets[nonce] = ticket
            return ticket
        if kind == "status":
            return {"outcome": self.status(data["status"], checked["status"], now)}
        if kind == "source_status":
            need(self.journal_format == JOURNAL_FORMAT, "unexpected status observation")
            outcome = self.status(data["status"], checked["status"], now, expected_key=data["key"])
            expiry = checked["status"]["expires_at"] if outcome == "active" else None
            self.last_observation = StatusObservation(index, data["key"], outcome, expiry)
            return {"outcome": outcome, "event": index}
        if kind in ("recover", "submit"):
            observed = self.request_status(kind, data, checked, now, index)
            if kind == "recover":
                return self.recover(data, checked, now, observed)
            return self.submit(data, checked, now, observed)
        need(kind == "effect", "unknown event kind")
        exact(data, {"operation_key", "nonce", "receipt_sha256", "file_bytes"})
        op = data["operation_key"]
        accepted = self.accepted.get(op)
        need(accepted is not None and op not in self.completed and
             data["nonce"] == accepted["nonce"] and data["receipt_sha256"] == accepted["receipt_sha256"],
             "unbound or repeated effect")
        expected = {f["name"]: b64(f["text"].encode("utf-8")) for f in accepted["operation"]["target"]["files"]}
        need(data["file_bytes"] == expected, "file read-back differs from permitted action")
        self.completed.add(op)
        return {"outcome": "effect_observed", "files": sorted(expected)}

    def summary(self):
        generations = [{"generation": i, "runtime_key": key,
                        "revocation_sha256": self.statuses.get(key, KeyStatus()).revoked_by}
                       for i, key in enumerate(self.generations)]
        if len(generations) > 1:
            replacement = generations[1]
            replacement.update(grant_sha256=self.recovery_grant_sha256, enrollment=self.enrollment,
                               registration_status_evidence="not_recorded")
            if self.registration_status_event is not None:
                replacement.update(registration_status_evidence="verified_active",
                                   registration_status_event=self.registration_status_event)
        return {"journal_formats": sorted(self.journal_formats), "generations": generations,
                "operations": {op: {"generation": v["generation"], "receipt_sha256": v["receipt_sha256"],
                                    "outcome": "effect_observed" if op in self.completed else "accepted_effect_unknown"}
                               for op, v in self.accepted.items()}}


def check_request_input(kind, data, journal_format):
    need(kind in ("recover", "submit"), "unknown event kind")
    fields = {"nonce", "public_key", "proof"}
    fields |= {"grant"} if kind == "recover" else {"permit", "operation"}
    if journal_format == JOURNAL_FORMAT:
        exact(data, fields | {"status_event"})
        text_fields = ("public_key", "proof", "grant" if kind == "recover" else "permit")
        need(all(isinstance(data[name], str) for name in text_fields), "key, proof and authorization must be text")
        if kind == "submit":
            need(isinstance(data["operation"], dict), "operation must be an object")
    else:
        exact(data, fields if kind == "recover" else fields | {"status"})
    token(data["nonce"])


def authenticate(trust, kind, data, journal_format):
    """Check originals before sampling decision time; replay checks the same raw signatures."""
    if kind in ("open", "challenge", "effect"):
        return {}
    if kind in ("status", "source_status"):
        exact(data, {"status", "key"} if kind == "source_status" else {"status"})
        if kind == "source_status":
            need(is_hash(data["key"]), "invalid status lookup key")
        if journal_format == JOURNAL_FORMAT:
            need(data["status"] is None or isinstance(data["status"], str), "invalid status input")
        return {"status": signed(data["status"], trust.data["status_authority"], STATUS)}
    check_request_input(kind, data, journal_format)
    try:
        key = key_hash(data["public_key"])
    except ValueError:
        key = None
    purpose = ENROLL_PROOF if kind == "recover" else ACTION_PROOF
    proof = signed(data["proof"], data["public_key"], purpose) if key is not None else None
    if kind == "recover":
        return {"key": key, "proof": proof, "grant": signed(data["grant"], trust.data["recovery_authority"], GRANT)}
    need(isinstance(data["permit"], str), "invalid permit input")
    checked = {"key": key, "proof": proof, "permit": signed(data["permit"], trust.data["permit_authority"], PERMIT)}
    if journal_format == 1:
        checked["status"] = signed(data["status"], trust.data["status_authority"], STATUS)
    return checked


def replay_event(state, raw, index):
    need(len(raw) <= MAX_EVENT, "oversized event")
    event = decode(raw)
    exact(event, {"index", "kind", "at", "input", "result"})
    need(type(event["index"]) is int and event["index"] == index, "missing or reordered event")
    checked = authenticate(state.trust, event["kind"], event["input"], state.journal_format)
    derived = state.apply(event["kind"], event["input"], checked, event["at"], index)
    need(encode(derived) == encode(event["result"]), "recorded decision differs from replay")


def checkpoint(trust, count, digest):
    return {"profile": PROFILE, "selection_sha256": trust.digest, "events": count, "journal_sha256": digest}


def read_journal(source, trust, expected, *, earlier=None):
    """Verify the selected export and, optionally, a separately retained earlier prefix."""
    pins = (expected,) if earlier is None else (expected, earlier)
    for pin in pins:
        exact(pin, {"profile", "selection_sha256", "events", "journal_sha256"})
        need(pin["profile"] == PROFILE and pin["selection_sha256"] == trust.digest and
             integer(pin["events"]) > 0 and is_hash(pin["journal_sha256"]), "invalid receiver checkpoint")
    state, digest, count = History(trust), hashlib.sha256(), 0
    found_earlier = earlier is None
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        need(stat.S_ISREG(os.fstat(fd).st_mode), "journal must be a regular file")
        while line := stream.readline(MAX_EVENT + 2):
            need(line.endswith(b"\n") and len(line) <= MAX_EVENT + 1, "incomplete or oversized event")
            count += 1
            need(count <= expected["events"], "history exceeds selected checkpoint")
            replay_event(state, line[:-1], count)
            digest.update(line)
            if earlier is not None and encode(checkpoint(trust, count, digest.hexdigest())) == encode(earlier):
                found_earlier = True
    need(count > 0 and encode(checkpoint(trust, count, digest.hexdigest())) == encode(expected),
         "history differs from selected checkpoint")
    need(found_earlier, "previously retained journal prefix differs")
    return {"verified": True, "events": count, **state.summary()}

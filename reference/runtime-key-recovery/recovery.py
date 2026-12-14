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
import tempfile
import uuid

from revocation_sample import add_sample_path

add_sample_path()
from contract import (VerificationUnavailable, b64, decode, encode, exact, integer, need, openssl,
                      raw_to_der, safe_read, sha, time_microseconds, unb64, unurl64)
from status_migration import (ES, PQ, P256_ORDER, PQ_SIGNATURE_BYTES, check_es256_scalars,
                              parse_jws, pq_verify, public_key)
from read_migration_evidence import ReaderUnsupported
from predecessor import PREDECESSOR_PINS, STRUCTURE_ONLY, VERIFIED_REPLAY, check_predecessor, verify_predecessor
from admission import evaluate
from demo_contract import RUNTIME

PROFILE = "local-runtime-key-recovery-v1"
PQ_PROFILE = "local-runtime-key-recovery-ml-dsa-65-v1"
STATUS = "vate-recovery-key-status+jws"
GRANT = "vate-runtime-key-replacement+jws"
ENROLL_PROOF = "vate-replacement-possession+jws"
PERMIT = "vate-recovery-action-permit+jws"
ACTION_PROOF = "vate-recovery-action-possession+jws"
AGENT = "urn:vate:demo:requester"  # Actor in the reused file-set admission.
# The refusal at each signature gate. A failing gate is observable, even
# when the history cannot tell signature failure from a bad payload.
SIGNATURE_REFUSAL = {
    STATUS: "status_invalid", GRANT: "recovery_approval_invalid",
    ENROLL_PROOF: "replacement_possession_invalid", ACTION_PROOF: "runtime_possession_invalid",
    PERMIT: "action_permit_invalid",
}
WINDOW = 60
MAX_EVENT = 1024 * 1024
MAX_JSON_DEPTH = 32  # Maximum number of nested objects/arrays in an operation or signed payload.
JOURNAL_FORMAT = 2  # Source status commits separately before submissions and registrations.


def key_hash(pem, alg=ES):
    need(isinstance(pem, str) and len(pem) <= 4096, "invalid public key")
    return public_key(pem.encode("ascii"), alg)["value"]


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


def opening_format(data, previous, profile):
    if "journal_format" in data:
        need(integer(data["journal_format"]) == JOURNAL_FORMAT, "unknown journal format")
        return JOURNAL_FORMAT
    need(profile == PROFILE and previous == 1, "journal format downgrade")
    return 1


def _parse_signed(raw, purpose, alg):
    """A malformed signed input can be evidence of a correct refusal."""
    if not isinstance(raw, str) or len(raw) > 65536:
        return None
    try:
        message = parse_jws(raw.encode("ascii"), purpose, general=False)
        entry = message.entries[0]
        signature = unurl64(entry.signature)
        need(alg in (ES, PQ) and entry.alg == alg, "signature outside selected algorithm")
        if not isinstance(message.payload, dict):
            return None
        check_json_depth(message.payload)
        if alg == PQ:
            need(len(signature) == PQ_SIGNATURE_BYTES, "invalid ML-DSA-65 signature size")
        else:
            check_es256_scalars(signature)
        return message
    except ValueError:
        return None


def signed(raw, pem, purpose, alg=ES):
    """Verify the original signing input under the algorithm selected for this role."""
    message = _parse_signed(raw, purpose, alg)
    if message is None:
        return None
    entry = message.entries[0]
    signature = unurl64(entry.signature)
    try:
        if alg == PQ:
            verdict = pq_verify(message.signing_input(entry), signature, pem.encode("ascii"))
            if verdict == "unsupported":
                raise ReaderUnsupported(PQ)
            return message.payload if verdict == "valid" else None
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
        fields = {"profile", "lineage", "agent", "runtime", "receiver", "provider", "resource",
                  "policy", "initial_key", "status_authority", "recovery_authority", "permit_authority"}
        self.profile = data.get("profile") if isinstance(data, dict) else None
        self.operational_alg = PQ if self.profile == PQ_PROFILE else ES
        exact(data, fields | ({"predecessor"} if self.profile == PQ_PROFILE else set()))
        need(self.profile in (PROFILE, PQ_PROFILE) and data["agent"] == AGENT and data["runtime"] == RUNTIME,
             "unsupported agent/runtime or profile")
        token(data["lineage"])
        for name in ("provider", "receiver", "resource"):
            need(isinstance(data[name], str) and 0 < len(data[name]) <= 256, "invalid receiver scope")
        previous = data.get("predecessor")
        self.has_predecessor = previous is not None
        if self.has_predecessor:
            exact(previous, PREDECESSOR_PINS)
            need(all(is_hash(digest) for digest in previous.values()), "invalid predecessor checkpoint")
        self.initial_alg = ES if self.has_predecessor else self.operational_alg
        self.initial_pem = data["initial_key"]
        self.initial = key_hash(self.initial_pem, self.initial_alg)
        self.authorities = frozenset(key_hash(data[name], self.operational_alg) for name in
                                     ("status_authority", "recovery_authority", "permit_authority"))
        need(len(self.authorities) == 3 and self.initial not in self.authorities, "keys must have distinct roles")

    @property
    def data(self):
        """Give callers a copy; later policy edits cannot change the digest-selected inputs."""
        return decode(self.raw)

    def runtime_alg(self, pem):
        # Only the selected, already-revoked predecessor may prove possession with ES256
        # under the ML-DSA profile. A proposed successor cannot choose its own algorithm.
        return self.initial_alg if pem == self.initial_pem else self.operational_alg

    def runtime_key(self, pem):
        return key_hash(pem, self.runtime_alg(pem))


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


def enrollment_id(grant_digest, proof, now):
    return sha(encode({"grant_sha256": grant_digest, "proof_sha256": sha(proof.encode("ascii")),
                       "registered_at": now}))


class _Challenges:
    """Bind challenges to their issuing boot and consume each known nonce once."""

    def __init__(self):
        self.tickets = {}

    def issue(self, data, boot, context, store_id, generation, enrollment, now):
        exact(data, {"nonce", "purpose", "boot"})
        nonce = token(data["nonce"])
        need(data["boot"] == boot and data["purpose"] in ("recovery", "operation") and
             nonce not in self.tickets, "invalid or repeated challenge")
        ticket = {**data, "context": context, "store_id": store_id, "generation": generation,
                  "enrollment": enrollment, "issued_at": now}
        self.tickets[nonce] = ticket
        return ticket

    def take(self, nonce, purpose, boot, generation, now):
        ticket = self.tickets.get(nonce)
        if ticket is None:
            return None
        self.tickets[nonce] = None  # A consumed nonce cannot be issued again.
        if (ticket["purpose"] != purpose or ticket["boot"] != boot or
                ticket["generation"] != generation or now >= ticket["issued_at"] + WINDOW):
            return None
        return ticket


def request_key(trust, data):
    # A rejected attempt can itself be a well-formed history entry.
    try:
        return trust.runtime_key(data["public_key"])
    except ValueError:
        return None


def check_observation(data, key, source, index):
    if key is None:
        need(data["status_event"] is None, "invalid key has a status observation")
    else:
        need(source is not None and source.key == key and
             integer(data["status_event"]) == source.index == index - 1, "unbound status observation")


def check_file_readback(operation, files):
    expected = {f["name"]: b64(f["text"].encode("utf-8")) for f in operation["target"]["files"]}
    need(files == expected, "file read-back differs from permitted action")


def link_effect(data, acceptances, completed, required_index):
    exact(data, {"operation_key", "nonce", "receipt_sha256", "file_bytes"})
    op = data["operation_key"]
    need(isinstance(op, str), "invalid effect operation key")
    accepted = acceptances.get(op)
    need(accepted is not None and op not in completed and data["nonce"] == accepted["nonce"] and
         data["receipt_sha256"] == accepted["receipt_sha256"], "unbound or repeated effect")
    if required_index is not None:
        need(accepted["index"] == required_index, "effect must immediately follow its acceptance")
    check_file_readback(accepted["operation"], data["file_bytes"])
    completed.add(op)
    return {"outcome": "effect_observed", "files": sorted(data["file_bytes"])}


class _Decisions:
    """Recompute enrollment, decisions and consumed operations in receipt order."""
    allow_structural_predecessor = False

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
        self.approved_revocation_sha256 = None
        self.registration_status_event = None
        self.statuses = {}
        self.journal_format = 1
        self.journal_formats = set()
        self.last_observation = None
        self.predecessor = None
        self.challenges = _Challenges()
        self.accepted = {}
        self.completed = set()

    def status(self, raw, claims, now, expected_key=None):
        fields = {"context", "runtime_key", "sequence", "state", "issued_at", "expires_at"}
        if raw is None:
            return "status_unavailable"
        if claims is None or set(claims) != fields:
            return SIGNATURE_REFUSAL[STATUS]
        key = claims["runtime_key"]
        seq, issued, expires = claims["sequence"], claims["issued_at"], claims["expires_at"]
        if (claims["context"] != self.trust.digest or not is_hash(key) or
                (expected_key is not None and key != expected_key) or
                type(seq) is not int or seq < 1 or type(issued) is not int or type(expires) is not int or
                not (0 <= issued <= now and issued < expires <= issued + WINDOW) or
                claims["state"] not in ("active", "suspended", "revoked")):
            return SIGNATURE_REFUSAL[STATUS]
        return self._observe(key, seq, raw, claims, now, expires)

    def _observe(self, key, seq, raw, claims, now, expires):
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
        return self.challenges.take(nonce, purpose, self.boot, len(self.generations) - 1, now)

    def _revocations(self, old):
        status = self.statuses.get(old)
        if status and status.revoked_by and not status.conflict:
            return {status.revoked_by}
        return set()

    def _blocked(self, key, *, include_conflict):
        status = self.statuses.get(key)
        return bool(status and (status.revoked_by or (include_conflict and status.conflict)))

    def _approval_matches(self, old, new, revocations, grant, now):
        if grant is None or not current_window(grant.get("issued_at"), grant.get("expires_at"), now):
            return False
        revocation = grant.get("revocation_sha256")
        if not is_hash(revocation) or revocation not in revocations:
            return False
        expected = approval_claims(self.trust, self.store_id, old, new, revocation,
                                   grant["issued_at"], grant["expires_at"])
        return encode(grant) == encode(expected)

    def _signature_allows(self, purpose):
        # Live inputs reaching this point have already been authenticated.
        return True

    def recover(self, data, checked, now, observed):
        ticket = self.take_ticket(data["nonce"], "recovery", now)
        if ticket is None:
            return {"outcome": "challenge_unavailable"}
        if len(self.generations) != 1:
            return {"outcome": "replacement_already_registered"}
        old, new = self.generations[0], checked["key"]
        revocations = self._revocations(old)
        if not revocations:
            return {"outcome": "confirmed_revocation_required"}
        if new is None or new == old or new in self.trust.authorities:
            return {"outcome": "replacement_key_ineligible"}
        if self._blocked(new, include_conflict=True):
            return {"outcome": "replacement_key_ineligible"}
        grant = checked["grant"]
        if not self._approval_matches(old, new, revocations, grant, now):
            return {"outcome": SIGNATURE_REFUSAL[GRANT]}
        revocation = grant["revocation_sha256"]
        grant_digest = sha(data["grant"].encode("ascii"))
        if (encode(checked["proof"]) != encode(possession(ticket, new, grant_sha256=grant_digest))
                or not self._signature_allows(ENROLL_PROOF)):
            return {"outcome": SIGNATURE_REFUSAL[ENROLL_PROOF]}
        if self.journal_format == JOURNAL_FORMAT and observed != "active":
            return {"outcome": observed}
        self.generations.append(new)
        self.recovery_grant_sha256 = grant_digest
        self.approved_revocation_sha256 = grant["revocation_sha256"]
        self.registration_status_event = data.get("status_event")
        # A fresh permit identifies this receiver's actual enrollment, including
        # the successor's proof on this particular receiver nonce.
        self.enrollment = enrollment_id(grant_digest, data["proof"], now)
        self.enrolled_at = now
        return {"outcome": "replacement_registered", "generation": 1, "key": new,
                "revocation_sha256": revocation, "grant_sha256": grant_digest, "enrollment": self.enrollment}

    def submit(self, data, checked, now, observed, index):
        ticket = self.take_ticket(data["nonce"], "operation", now)
        if ticket is None:
            return {"outcome": "challenge_unavailable"}
        key = checked["key"]
        if key is None:
            return {"outcome": "runtime_key_invalid"}
        operation = data["operation"]
        operation_digest = sha(encode(operation))
        # Preserve format 1's historical byte encoding; format 2 shares the
        # live receiver's ASCII boundary for public keys and compact signatures.
        permit_encoding = "ascii" if self.journal_format == JOURNAL_FORMAT else "utf-8"
        expected = possession(ticket, key, operation_sha256=operation_digest,
                              permit_sha256=sha(data["permit"].encode(permit_encoding)))
        if encode(checked["proof"]) != encode(expected) or not self._signature_allows(ACTION_PROOF):
            return {"outcome": SIGNATURE_REFUSAL[ACTION_PROOF]}
        if self._blocked(key, include_conflict=False):
            return {"outcome": "key_revoked"}
        if key != self.generations[-1]:
            return {"outcome": "runtime_key_not_enrolled"}
        if observed != "active":
            return {"outcome": observed}
        result = self._permit_result(checked["permit"], ticket, key, operation, expected["permit_sha256"], now)
        if result is None or not self._signature_allows(PERMIT):
            return {"outcome": SIGNATURE_REFUSAL[PERMIT]}
        if result["outcome"] != "accepted":
            return result
        op = operation["operation_key"]
        if op in self.accepted:
            result["outcome"] = "operation_already_accepted"
            return result
        if self.predecessor is not None and op == self.predecessor["operation_key"]:
            original_digest = self.predecessor["operation_sha256"]
            if operation_digest != original_digest:
                return {"outcome": "predecessor_operation_mismatch",
                        "expected_operation_sha256": original_digest, "submitted_operation_sha256": operation_digest}
        self.accepted[op] = {"index": index, "operation": operation, "key": key, "generation": ticket["generation"],
                             "receipt_sha256": result["receipt_sha256"], "nonce": data["nonce"]}
        return result

    def _permit_result(self, claims, ticket, key, operation, permit_digest, now):
        """Return None when the claims alone can explain an invalid permit."""
        if claims is None or set(claims) != {"context", "store_id", "generation", "enrollment", "runtime_key", "permit"}:
            return None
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
            permit_uri = "urn:vate:demo:recovery:action-permit:" + permit_digest + ":permit"
            auth = evaluate(operation, permit, self.trust.data["policy"], resource=self.trust.data["resource"],
                            permit_uri=permit_uri, evaluated_at=timestamp(now))
        except (ValueError, KeyError, TypeError, OverflowError):
            return None
        receipt = decode(auth.receipt)
        allowed = receipt["decision"]["outcome"] == "allow" and auth.effective == encode(operation)
        return {"outcome": "accepted" if allowed else "action_not_allowed",
                "admission_receipt": b64(auth.receipt), "receipt_sha256": sha(auth.receipt)}

    def request_status(self, kind, data, checked, now, index):
        key = checked["key"]
        if self.journal_format == 1:
            # Older registrations did not record a lookup. Older submissions
            # retained their signed notice even when their challenge was unusable.
            if kind == "submit" and key is not None:
                return self.status(data["status"], checked["status"], now, expected_key=key)
            return None
        source = self.last_observation
        check_observation(data, key, source, index)
        if key is None:
            return None
        return source.at(now)

    def apply(self, kind, data, checked, now, index):
        need(integer(now) >= self.at, "clock moved backwards")
        self.at = now
        if kind == "open":
            self.journal_format = check_open_input(data, self.trust, index, self.journal_format,
                                                   self.store_id, self.boots)
            if "predecessor" in data:
                previous = checked["predecessor"]
                verification = previous.get("verification")
                need(verification == VERIFIED_REPLAY or
                     (self.allow_structural_predecessor and verification == STRUCTURE_ONLY),
                     "predecessor replay required")
                need(now >= previous["last_checked_at"], "recovery starts before predecessor checkpoint")
                self.statuses[self.trust.initial] = KeyStatus(revoked_by=previous["revocation_sha256"])
                self.predecessor = previous
            self.store_id = data["store_id"]
            self.boot = data["boot"]
            self.boots.add(self.boot)
            self.journal_formats.add(self.journal_format)
            return {"outcome": "opened"}
        need(self.boot is not None, "missing initial receiver event")
        if kind == "challenge":
            return self.challenges.issue(data, self.boot, self.trust.digest, self.store_id,
                                         len(self.generations) - 1, self.enrollment, now)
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
            return self.submit(data, checked, now, observed, index)
        need(kind == "effect", "unknown event kind")
        required_index = index - 1 if self.journal_format == JOURNAL_FORMAT else None
        return link_effect(data, self.accepted, self.completed, required_index)

    def _summary(self):
        generations = [{"generation": i, "runtime_key": key,
                        "revocation_sha256": self.statuses.get(key, KeyStatus()).revoked_by}
                       for i, key in enumerate(self.generations)]
        if self.trust.profile == PQ_PROFILE:
            for entry in generations:
                entry["algorithm"] = self.trust.initial_alg if entry["generation"] == 0 else self.trust.operational_alg
        if len(generations) > 1:
            replacement = generations[1]
            replacement.update(grant_sha256=self.recovery_grant_sha256, enrollment=self.enrollment,
                               registration_status_evidence="not_recorded")
            if self.registration_status_event is not None:
                replacement.update(registration_status_evidence="verified_active",
                                   registration_status_event=self.registration_status_event)
        operations = {op: {"generation": v["generation"], "receipt_sha256": v["receipt_sha256"],
                           "outcome": "effect_observed" if op in self.completed else "accepted_effect_unknown"}
                      for op, v in self.accepted.items()}
        if self.predecessor is not None:
            need(self.predecessor.get("verification") == VERIFIED_REPLAY, "predecessor replay required")
            op = self.predecessor["operation_key"]
            if op in operations:
                operations[op]["operation_sha256"] = sha(encode(self.accepted[op]["operation"]))
        return {"journal_formats": sorted(self.journal_formats), "generations": generations,
                **({"predecessor": self.predecessor} if self.predecessor else {}), "operations": operations}


class History(_Decisions):
    """Receiver state. Only authenticated events feed the live store and its cache."""

    def summary(self):
        return self._summary()


def check_open_input(data, trust, index, previous_format, store_id, boots):
    """Check receiver identity and restart continuity without authenticating the predecessor."""
    fields = {"boot", "context", "store_id"}
    if index == 1 and trust.has_predecessor:
        fields.add("predecessor")
    if "journal_format" in data:
        fields.add("journal_format")
    exact(data, fields)
    journal_format = opening_format(data, previous_format, trust.profile)
    boot, store = token(data["boot"]), token(data["store_id"])
    need(data["context"] == trust.digest and boot not in boots, "invalid receiver instance")
    need(store_id in (None, store), "different store in same journal")
    return journal_format


def check_request_input(kind, data, journal_format):
    need(kind in ("recover", "submit"), "unknown event kind")
    fields = {"nonce", "public_key", "proof"}
    fields |= {"grant"} if kind == "recover" else {"permit", "operation"}
    if journal_format == JOURNAL_FORMAT:
        exact(data, fields | {"status_event"})
        text_fields = ("public_key", "proof", "grant" if kind == "recover" else "permit")
        need(all(isinstance(data[name], str) and data[name].isascii() for name in text_fields),
             "key, proof and authorization must be ASCII text")
        if kind == "submit":
            need(isinstance(data["operation"], dict), "operation must be an object")
            check_json_depth(data["operation"])
    else:
        exact(data, fields if kind == "recover" else fields | {"status"})
    token(data["nonce"])


def check_status_input(kind, data, journal_format):
    exact(data, {"status", "key"} if kind == "source_status" else {"status"})
    if kind == "source_status":
        need(journal_format == JOURNAL_FORMAT and is_hash(data["key"]), "invalid status observation")
    if journal_format == JOURNAL_FORMAT:
        need(data["status"] is None or (isinstance(data["status"], str) and data["status"].isascii()),
             "invalid status input")


def authenticate(trust, kind, data, journal_format, *, event_at=None):
    """Check originals before sampling decision time; replay checks the same raw signatures."""
    return _originals(trust, kind, data, journal_format, event_at, signed, verify_predecessor)


def _originals(trust, kind, data, journal_format, event_at, signature, predecessor):
    """Bind the same originals, selected roles and algorithms in both passes."""
    if kind == "open" and isinstance(data, dict) and "predecessor" in data:
        need(trust.has_predecessor, "unexpected predecessor")
        return {"predecessor": predecessor(trust.data, data["predecessor"], opened_at=event_at)}
    if kind in ("open", "challenge", "effect"):
        return {}
    if kind in ("status", "source_status"):
        check_status_input(kind, data, journal_format)
        return {"status": signature(data["status"], trust.data["status_authority"], STATUS, trust.operational_alg)}
    check_request_input(kind, data, journal_format)
    key = request_key(trust, data)
    purpose = ENROLL_PROOF if kind == "recover" else ACTION_PROOF
    pem = data["public_key"]
    proof = signature(data["proof"], pem, purpose, trust.runtime_alg(pem)) if key is not None else None
    if kind == "recover":
        grant = signature(data["grant"], trust.data["recovery_authority"], GRANT, trust.operational_alg)
        return {"key": key, "proof": proof, "grant": grant}
    need(isinstance(data["permit"], str), "invalid permit input")
    checked = {"key": key, "proof": proof,
               "permit": signature(data["permit"], trust.data["permit_authority"], PERMIT, trust.operational_alg)}
    if journal_format == 1:
        checked["status"] = signature(data["status"], trust.data["status_authority"], STATUS, ES)
    return checked


def event_envelope(raw, index):
    """Independent syntax checks; no stored decision becomes trusted here."""
    need(len(raw) <= MAX_EVENT, "oversized event")
    event = decode(raw)
    exact(event, {"index", "kind", "at", "input", "result"})
    need(type(event["index"]) is int and event["index"] == index, "missing or reordered event")
    need(type(event["kind"]) is str and event["kind"] in
         ("open", "challenge", "status", "source_status", "recover", "submit", "effect"), "unknown event kind")
    integer(event["at"])
    need(isinstance(event["input"], dict) and isinstance(event["result"], dict), "invalid event envelope")
    return event


def replay_event(state, raw, index):
    event = event_envelope(raw, index)
    checked = authenticate(state.trust, event["kind"], event["input"], state.journal_format, event_at=event["at"])
    derived = state.apply(event["kind"], event["input"], checked, event["at"], index)
    need(encode(derived) == encode(event["result"]), "recorded decision differs from replay")


def checkpoint(trust, count, digest):
    return {"profile": trust.profile, "selection_sha256": trust.digest, "events": count, "journal_sha256": digest}


@dataclass
class _UnrecordedStatus:
    """Bounds for a format-1 inline notice whose adoption is hidden by an earlier refusal."""
    versions: dict = field(default_factory=dict)  # signed original -> (sequence, payload identity)
    first: set = field(default_factory=set)      # possible first revocation originals
    must_be_revoked: bool = False
    must_conflict: bool = False
    replacement_blocked: bool = False
    freshness: list = field(default_factory=list)

    def include(self, known, digest, seq, claims):
        if digest not in self.versions:
            self.freshness.append((digest, seq))
        self.versions[digest] = (seq, sha(encode(claims)))
        if not known.revoked_by and not self.must_be_revoked and claims["state"] == "revoked":
            self.first.add(digest)

    def require_higher(self, seq):
        # An unexpired stale notice needs a higher sequence already present
        # at this point. Later exclusions apply to the whole history.
        self.freshness.append((None, seq))

    def check_freshness(self):
        highest = 0
        for digest, seq in self.freshness:
            if digest is None:
                need(highest > seq, "no earlier higher status sequence")
            elif digest in self.versions:
                highest = max(highest, seq)

    def could_conflict(self, known):
        versions = {}
        for seq, identity in self.versions.values():
            if known.versions.get(seq, identity) != identity or versions.setdefault(seq, identity) != identity:
                return True
        return False

    def incompatible(self, known, maximum=None):
        return [digest for digest, (seq, identity) in self.versions.items()
                if known.versions.get(seq, identity) != identity or (maximum is not None and seq > maximum)]

    def candidates(self, confirmed):
        # Once an earlier guard required revocation, no later notice can be first.
        return self.first if self.must_be_revoked else self.first | confirmed


class _JournalClaims(_Decisions):
    """Check reachability without authenticating any claimed decision.

    Each signed original has one signature result under the same role,
    algorithm and key. Time, scope and request binding can differ at each
    use. No inferred state enters a live receiver.
    """
    allow_structural_predecessor = True

    def __init__(self, trust):
        super().__init__(trust)
        self.uncertain = {}
        self.status_verdicts = {}
        self.hidden = {}
        self.signatures = {}
        self.verdicts = {}
        self.refused_approvals = {}

    def _require_verdict(self, digest, valid):
        need(self.status_verdicts.setdefault(digest, valid) == valid, "inconsistent status signature result")
        if not valid and digest in self.hidden:
            possible = self.hidden.pop(digest)
            possible.versions.pop(digest)
            possible.first.discard(digest)
            need(not possible.must_be_revoked or possible.first, "no possible first revocation")

    def signature(self, raw, pem, purpose, alg):
        message = _parse_signed(raw, purpose, alg)
        if message is None:
            return None
        if purpose == STATUS:
            # Defer the inference until status() has checked the context.
            return None if self.status_verdicts.get(sha(raw.encode("ascii"))) is False else message.payload
        self._identify(raw, pem, purpose, alg)
        return message.payload

    def _identify(self, raw, pem, purpose, alg):
        self.signatures[purpose] = (alg, key_hash(pem, alg), purpose, sha(raw.encode("ascii")))

    def _record_signature(self, purpose, valid):
        identity = self.signatures[purpose]
        need(self.verdicts.setdefault(identity, valid) == valid, "inconsistent signature result")
        if valid and identity in self.refused_approvals:
            possible, digest = self.refused_approvals.pop(identity)
            possible.first.discard(digest)
            need(possible.first, "no possible first revocation")

    def _signature_allows(self, purpose):
        # Infer a verdict only at a reached gate whose payload checks pass.
        # A wrong binding or an earlier refusal says nothing about the signature.
        valid = self.outcome != SIGNATURE_REFUSAL[purpose]
        self._record_signature(purpose, valid)
        return valid

    def predecessor_facts(self, selection, originals, *, opened_at):
        return check_predecessor(selection, originals, opened_at=opened_at)

    def _exclude(self, digests):
        for digest in digests:
            self._require_verdict(digest, False)

    def _observe(self, key, seq, raw, claims, now, expires):
        digest = sha(raw.encode("ascii"))
        possible = self.uncertain.get(key)
        known = self.statuses.setdefault(key, KeyStatus())
        # Only format 1 can hide the lookup behind an earlier decision. Even
        # a previously verified original says nothing about *passing* a guard
        # the submit never reached. Still apply any known status change.
        early = self.inline and self.outcome in ("challenge_unavailable", "runtime_possession_invalid",
                                                "runtime_key_not_enrolled")
        sticky = self.inline and self.outcome == "key_revoked" and (known.revoked_by or (possible and possible.first))
        if (early or sticky) and digest not in self.status_verdicts:
            possible = self.uncertain.setdefault(key, _UnrecordedStatus())
            possible.include(known, digest, seq, claims)
            self.hidden[digest] = possible
            return None
        if self.outcome == SIGNATURE_REFUSAL[STATUS]:
            self._require_verdict(digest, False)
            return self.outcome
        self._require_verdict(digest, True)
        result = super()._observe(key, seq, raw, claims, now, expires)
        if possible is None or early or result == "key_revoked":
            return result
        if self._blocked(key, include_conflict=False):
            return "key_revoked"
        if possible.must_conflict or (self.outcome == "status_conflict" and possible.could_conflict(known)):
            possible.must_conflict = True
            return "status_conflict"
        if result == "status_conflict":
            return result
        # Reaching freshness rules out conflict. A current result also
        # excludes an earlier, higher sequence for the same key.
        stale = self.outcome == "status_stale"
        self._exclude(possible.incompatible(known, None if stale else seq))
        if stale and result != "status_stale":
            possible.require_higher(seq)
            return "status_stale"
        return result

    def _revocations(self, old):
        confirmed = super()._revocations(old)
        possible = self.uncertain.get(old)
        if not possible:
            return confirmed
        known = self.statuses[old]
        if known.conflict or possible.must_conflict:
            return set()
        if self.outcome == "confirmed_revocation_required":
            conflict = possible.could_conflict(known)
            if confirmed or possible.must_be_revoked:
                if not conflict:
                    return possible.candidates(confirmed)
                # Revocation is certain, so only an irreversible conflict
                # can explain why the guard refused it.
                possible.must_conflict = True
            elif not conflict:
                self._exclude(possible.first.copy())
            return set()
        self._exclude(possible.incompatible(known))
        possible.first = possible.candidates(confirmed)
        possible.must_be_revoked = bool(possible.first)
        return possible.first

    def _approval_matches(self, old, new, revocations, grant, now):
        if not super()._approval_matches(old, new, revocations, grant, now):
            return False
        digest = grant["revocation_sha256"]
        possible = self.uncertain.get(old)
        if self.outcome == SIGNATURE_REFUSAL[GRANT] and len(revocations) > 1:
            # Either the signature failed or the approval cites the wrong
            # first revocation. Do not discard a candidate on a guess.
            identity = self.signatures[GRANT]
            if self.verdicts.get(identity):
                possible.first.discard(digest)
            elif identity not in self.verdicts:
                self.refused_approvals[identity] = (possible, digest)
            return False
        if not self._signature_allows(GRANT):
            return False
        if possible is not None:
            need(digest in possible.first, "inconsistent first revocation")
            # Reaching the possession check already fixes the approved original,
            # even if the replacement is never registered.
            self._require_verdict(digest, True)
            # The insertion order is the order of the first eligible lookups.
            # Anything earlier would have been the first revocation instead.
            for earlier in list(possible.versions):
                if earlier == digest:
                    break
                if earlier in possible.first:
                    self._require_verdict(earlier, False)
            possible.first = {digest}
        return True

    def _blocked(self, key, *, include_conflict):
        if super()._blocked(key, include_conflict=include_conflict):
            return True
        possible = self.uncertain.get(key)
        if possible is None:
            return False
        if possible.must_be_revoked or (include_conflict and (possible.must_conflict or possible.replacement_blocked)):
            return True
        if include_conflict:
            known = self.statuses[key]
            if self.outcome == "replacement_key_ineligible":
                possible.replacement_blocked = bool(possible.first or possible.could_conflict(known))
                return possible.replacement_blocked
            self._exclude(possible.incompatible(known))
        if self.outcome == "key_revoked" and possible.first:
            possible.must_be_revoked = True
            return True
        # Reaching the next guard rules out any earlier eligible revocation.
        self._exclude(possible.first.copy())
        return False

    def check(self, event):
        kind, data, result = event["kind"], event["input"], event["result"]
        self.signatures.clear()
        self.outcome = result.get("outcome")
        self.inline = self.journal_format == 1 and kind == "submit"
        checked = _originals(self.trust, kind, data, self.journal_format, event["at"],
                             self.signature, self.predecessor_facts)
        derived = self.apply(kind, data, checked, event["at"], event["index"])
        need(encode(result) == encode(derived), "recorded decision differs from replay")


class _JournalReplay(_JournalClaims):
    """Start afresh. A pending check allows only further contradiction checks."""
    def __init__(self, trust):
        super().__init__(trust)
        self.pending = None

    def signature(self, raw, pem, purpose, alg):
        try:
            claims = signed(raw, pem, purpose, alg)
        except (ReaderUnsupported, VerificationUnavailable) as exc:
            self.pending = self.pending or exc
            return super().signature(raw, pem, purpose, alg)
        if isinstance(raw, str) and raw.isascii():
            if purpose == STATUS:
                self._require_verdict(sha(raw.encode("ascii")), claims is not None)
            else:
                self._identify(raw, pem, purpose, alg)
                self._record_signature(purpose, claims is not None)
        return claims

    def predecessor_facts(self, selection, originals, *, opened_at):
        try:
            return verify_predecessor(selection, originals, opened_at=opened_at)
        except (ReaderUnsupported, VerificationUnavailable) as exc:
            self.pending = self.pending or exc
            return super().predecessor_facts(selection, originals, opened_at=opened_at)

    def finish(self):
        if self.pending is not None:
            raise self.pending
        return self._summary()


def _scan_journal(stream, state, expected, earlier):
    """Check the retained byte digests, optionally replaying the very same lines."""
    digest, count = hashlib.sha256(), 0
    while line := stream.readline(MAX_EVENT + 2):
        need(line.endswith(b"\n") and len(line) <= MAX_EVENT + 1, "incomplete or oversized event")
        count += 1
        need(count <= expected["events"], "history exceeds selected checkpoint")
        digest.update(line)
        if earlier is not None and count == earlier["events"]:
            need(digest.hexdigest() == earlier["journal_sha256"], "previously retained journal prefix differs")
        state.check(event_envelope(line[:-1], count))
    need(count == expected["events"] and digest.hexdigest() == expected["journal_sha256"],
         "history differs from selected checkpoint")
    for possible in state.uncertain.values():
        possible.check_freshness()
    return count


def read_journal(source, trust, expected, *, earlier=None, migration_export=None):
    """Verify a journal, optionally checking an earlier prefix or a retained migration export."""
    pins = (expected,) if earlier is None else (expected, earlier)
    for pin in pins:
        exact(pin, {"profile", "selection_sha256", "events", "journal_sha256"})
        need(pin["profile"] == trust.profile and pin["selection_sha256"] == trust.digest and
             integer(pin["events"]) > 0 and is_hash(pin["journal_sha256"]), "invalid receiver checkpoint")
    if earlier is not None:
        need(earlier["events"] < expected["events"] or earlier == expected,
             "previously retained checkpoint cannot be a prefix")
    # Reject input mistakes that can be established even when a verifier is unavailable.
    # Retain the pinned bytes for the comparison with the signed approval after replay.
    export_raw = None
    if migration_export is not None:
        need(trust.has_predecessor, "a migration export requires a cutover journal")
        export_raw = safe_read(migration_export)
        need(sha(export_raw) == trust.data["predecessor"]["evidence_sha256"], "different migration export")
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        need(stat.S_ISREG(os.fstat(fd).st_mode), "journal must be a regular file")
        # Detect transfer damage before invoking any verifier. Check both pins
        # again during replay in case the open file changes between passes.
        claims = _JournalClaims(trust)
        _scan_journal(stream, claims, expected, earlier)
        if export_raw is not None:
            need(claims.approved_revocation_sha256 is not None,
                 "the requested comparison needs a registered replacement")
        del claims
        stream.seek(0)
        state = _JournalReplay(trust)
        count = _scan_journal(stream, state, expected, earlier)
    result = {"verified": True, "events": count, **state.finish()}
    if export_raw is not None:
        need(state.predecessor is not None and state.approved_revocation_sha256 is not None,
             "a cutover journal with a registered replacement is required")
        # Replay authenticated this exact export and its one adopted revoked notice.
        notice, = (e["body"] for e in decode(export_raw)["events"] if e["kind"] == "status"
                   and e["body"]["assessment"]["notice"]["state"] == "revoked")
        notice_digest = sha(unb64(notice["raw"]))
        need(notice_digest == state.approved_revocation_sha256, "approval names a different revocation")
        result["cutover_revocation"] = {"notice_sha256": notice_digest,
                                        "approved_revocation_sha256": state.approved_revocation_sha256}
    return result

"""Read an exported local record against a separately selected receiver contract.

Does not import Provider, open its DB, or perform file effects. A producer's event
history is local evidence, not independent timestamping or a tamper-proof audit log.

The record is read with the rules of the profile the receiver selected. Passing
``--policy`` selects ``local-runtime-status-migration-demo-v1``; without it the
record must be ``local-runtime-revocation-demo-v1``. A record or anchor of the
other profile is reported as ``profile_mismatch`` and is not read.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import re
import stat
import sys

from contract import (PROFILE, PROOF_TYP, STATUS_TYP, VERIFICATION_ERRORS, VerificationUnavailable,
                      decode, encode, exact, integer, need, safe_read, sha, unb64, unurl64)
from profiles import MIGRATION_PROFILE, anchor_profile, bundle_profile
from status_migration import (check_es256_scalars, check_proof_outage_input, decision_reason, parse_es256,
                              refusal_before_output, verify_jws)
from legacy_selection import SelectionInputs


class StatusSignatures:
    """Compare definite results within one history. Agreement never authenticates a notice."""

    def __init__(self):
        self.results = {}

    def require(self, key, compact, valid):
        # The compact entry binds the protected algorithm, payload and exact signature.
        identity = (key, compact)
        need(self.results.setdefault(identity, valid) == valid, "inconsistent status signature result")

    def observe_attempts(self, compact, row):
        tried = row["tried"]
        # Only an invalid signature advances the verifier to the next key.
        for key in tried[:-1]:
            self.require(key, compact, False)
        if row["result"] in ("valid", "invalid"):
            self.require(tried[-1], compact, row["result"] == "valid")


class ReaderChecks:
    """Collect unresolved checks by role without substituting an unselected key."""

    def __init__(self, inputs):
        self.keys, self.pending = inputs.resolve_keys()

    def finish(self):
        if self.pending:
            raise next((exc for exc in self.pending
                        if getattr(exc, "code", None) != "legacy_key_encoding_unresolved"), self.pending[0])


def check_decision(selected, checks, body, attempt, proof, accepted, clock_bad, state, status, missing):
    """Test reachability before verification and reproduce the same decision afterwards."""
    now = body["checked_at"]
    try:
        parsed = parse_es256(proof, PROOF_TYP)
        check_es256_scalars(unurl64(parsed.entries[0].signature))
        # A different attempt cannot authorize this one, even with a good signature.
        selected.proof_at(parsed, attempt, now)
        valid = None
        if checks is not None and "runtime" in checks.keys:
            try:
                verify_jws(proof, checks.keys["runtime"], PROOF_TYP)
                valid = True
            except VerificationUnavailable as exc:
                checks.pending.append(exc)
    except ValueError:
        valid = False
    # With matching claims but an unknown signature, either proof result
    # remains possible. Earlier guards still take precedence in both cases.
    refusal = refusal_before_output(
        selected, attempt, now, accepted=accepted, clock_bad=clock_bad,
        proof_valid=valid if valid is not None else body["reason"] != "proof_invalid",
        state=state, status=status, missing_reason=missing)
    reason = decision_reason(refusal, body["output_before_acceptance"])
    need(body["reason"] == reason, "decision reason inconsistent with bound evidence")
    return reason


def _configuration(raw, selected_raw, anchor_raw):
    """Check retained references and configuration before invoking key verifiers."""
    anchor = decode(anchor_raw)
    exact(anchor, {"store_id", "selection_sha256", "db_dev", "db_ino"})
    need(anchor["selection_sha256"] == sha(selected_raw), "anchor selection mismatch")
    bundle = decode(raw)
    exact(bundle, {"profile", "store_id", "selection", "selection_sha256", "events", "acceptance", "native",
                   "observation", "worker_fenced", "file_bytes"})
    need(bundle["profile"] == PROFILE and unb64(bundle["selection"]) == selected_raw and
         bundle["selection_sha256"] == sha(selected_raw), "selection substitution")
    need(bundle["worker_fenced"] is True, "unfenced observation")
    need(type(bundle["store_id"]) is str and bundle["store_id"], "missing store identity")
    need(bundle["store_id"] == anchor["store_id"], "store substitution")
    events = bundle["events"]
    need(isinstance(events, list) and events, "missing event history")
    return bundle, SelectionInputs(selected_raw)


def check_inputs(raw: bytes, selected_raw: bytes, anchor_raw: bytes):
    bundle, inputs = _configuration(raw, selected_raw, anchor_raw)
    _walk(bundle, inputs, None)
    return bundle, inputs


def verify(raw: bytes, selected_raw: bytes, anchor_raw: bytes) -> dict:
    bundle, inputs = check_inputs(raw, selected_raw, anchor_raw)
    checks = ReaderChecks(inputs)
    result = _walk(bundle, inputs, checks)
    checks.finish()
    return {"verified": True, "raw_sha256": sha(raw), **result}


def _status(selected, checks, raw, now, recorded, signatures):
    """An otherwise eligible pull must have a status event exactly when its signature verifies."""
    try:
        parsed = parse_es256(raw, STATUS_TYP)
        check_es256_scalars(unurl64(parsed.entries[0].signature))
        selected.status_at(parsed, now)
    except ValueError:
        if recorded:
            raise
        return None  # The input or decision time alone explains the rejection.

    signatures.require(selected.data["authority_spki_sha256"], raw, recorded)
    if checks is not None and "authority" in checks.keys:
        try:
            verify_jws(raw, checks.keys["authority"], STATUS_TYP)
        except VerificationUnavailable as exc:
            checks.pending.append(exc)
        except ValueError:
            if recorded:
                raise
        else:
            need(recorded, "missing authenticated pull event")
    return parsed if recorded else None


def _walk(bundle, selected, checks):
    events = bundle["events"]
    need(isinstance(events[0], dict) and events[0].get("kind") == "initialized", "missing initialization")
    maximum = 0
    signed_identities = {}
    signatures = StatusSignatures()
    revoked = conflict = False
    challenges = {}
    consumed, decisions, used_nonces = set(), set(), set()
    unavailable_count = 0
    accepted = native = None
    status_pulls = {}
    last_time = 0
    clock_bad = False

    def inventory(value):
        need(isinstance(value, list) and len(value) <= 8, "invalid file inventory")
        names = []
        allowed = {x["name"] for x in selected.operation["target"]["files"]}
        for item in value:
            exact(item, {"name", "sha256", "size"})
            need(type(item["name"]) is str and item["name"] in allowed and
                 type(item["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is not None and
                 type(item["size"]) is int and 0 <= item["size"] <= 4096, "invalid file observation")
            names.append(item["name"])
        need(names == sorted(set(names)), "repeated/unordered file inventory")
    for expected_id, event in enumerate(events, 1):
        exact(event, {"id", "kind", "body"})
        need(type(event["id"]) is int and event["id"] == expected_id, "missing/reordered events")
        kind, body = event["kind"], event["body"]
        need(isinstance(body, dict), "invalid event body")
        if status_pulls:
            need(kind in ("decision", "verification_unavailable") and body.get("attempt_id") in status_pulls,
                 "authenticated pull without its transaction outcome")
        if "checked_at" in body or "created" in body:
            at = integer(body.get("checked_at", body.get("created")))
            clock_bad |= at < last_time
            last_time = max(at, last_time)
        if kind == "initialized":
            exact(body, {"store_id", "selection_sha256"})
            need(expected_id == 1 and body["store_id"] == bundle["store_id"] and
                 body["selection_sha256"] == sha(selected.raw), "initialization binding mismatch")
        elif kind == "clock":
            exact(body, {"checked_at", "clock_high", "clock_bad"})
            need(type(body["clock_high"]) is int and body["clock_high"] == last_time and
                 type(body["clock_bad"]) is bool and body["clock_bad"] == clock_bad, "clock history mismatch")
        elif kind == "challenge":
            need(not clock_bad, "challenge issued after clock rollback")
            exact(body, {"attempt_id", "nonce", "created"})
            need(type(body["attempt_id"]) is str and body["attempt_id"] not in challenges and
                 type(body["nonce"]) is str and body["nonce"] not in used_nonces, "repeated challenge")
            challenges[body["attempt_id"]] = body
            used_nonces.add(body["nonce"])
        elif kind == "consumed":
            exact(body, {"attempt_id"})
            a = body["attempt_id"]
            need(a in challenges and a not in consumed, "reused/missing attempt")
            consumed.add(a)
        elif kind == "status":
            exact(body, {"raw", "raw_sha256", "signing_input_sha256", "checked_at", "source", "revoked", "conflict"})
            raw_status = unb64(body["raw"])
            v = _status(selected, checks, raw_status, body["checked_at"], True, signatures)
            need(sha(raw_status) == body["raw_sha256"] and
                 sha(v.signing_input(v.entries[0])) == body["signing_input_sha256"],
                 "status digest mismatch")
            s = v.payload
            version = s["sequence"]
            if version in signed_identities and body["signing_input_sha256"] != signed_identities[version]:
                conflict = True
            signed_identities.setdefault(version, body["signing_input_sha256"])
            maximum = max(maximum, version)
            revoked |= s["state"] == "revoked"
            need(type(body["revoked"]) is bool and body["revoked"] == revoked and
                 type(body["conflict"]) is bool and body["conflict"] == conflict, "terminal state mismatch")
            need(type(body["source"]) is str, "invalid status source")
            if body["source"].startswith("pull:"):
                a = body["source"][5:]
                need(a in consumed and a not in decisions and a not in status_pulls, "unbound/repeated pull")
                status_pulls[a] = (v, body["checked_at"])
            else:
                need(body["source"] == "notification", "unknown status source")
        elif kind in ("decision", "verification_unavailable"):
            extra = {"unavailable_checks"} if kind == "verification_unavailable" else {"reason", "output_before_acceptance"}
            exact(body, {*selected.binding(), "attempt_id", "nonce", "checked_at", "proof",
                         "proof_sha256", "pull", "pull_sha256", "pull_outcome", "status_sequence", "store_id", *extra})
            a = body["attempt_id"]
            need(a in consumed and a not in decisions, "unbound/repeated decision")
            decisions.add(a)
            need(body["nonce"] == challenges[a]["nonce"] and body["store_id"] == bundle["store_id"] and
                 all(body[k] == value for k, value in selected.binding().items()), "decision binding mismatch")
            proof_raw = unb64(body["proof"])
            need(sha(proof_raw) == body["proof_sha256"], "proof original digest mismatch")
            pull_raw = unb64(body["pull"]) if body["pull"] is not None else None
            need(body["pull_sha256"] == (sha(pull_raw) if pull_raw is not None else None), "pull original digest mismatch")
            need(body["pull_outcome"] == ("received" if pull_raw is not None else "unavailable"), "pull observation mismatch")
            need(type(body["status_sequence"]) is int and body["status_sequence"] == maximum, "state version mismatch")
            now = body["checked_at"]
            unavailable = body.get("unavailable_checks", {})
            if kind == "verification_unavailable":
                need(isinstance(unavailable, dict) and 0 < len(unavailable) <= 2 and
                     set(unavailable) <= {"status", "proof"} and
                     all(type(v) is str and v in VERIFICATION_ERRORS for v in unavailable.values()),
                     "invalid verifier availability observation")
            if "status" in unavailable:
                need(pull_raw is not None, "status verifier observation without original")
                parse_es256(pull_raw, STATUS_TYP)
                pulled = None  # This record makes no status-authentication assertion.
            elif a in status_pulls:
                pulled, checked = status_pulls.pop(a)
                need(pulled.raw == pull_raw and checked == now, "substituted pull")
            else:
                pulled = None
                if pull_raw is not None:
                    _status(selected, checks, pull_raw, now, False, signatures)
            need(not status_pulls, "invented authenticated pull event")
            if kind == "verification_unavailable":
                # The historical outage is a provider assertion. Its originals
                # are bound, but neither proof validity nor refusal is claimed.
                if "proof" in unavailable:
                    check_proof_outage_input(proof_raw)
                unavailable_count += 1
                continue
            if body["output_before_acceptance"] is not None:
                inventory(body["output_before_acceptance"])
            expected_reason = check_decision(
                selected, checks, body, challenges[a], proof_raw, accepted is not None, clock_bad,
                {"sequence": maximum, "revoked": revoked, "conflict": conflict},
                pulled.payload if pulled is not None else None, "status_unavailable")
            if expected_reason == "accepted":
                accepted = {"event_id": event["id"], "body": body}
        elif kind == "native":
            need(accepted is not None and native is None, "native result missing acceptance or duplicated")
            exact(body, {"operation_key", "attempt_id", "admission_sha256", "input_sha256", "proof_sha256",
                         "pull_sha256", "acceptance_event_id", "files", "outcome"})
            need(body["acceptance_event_id"] == accepted["event_id"] and all(body[k] == accepted["body"][k]
                 for k in ("operation_key", "attempt_id", "admission_sha256", "input_sha256", "proof_sha256", "pull_sha256")),
                 "native result binding mismatch")
            need(body["outcome"] == "success", "unsupported native result")
            integer(body["acceptance_event_id"])
            inventory(body["files"])
            native = body
        else:
            raise ValueError("unknown event kind")
    need(not status_pulls, "authenticated pull without its transaction outcome")
    if bundle["acceptance"] is not None:
        exact(bundle["acceptance"], {"event_id", "body"})
        integer(bundle["acceptance"]["event_id"])
    need(encode(bundle["acceptance"]) == encode(accepted) and encode(bundle["native"]) == encode(native),
         "summary differs from event originals")
    observation = bundle["observation"]
    exact(observation, {"status", "accepted", "files", "native"})
    need(type(observation["accepted"]) is bool and observation["accepted"] == (accepted is not None) and
         encode(observation["native"]) == encode(native), "acceptance/native observation mismatch")
    operation_files = {x["name"]: x["text"].encode("utf-8") for x in selected.operation["target"]["files"]}
    need(isinstance(bundle["file_bytes"], dict) and set(bundle["file_bytes"]) <= set(operation_files), "unexpected output")
    files = [{"name": name, "sha256": sha(unb64(data)), "size": len(unb64(data))}
             for name, data in sorted(bundle["file_bytes"].items())]
    inventory(observation["files"])
    need(files == observation["files"], "observed file bytes/digest mismatch")
    expected = [{"name": name, "sha256": sha(data), "size": len(data)} for name, data in sorted(operation_files.items())]
    status = "unknown"
    if accepted is None and native is None and files == []:
        status = "not_accepted"
    elif accepted is not None and native is not None and native["files"] == files == expected:
        status = "effect_observed"
    need(observation["status"] == status, "overstated outcome")
    return {"outcome": status, "accepted": accepted is not None,
            "observed_files": len(files), "decisions": len(decisions) - unavailable_count,
            "verification_unavailable": unavailable_count,
            "boundary": "local evidence consistency; clock, verifier/fetch availability and file observations are provider-local assertions, not independent timestamp or completeness proof"}


def invalid_input_path(error):
    if error.errno in (errno.ENOENT, errno.ENOTDIR, errno.EISDIR, errno.ELOOP,
                       errno.ENAMETOOLONG, errno.EACCES, errno.EPERM):
        return True
    # Some systems cannot even open a socket or device for the usual fstat
    # check. A failed open alone says nothing about the type of the input.
    if error.filename is not None:
        try:
            return not stat.S_ISREG(os.lstat(error.filename).st_mode)
        except OSError:
            pass
    return False


@contextmanager
def reader_io():
    """Distinguish storage and resource failures from bad input paths at both reader CLIs."""
    try:
        yield
    except OSError as exc:
        if invalid_input_path(exc):
            raise
        raise VerificationUnavailable("io_failed") from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--selection", required=True, type=Path)
    parser.add_argument("--anchor", required=True, type=Path, help="separately selected store identity")
    parser.add_argument("--policy", type=Path,
                        help="separately selected status policy; selects " + MIGRATION_PROFILE)
    args = parser.parse_args()
    from read_migration_evidence import ReaderUnsupported
    try:
        with reader_io():
            return read_selected(args)
    except ReaderUnsupported as exc:
        # This reader could not check a signature the record relies on. Nothing is confirmed.
        print(encode({"verified": False, "error": "reader_algorithm_unsupported", "algorithm": str(exc)}).decode())
        return 2
    except VerificationUnavailable as exc:
        print(encode({"verified": False, "error": "reader_verification_unavailable",
                      "unavailable": exc.code}).decode())
        return 2
    except (ValueError, TypeError, KeyError, OSError) as exc:
        print(encode({"verified": False, "error": "invalid_evidence_or_input", "detail": str(exc)}).decode())
        return 1


def read_selected(args):
    from read_migration_evidence import verify as verify_migration
    raw, selection, anchor = safe_read(args.bundle), safe_read(args.selection), safe_read(args.anchor)
    selected = PROFILE if args.policy is None else MIGRATION_PROFILE
    found = {}
    for name, read in (("evidence_profile", lambda: bundle_profile(decode(raw))),
                       ("anchor_profile", lambda: anchor_profile(decode(anchor)))):
        try:
            found[name] = read()
        except ValueError:
            pass  # A malformed input is reported by the selected profile's own checks below.
    if any(value != selected for value in found.values()):
        print(encode({"verified": False, "error": "profile_mismatch", "selected_profile": selected,
                      **found}).decode())
        return 2
    if selected == PROFILE:
        print(encode(verify(raw, selection, anchor)).decode())
        return 0
    print(encode(verify_migration(raw, selection, safe_read(args.policy), anchor)).decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())

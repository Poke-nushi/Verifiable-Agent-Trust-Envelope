"""Re-read an exported ``local-runtime-status-migration-demo-v1`` record.

The reader takes its own selection, status policy, and store anchor. It verifies
available signatures from the exported originals, replays registrations and
status history in recorded order, and recomputes each adoption decision and
refusal reason. It checks historical tool observations against the eligible keys.

It does not open the provider's database or read its files. Clock readings, a
verifier that was unsupported or unavailable at the time, and file observations
are the provider's recorded observations, reported separately from what this
reader checked itself.
"""
from __future__ import annotations

import re

from contract import (VERIFICATION_ERRORS, Selection, VerificationUnavailable, decode, encode, exact, integer, need, sha,
                      unb64, unurl64)
from profiles import MIGRATION_PROFILE, ProfileMismatch, anchor_profile, bundle_profile
from status_migration import (CHECK_FIELDS, ES, PQ, PQ_SIGNATURE_BYTES, REGISTRATION_OUTCOMES, Declined, StatusPolicy,
                              assess, check_proof_outage_input, check_registration, check_signatures, key_label,
                              ordered_candidates, parse_notice, registration_grant, registration_outcome)

DECISION_FIELDS = {"attempt_id", "nonce", "checked_at", "proof", "proof_sha256", "pull", "pull_sha256",
                   "pull_outcome", "status_sequence", "store_id", "offered_key", "offered_key_sha256",
                   "candidate_basis", "status_assessment", "status_use"}


class ReaderUnsupported(RuntimeError):
    """This reader's OpenSSL cannot verify a signature the record relies on."""


def same_json(left, right):
    """Compare typed JSON values, including the distinction between true and 1."""
    return encode(left) == encode(right)


def _original(encoded, digest, limit):
    """An optional exported original and its recorded digest."""
    if encoded is None:
        need(digest is None, "digest without an original")
        return None
    raw = unb64(encoded)
    need(len(raw) <= limit and digest == sha(raw), "original digest mismatch")
    return raw


def verify(raw: bytes, selected_raw: bytes, policy_raw: bytes, anchor_raw: bytes) -> dict:
    selected = Selection(selected_raw)
    policy = StatusPolicy(policy_raw, selected)
    anchor = decode(anchor_raw)
    if anchor_profile(anchor) != MIGRATION_PROFILE:
        raise ProfileMismatch(MIGRATION_PROFILE, anchor_profile(anchor))
    exact(anchor, {"profile", "store_id", "selection_sha256", "status_policy_sha256", "db_dev", "db_ino"})
    need(anchor["selection_sha256"] == sha(selected_raw) and anchor["status_policy_sha256"] == policy.sha256,
         "anchor selects another configuration")
    bundle = decode(raw)
    if bundle_profile(bundle) != MIGRATION_PROFILE:
        raise ProfileMismatch(MIGRATION_PROFILE, bundle_profile(bundle))
    exact(bundle, {"profile", "store_id", "selection", "selection_sha256", "status_policy", "status_policy_sha256",
                   "events", "acceptance", "native", "observation", "worker_fenced", "file_bytes", "registration",
                   "status_state"})
    need(unb64(bundle["selection"]) == selected_raw and bundle["selection_sha256"] == sha(selected_raw) and
         unb64(bundle["status_policy"]) == policy_raw and bundle["status_policy_sha256"] == policy.sha256,
         "configuration substitution")
    need(bundle["worker_fenced"] is True, "unfenced observation")
    need(type(bundle["store_id"]) is str and bundle["store_id"] and bundle["store_id"] == anchor["store_id"],
         "store substitution")
    events = bundle["events"]
    need(isinstance(events, list) and events, "missing event history")

    need(isinstance(events[0], dict) and events[0].get("kind") == "initialized", "missing initialization")

    maximum, versions = 0, {}
    revoked = conflict = clock_bad = False
    registration = None
    challenges, consumed, decisions, used_nonces = {}, {}, set(), set()
    pending_pull = None
    history_closed = False
    accepted = native = None
    last_time = unavailable_count = adopted_count = 0
    reasons, registration_outcomes, tool_observations, proof_observations = [], [], [], []

    def inventory(value):
        need(isinstance(value, list) and len(value) <= 8, "invalid file inventory")
        names, allowed = [], {x["name"] for x in selected.operation["target"]["files"]}
        for item in value:
            exact(item, {"name", "sha256", "size"})
            need(type(item["name"]) is str and item["name"] in allowed and type(item["sha256"]) is str and
                 re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) is not None and
                 type(item["size"]) is int and 0 <= item["size"] <= 4096, "invalid file observation")
            names.append(item["name"])
        need(names == sorted(set(names)), "repeated/unordered file inventory")

    def reassess(event_id, notice, recorded, offered, basis, now):
        """This reader's own signature checks, then the adoption decision at the recorded time."""
        need(isinstance(recorded, dict) and isinstance(recorded.get("signatures"), list) and
             len(recorded["signatures"]) == len(notice.entries), "signature inventory mismatch")
        known = registration if registration is not None and registration["event_id"] <= basis else None
        rows = []
        candidates = policy.candidates(known, offered)
        for entry, mine, theirs in zip(notice.entries, check_signatures(notice, policy, candidates),
                                       recorded["signatures"]):
            exact(theirs, CHECK_FIELDS | {"authority", "grant"})
            if theirs["result"] in ("unsupported", "unavailable"):
                # The provider's tool could not check this signature then. That is its local
                # observation; the decision is recomputed from it, not from this reader's result.
                candidate_keys = [key for key, _ in ordered_candidates(entry, policy, candidates)]
                size = {ES: 64, PQ: PQ_SIGNATURE_BYTES}.get(entry.alg)
                need(size == len(unurl64(entry.signature)), "signature cannot reach the recorded verifier")
                tried = theirs["tried"]
                need(isinstance(tried, list) and 0 < len(tried) <= len(candidate_keys),
                     "ineligible or unordered verifier attempts")
                provider_keys = candidate_keys[:len(tried)]
                need(tried == [key_label(key) for key in provider_keys] and
                     (mine["result"] != "valid" or len(tried) <= len(mine["tried"])),
                     "ineligible or unordered verifier attempts")
                need(all(mine[k] == theirs[k] for k in ("alg", "protected", "signing_input_sha256")) and
                     theirs["key"] is None and
                     (theirs["unavailable"] in VERIFICATION_ERRORS if theirs["result"] == "unavailable"
                      else theirs["unavailable"] is None and theirs["alg"] == PQ and len(tried) == 1),
                     "invalid verifier observation")
                tool_observations.append({
                    "event": event_id, "alg": theirs["alg"],
                    "recorded": theirs["result"], "provider_tried_keys": provider_keys,
                    "reader": mine["result"], "reader_matched_key": mine["key"],
                })
                rows.append({k: theirs[k] for k in CHECK_FIELDS})
                continue
            if mine["result"] == "unsupported":
                raise ReaderUnsupported(theirs["alg"])
            if mine["result"] == "unavailable":
                raise VerificationUnavailable(mine["unavailable"])
            rows.append(mine)
        found = assess(selected, policy, notice, rows, registration, now, not clock_bad)
        need(same_json(found, recorded), "status assessment differs from the bound originals")
        return found

    for expected_id, event in enumerate(events, 1):
        exact(event, {"id", "kind", "body"})
        need(type(event["id"]) is int and event["id"] == expected_id, "missing/reordered events")
        kind, body = event["kind"], event["body"]
        need(isinstance(body, dict), "invalid event body")
        if history_closed:
            need(kind == "native", "new activity after history capacity closure")
        if pending_pull is not None:
            need(kind in ("decision", "verification_unavailable") and body.get("attempt_id") == pending_pull[0],
                 "adopted pull without its transaction outcome")
        if "checked_at" in body or "created" in body:
            at = integer(body.get("checked_at", body.get("created")))
            clock_bad |= at < last_time
            last_time = max(at, last_time)
        if kind == "initialized":
            exact(body, {"store_id", "selection_sha256", "profile", "status_policy_sha256"})
            need(expected_id == 1 and body["store_id"] == bundle["store_id"] and
                 body["selection_sha256"] == sha(selected_raw) and body["profile"] == MIGRATION_PROFILE and
                 body["status_policy_sha256"] == policy.sha256, "initialization binding mismatch")
        elif kind == "capacity_reached":
            exact(body, {})
            history_closed = True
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
            need(body["attempt_id"] in challenges and body["attempt_id"] not in consumed, "reused/missing attempt")
            consumed[body["attempt_id"]] = expected_id
        elif kind == "key_registration":
            exact(body, {"checked_at", "statement", "statement_sha256", "offered_key", "offered_key_sha256",
                         "outcome"})
            statement = _original(body["statement"], body["statement_sha256"], 65536)
            offered = _original(body["offered_key"], body["offered_key_sha256"], 4096)
            need(statement is not None and offered is not None and not clock_bad, "invalid registration record")
            try:
                claims = check_registration(policy, statement, offered)
                outcome = registration_outcome(claims, registration["claims"] if registration else None,
                                               body["checked_at"])
            except Declined as exc:
                if exc.reason == "registration_algorithm_unsupported":
                    raise ReaderUnsupported(PQ) from exc
                # Only statements the selected registrar signed belong in the history.
                need(exc.authenticated, "recorded registration lacks the registrar's signature")
                outcome = exc.reason
            need(outcome in REGISTRATION_OUTCOMES and body["outcome"] == outcome,
                 "registration outcome differs from the bound originals")
            if outcome == "registered":
                registration = {**registration_grant(claims, statement, offered), "event_id": expected_id}
            registration_outcomes.append(outcome)
        elif kind == "status":
            exact(body, {"raw", "raw_sha256", "offered_key", "offered_key_sha256", "candidate_basis",
                         "payload_sha256", "checked_at", "source", "assessment", "revoked", "conflict"})
            raw_status = _original(body["raw"], body["raw_sha256"], 65536)
            offered = _original(body["offered_key"], body["offered_key_sha256"], 4096)
            need(raw_status is not None and type(body["source"]) is str, "invalid status record")
            basis, attempt = integer(body["candidate_basis"]), None
            if body["source"].startswith("pull:"):
                attempt = body["source"][5:]
                need(attempt in consumed and attempt not in decisions and
                     basis == consumed[attempt], "unbound/repeated pull")
            else:
                need(body["source"] == "notification" and 1 <= basis < expected_id, "unknown status source")
            notice = parse_notice(raw_status)
            found = reassess(expected_id, notice, body["assessment"], offered, basis, body["checked_at"])
            need(found["adopted"] and body["payload_sha256"] == found["payload_sha256"],
                 "stored status was not adopted by the bound originals")
            s = notice.payload
            version = (s["issuer"], s["runtime_spki_sha256"], s["epoch"], s["sequence"])
            # Only adopted notices reach this history, so only they can create a conflict.
            conflict |= versions.setdefault(version, found["payload_sha256"]) != found["payload_sha256"]
            revoked |= s["state"] == "revoked"
            maximum = max(maximum, s["sequence"])
            need(type(body["revoked"]) is bool and body["revoked"] == revoked and
                 type(body["conflict"]) is bool and body["conflict"] == conflict, "terminal state mismatch")
            adopted_count += 1
            if attempt is not None:
                pending_pull = (attempt, raw_status, offered, basis, body["checked_at"], found)
        elif kind in ("decision", "verification_unavailable"):
            extra = {"unavailable_checks"} if kind == "verification_unavailable" else {"reason",
                                                                                      "output_before_acceptance"}
            exact(body, {*selected.binding(), *DECISION_FIELDS, *extra})
            a = body["attempt_id"]
            need(a in consumed and a not in decisions, "unbound/repeated decision")
            decisions.add(a)
            need(body["nonce"] == challenges[a]["nonce"] and body["store_id"] == bundle["store_id"] and
                 all(body[k] == value for k, value in selected.binding().items()), "decision binding mismatch")
            proof_raw = _original(body["proof"], body["proof_sha256"], 65536)
            pull_raw = _original(body["pull"], body["pull_sha256"], 65536)
            offered = _original(body["offered_key"], body["offered_key_sha256"], 4096)
            need(proof_raw is not None and (pull_raw is not None or offered is None), "invalid decision originals")
            need(body["pull_outcome"] == ("received" if pull_raw is not None else "unavailable"),
                 "pull observation mismatch")
            need(integer(body["candidate_basis"]) == consumed[a], "candidate keys were not fixed at consumption")
            need(type(body["status_sequence"]) is int and body["status_sequence"] == maximum,
                 "state version mismatch")
            now = body["checked_at"]
            notice = found = None
            if pull_raw is not None:
                try:
                    notice = parse_notice(pull_raw)
                except ValueError:
                    pass
            if notice is None:
                need(body["status_assessment"] is None, "assessment without a readable notice")
            else:
                found = reassess(expected_id, notice, body["status_assessment"], offered, consumed[a], now)
            adopted = found is not None and found["adopted"]
            need((pending_pull is not None) == adopted, "missing or invented adopted pull event")
            if adopted:
                need(pending_pull == (a, pull_raw, offered, consumed[a], now, found), "substituted pull")
                pending_pull = None
            permits = bool(adopted and not conflict and not revoked and notice.payload["sequence"] == maximum and
                           found["notice"]["fresh"] and notice.payload["state"] == "active")
            need(same_json(body["status_use"], {"adopted": adopted, "permits_operation": permits}),
                 "status use differs from the bound originals")
            unavailable = body.get("unavailable_checks", {})
            status_blocked = found is not None and found["verification"] == "unavailable"
            if kind == "verification_unavailable":
                need(isinstance(unavailable, dict) and 0 < len(unavailable) <= 2 and
                     set(unavailable) <= {"status", "proof"} and
                     all(type(v) is str and v in VERIFICATION_ERRORS for v in unavailable.values()),
                     "invalid verifier availability observation")
                need(("status" in unavailable) == status_blocked, "status verifier observation mismatch")
                if status_blocked:
                    need(unavailable["status"] == next(
                        row["unavailable"] for row in found["signatures"]
                        if row["result"] == "unavailable" and row["alg"] in found["required"]),
                        "status verifier observation mismatch")
                # The provider did not reach a decision. A fresh proof check cannot turn
                # that history into a denial or establish that its tool worked at the time.
                if "proof" in unavailable:
                    check_proof_outage_input(proof_raw)
                try:
                    selected.proof(proof_raw, challenges[a], now)
                    proof_result = "valid"
                except ValueError:
                    proof_result = "invalid"
                except VerificationUnavailable as exc:
                    proof_result = exc.code
                proof_observations.append({"event": expected_id, "provider_error": unavailable.get("proof"),
                                           "reader": proof_result})
                unavailable_count += 1
                continue
            need(not status_blocked, "a required check was unavailable but a decision was recorded")
            try:
                selected.proof(proof_raw, challenges[a], now)
                proof_valid = True
            except ValueError:
                proof_valid = False
            expected_reason = "accepted"
            if accepted is not None:
                expected_reason = "already_accepted"
            elif clock_bad:
                expected_reason = "clock_uncertain"
            elif not proof_valid:
                expected_reason = "proof_invalid"
            elif not selected.admission_current(now):
                expected_reason = "admission_expired"
            elif not challenges[a]["created"] <= now < challenges[a]["created"] + 60:
                expected_reason = "attempt_expired"
            elif conflict:
                expected_reason = "authority_conflict"
            elif revoked:
                expected_reason = "revoked"
            elif not adopted:
                # This attempt's hold. It is not a revocation and changed no stored status.
                expected_reason = ("status_unavailable" if pull_raw is None else
                                   "status_malformed" if notice is None else found["hold_reason"])
            elif notice.payload["sequence"] != maximum:
                expected_reason = "status_rollback"
            elif not found["notice"]["fresh"]:
                expected_reason = "status_stale"
            elif notice.payload["state"] != "active":
                expected_reason = "status_not_active"
            if expected_reason == "accepted":
                inventory(body["output_before_acceptance"])
                if body["output_before_acceptance"]:
                    expected_reason = "output_not_empty"
            else:
                need(body["output_before_acceptance"] is None, "unreached output observation")
            need(body["reason"] == expected_reason, "decision reason inconsistent with bound evidence")
            reasons.append(expected_reason)
            if expected_reason == "accepted":
                accepted = {"event_id": event["id"], "body": body}
        elif kind == "native":
            need(accepted is not None and native is None, "native result missing acceptance or duplicated")
            exact(body, {"operation_key", "attempt_id", "admission_sha256", "input_sha256", "proof_sha256",
                         "pull_sha256", "acceptance_event_id", "files", "outcome"})
            need(body["acceptance_event_id"] == accepted["event_id"] and all(body[k] == accepted["body"][k]
                 for k in ("operation_key", "attempt_id", "admission_sha256", "input_sha256", "proof_sha256",
                           "pull_sha256")), "native result binding mismatch")
            need(body["outcome"] == "success", "unsupported native result")
            integer(body["acceptance_event_id"])
            inventory(body["files"])
            native = body
        else:
            raise ValueError("unknown event kind")

    need(pending_pull is None, "adopted pull without its transaction outcome")
    if bundle["acceptance"] is not None:
        exact(bundle["acceptance"], {"event_id", "body"})
        integer(bundle["acceptance"]["event_id"])
    need(same_json(bundle["acceptance"], accepted) and same_json(bundle["native"], native), "summary differs from event originals")
    need(same_json(bundle["status_state"], {"sequence": maximum, "revoked": revoked, "conflict": conflict}),
         "status summary differs from event originals")
    need(same_json(bundle["registration"], None if registration is None else {
        name: registration[name] for name in ("event_id", "key", "not_before", "expires_at", "payload_sha256")}),
        "registration summary differs from event originals")
    observation = bundle["observation"]
    exact(observation, {"status", "accepted", "files", "native"})
    need(type(observation["accepted"]) is bool and observation["accepted"] == (accepted is not None) and
         same_json(observation["native"], native), "acceptance/native observation mismatch")
    operation_files = {x["name"]: x["text"].encode("utf-8") for x in selected.operation["target"]["files"]}
    need(isinstance(bundle["file_bytes"], dict) and set(bundle["file_bytes"]) <= set(operation_files),
         "unexpected output")
    files = [{"name": name, "sha256": sha(unb64(data)), "size": len(unb64(data))}
             for name, data in sorted(bundle["file_bytes"].items())]
    inventory(observation["files"])
    need(files == observation["files"], "observed file bytes/digest mismatch")
    expected = [{"name": name, "sha256": sha(data), "size": len(data)}
                for name, data in sorted(operation_files.items())]
    status = "unknown"
    if accepted is None and native is None and files == []:
        status = "not_accepted"
    elif accepted is not None and native is not None and native["files"] == files == expected:
        status = "effect_observed"
    need(observation["status"] == status, "overstated outcome")
    return {"verified": True, "profile": MIGRATION_PROFILE, "outcome": status, "accepted": accepted is not None,
            "observed_files": len(files), "decisions": len(decisions) - unavailable_count,
            "decision_reasons": reasons, "verification_unavailable": unavailable_count,
            "status": {"adopted_notices": adopted_count, "sequence": maximum, "revoked": revoked,
                       "conflict": conflict},
            "registration": {"registered": registration is not None, "outcomes": registration_outcomes},
            **({"reader_proof_observations": proof_observations} if proof_observations else {}),
            **({"clock": {"rollback_observed": True, "clock_high": last_time}} if clock_bad else {}),
            **({"history_closed": "evidence_capacity_reached"} if history_closed else {}),
            "provider_tool_observations": tool_observations, "raw_sha256": sha(raw),
            "boundary": "signatures, registrations, adoption decisions and refusal reasons were recomputed from "
                        "the exported originals under the separately supplied selection, status policy and "
                        "anchor; clock readings, verifier availability and file observations are the "
                        "provider's recorded local observations, not independent timestamp or completeness proof"}

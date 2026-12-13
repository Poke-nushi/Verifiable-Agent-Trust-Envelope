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

from contract import (PROOF_TYP, VERIFICATION_ERRORS, VerificationUnavailable, decode, encode,
                      exact, integer, need, sha, unb64, unurl64)
from legacy_selection import SelectionInputs, read_selection
from read_evidence import ReaderChecks, StatusSignatures, check_decision
from profiles import MIGRATION_PROFILE, ProfileMismatch, anchor_profile, bundle_profile
from status_migration import (CHECK_FIELDS, CHECK_RESULTS, ES, PQ, PQ_SIGNATURE_BYTES, REGISTRATION_OUTCOMES,
                              REGISTRATION_TYP, Declined, StatusPolicyInputs, assess,
                              check_es256_scalars, check_proof_outage_input, check_registration, check_signature,
                              key_label, ordered_candidates, parse_jws, parse_notice, public_key, registration_grant,
                              registration_claims, registration_outcome, verify_jws)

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


def check_configuration(raw: bytes, selected_raw: bytes, policy_raw: bytes, anchor_raw: bytes):
    """Check retained references and policy without authenticating keys or events."""
    selection_digest, policy_digest = sha(selected_raw), sha(policy_raw)
    anchor = decode(anchor_raw)
    if anchor_profile(anchor) != MIGRATION_PROFILE:
        raise ProfileMismatch(MIGRATION_PROFILE, anchor_profile(anchor))
    exact(anchor, {"profile", "store_id", "selection_sha256", "status_policy_sha256", "db_dev", "db_ino"})
    need(anchor["selection_sha256"] == selection_digest and anchor["status_policy_sha256"] == policy_digest,
         "anchor selects another configuration")
    bundle = decode(raw)
    if bundle_profile(bundle) != MIGRATION_PROFILE:
        raise ProfileMismatch(MIGRATION_PROFILE, bundle_profile(bundle))
    exact(bundle, {"profile", "store_id", "selection", "selection_sha256", "status_policy", "status_policy_sha256",
                   "events", "acceptance", "native", "observation", "worker_fenced", "file_bytes", "registration",
                   "status_state"})
    need(unb64(bundle["selection"]) == selected_raw and bundle["selection_sha256"] == selection_digest and
         unb64(bundle["status_policy"]) == policy_raw and bundle["status_policy_sha256"] == policy_digest,
         "configuration substitution")
    need(bundle["worker_fenced"] is True, "unfenced observation")
    need(type(bundle["store_id"]) is str and bundle["store_id"] and bundle["store_id"] == anchor["store_id"],
         "store substitution")
    events = bundle["events"]
    need(isinstance(events, list) and events, "missing event history")

    need(isinstance(events[0], dict) and events[0].get("kind") == "initialized", "missing initialization")
    policy_data = decode(policy_raw)
    need(isinstance(policy_data, dict) and policy_data.get("selection_sha256") == selection_digest,
         "status policy selects another receiver selection")
    inputs = SelectionInputs(selected_raw)
    StatusPolicyInputs(policy_raw, selected_raw, inputs.data)
    return bundle, inputs


def optional_original(encoded):
    return None if encoded is None else unb64(encoded)


def _recorded_check(entry, notice, row, policy, candidates):
    """Can the provider have made these attempts, in order, on this original?"""
    exact(row, CHECK_FIELDS | {"authority", "grant"})
    result, tried = row["result"], row["tried"]
    need(row["alg"] == entry.alg and row["protected"] == entry.protected and
         row["signing_input_sha256"] == sha(notice.signing_input(entry)) and
         isinstance(result, str) and result in CHECK_RESULTS and isinstance(tried, list),
         "signature inventory differs from original")
    keys = [key for key, _ in ordered_candidates(entry, policy, candidates)]
    need(tried == [key_label(k) for k in keys[:len(tried)]], "ineligible or unordered verifier attempts")
    if not keys:
        need(result == ("no_candidate_key" if entry.alg == PQ else "algorithm_not_in_profile"),
             "signature result without a candidate")
    elif result == "invalid":
        need(len(tried) == len(keys), "incomplete invalid signature attempts")
    else:
        need(tried and result in ("valid", "unsupported", "unavailable") and
             len(unurl64(entry.signature)) == (64 if entry.alg == ES else PQ_SIGNATURE_BYTES),
             "signature cannot reach the recorded verifier")
        if result == "valid" and entry.alg == ES:
            check_es256_scalars(unurl64(entry.signature))
        if result == "unsupported":
            need(entry.alg == PQ and len(tried) == 1, "invalid unsupported observation")
    need(row["key"] == (keys[len(tried) - 1] if result == "valid" else None), "wrong verifier key")
    if result == "unavailable":
        need(isinstance(row["unavailable"], str) and row["unavailable"] in VERIFICATION_ERRORS,
             "invalid verifier observation")
    else:
        need(row["unavailable"] is None, "unexpected verifier error")
    return {k: row[k] for k in CHECK_FIELDS}, keys[:len(tried)]


def _assessment(selected, policy, checks, registration, notice, body, recorded, offered, timeline,
                event_id, observations):
    """Fix candidates at consumption, but decide issuer authority at adoption."""
    need(isinstance(recorded, dict) and isinstance(recorded.get("signatures"), list) and
         len(recorded["signatures"]) == len(notice.entries), "signature inventory mismatch")
    known = registration if registration and registration["event_id"] <= body["candidate_basis"] else None
    candidates = policy.candidates(known, offered)
    rows = []
    for entry, row in zip(notice.entries, recorded["signatures"]):
        claim, tried = _recorded_check(entry, notice, row, policy, candidates)
        compact = notice.compact(entry)
        timeline.signatures.observe_attempts(compact, claim)
        rows.append(claim)
        if checks is None or (entry.alg == ES and "authority" not in checks.keys):
            continue
        mine = check_signature(notice, entry, policy, candidates)
        if claim["result"] in ("unsupported", "unavailable"):
            # A historical tool observation makes no assertion about the
            # untested suffix. A verified earlier match would have stopped it.
            need(mine["result"] != "valid" or len(tried) <= len(mine["tried"]),
                 "ineligible or unordered verifier attempts")
            observations.append({"event": event_id, "alg": entry.alg, "recorded": claim["result"],
                                 "provider_tried_keys": tried, "reader": mine["result"],
                                 "reader_matched_key": mine["key"]})
        elif mine["result"] in ("unsupported", "unavailable"):
            need(len(mine["tried"]) <= len(tried), "reader disproved an earlier signature match")
            checks.pending.append(ReaderUnsupported(entry.alg) if mine["result"] == "unsupported"
                                  else VerificationUnavailable(mine["unavailable"]))
        else:
            need(same_json(mine, claim), "signature check differs from the bound originals")
        timeline.signatures.observe_attempts(compact, mine)
    found = assess(selected, policy, notice, rows, registration, body["checked_at"], not timeline.clock_bad)
    need(same_json(found, recorded), "status assessment differs from the bound originals")
    return found


def _registration(policy, checks, statement, offered, existing, body, event_id):
    parsed = parse_jws(statement, REGISTRATION_TYP, general=False)
    entry = parsed.entries[0]
    need(policy.mode == "registrar" and entry.alg == PQ and len(unurl64(entry.signature)) == PQ_SIGNATURE_BYTES,
         "invalid registrar signature format")
    key = public_key(offered, PQ)
    try:
        claims = registration_claims(policy, parsed, key)
        outcome = registration_outcome(claims, existing["claims"] if existing else None, body["checked_at"])
    except Declined as exc:
        outcome = exc.reason
    need(body["outcome"] == outcome, "registration outcome differs from the bound originals")
    if checks is not None:
        try:
            check_registration(policy, statement, offered)
        except Declined as exc:
            if exc.reason == "registration_algorithm_unsupported":
                checks.pending.append(ReaderUnsupported(PQ))
            else:
                need(exc.authenticated and exc.reason == outcome, "recorded registration lacks the registrar's signature")
        except VerificationUnavailable as exc:
            checks.pending.append(exc)
    if outcome == "registered":
        return {**registration_grant(claims, statement, offered), "event_id": event_id}
    return existing


class _StatusHistory:
    """Replay the same sequence and time rules on recorded and authenticated inputs separately."""

    def __init__(self):
        self.last_time = self.maximum = 0
        self.clock_bad = self.revoked = self.conflict = False
        self.versions = {}
        self.signatures = StatusSignatures()

    def observe_time(self, body):
        if "checked_at" in body or "created" in body:
            at = integer(body.get("checked_at", body.get("created")))
            self.clock_bad |= at < self.last_time
            self.last_time = max(at, self.last_time)

    def adopt(self, body, notice, assessment):
        need(assessment["adopted"] and body["payload_sha256"] == assessment["payload_sha256"],
             "stored status was not adopted by the bound originals")
        s = notice.payload
        version = (s["issuer"], s["runtime_spki_sha256"], s["epoch"], s["sequence"])
        self.conflict |= self.versions.setdefault(version, body["payload_sha256"]) != body["payload_sha256"]
        self.revoked |= s["state"] == "revoked"
        self.maximum = max(self.maximum, s["sequence"])
        need(body["revoked"] is self.revoked and body["conflict"] is self.conflict, "terminal state mismatch")

    def check_use(self, body, notice, assessment):
        need(integer(body["status_sequence"]) == self.maximum, "state version mismatch")
        adopted = assessment is not None and assessment["adopted"]
        permits = bool(adopted and not self.conflict and not self.revoked and
                       notice.payload["sequence"] == self.maximum and assessment["notice"]["fresh"] and
                       notice.payload["state"] == "active")
        need(same_json(body["status_use"], {"adopted": adopted, "permits_operation": permits}),
             "status use differs from the bound originals")

    def summary(self):
        return {"sequence": self.maximum, "revoked": self.revoked, "conflict": self.conflict}


def check_inputs(raw: bytes, selected_raw: bytes, policy_raw: bytes, anchor_raw: bytes):
    """Disprove impossible histories before asking a verifier to authenticate originals."""
    bundle, inputs = check_configuration(raw, selected_raw, policy_raw, anchor_raw)
    _walk(bundle, inputs, policy_raw, None)
    return bundle, inputs


def verify(raw: bytes, selected_raw: bytes, policy_raw: bytes, anchor_raw: bytes) -> dict:
    bundle, inputs = check_inputs(raw, selected_raw, policy_raw, anchor_raw)
    checks = ReaderChecks(inputs)
    result = _walk(bundle, inputs, policy_raw, checks)
    checks.finish()
    return {"verified": True, "raw_sha256": sha(raw), **result}


def _walk(bundle, selected, policy_raw, checks):
    policy = StatusPolicyInputs(policy_raw, selected.raw, selected.data)
    if checks is not None and "authority" in checks.keys:
        policy.predecessor["pem"] = checks.keys["authority"]
    events = bundle["events"]
    binding = selected.binding()
    unavailable_count = adopted_count = 0
    reasons, registration_outcomes, tool_observations, proof_observations = [], [], [], []
    challenges, consumed, decisions, used_nonces = {}, {}, set(), set()
    history_closed = False
    timeline = _StatusHistory()
    registration = pending_pull = accepted = native = None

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
        timeline.observe_time(body)
        if kind == "initialized":
            exact(body, {"store_id", "selection_sha256", "profile", "status_policy_sha256"})
            need(expected_id == 1 and body["store_id"] == bundle["store_id"] and
                 body["selection_sha256"] == bundle["selection_sha256"] and body["profile"] == MIGRATION_PROFILE and
                 body["status_policy_sha256"] == bundle["status_policy_sha256"], "initialization binding mismatch")
        elif kind == "capacity_reached":
            exact(body, {})
            history_closed = True
        elif kind == "clock":
            exact(body, {"checked_at", "clock_high", "clock_bad"})
            need(type(body["clock_high"]) is int and body["clock_high"] == timeline.last_time and
                 type(body["clock_bad"]) is bool and body["clock_bad"] == timeline.clock_bad, "clock history mismatch")
        elif kind == "challenge":
            need(not timeline.clock_bad, "challenge issued after clock rollback")
            exact(body, {"attempt_id", "nonce", "created"})
            need(type(body["attempt_id"]) is str and body["attempt_id"] not in challenges and
                 type(body["nonce"]) is str and body["nonce"] not in used_nonces, "repeated challenge")
            challenges[body["attempt_id"]] = body
            used_nonces.add(body["nonce"])
        elif kind == "consumed":
            exact(body, {"attempt_id"})
            need(type(body["attempt_id"]) is str and body["attempt_id"] in challenges and
                 body["attempt_id"] not in consumed, "reused/missing attempt")
            consumed[body["attempt_id"]] = expected_id
        elif kind == "key_registration":
            exact(body, {"checked_at", "statement", "statement_sha256", "offered_key", "offered_key_sha256",
                         "outcome"})
            statement = _original(body["statement"], body["statement_sha256"], 65536)
            offered = _original(body["offered_key"], body["offered_key_sha256"], 4096)
            need(statement is not None and offered is not None and not timeline.clock_bad, "invalid registration record")
            need(type(body["outcome"]) is str and body["outcome"] in REGISTRATION_OUTCOMES,
                 "invalid registration outcome")
            registration = _registration(policy, checks, statement, offered, registration, body, expected_id)
            registration_outcomes.append(body["outcome"])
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
            found = _assessment(selected, policy, checks, registration, notice, body, body["assessment"],
                                offered, timeline, expected_id, tool_observations)
            timeline.adopt(body, notice, found)
            adopted_count += 1
            if attempt is not None:
                pending_pull = (attempt, raw_status, offered, basis, body["checked_at"], body["assessment"])
        elif kind in ("decision", "verification_unavailable"):
            extra = {"unavailable_checks"} if kind == "verification_unavailable" else {"reason",
                                                                                      "output_before_acceptance"}
            exact(body, {*binding, *DECISION_FIELDS, *extra})
            a = body["attempt_id"]
            need(type(a) is str and a in consumed and a not in decisions, "unbound/repeated decision")
            decisions.add(a)
            need(body["nonce"] == challenges[a]["nonce"] and body["store_id"] == bundle["store_id"] and
                 all(body[k] == value for k, value in binding.items()), "decision binding mismatch")
            proof_raw = _original(body["proof"], body["proof_sha256"], 65536)
            pull_raw = _original(body["pull"], body["pull_sha256"], 65536)
            offered = _original(body["offered_key"], body["offered_key_sha256"], 4096)
            need(proof_raw is not None and (pull_raw is not None or offered is None), "invalid decision originals")
            need(body["pull_outcome"] == ("received" if pull_raw is not None else "unavailable"),
                 "pull observation mismatch")
            need(integer(body["candidate_basis"]) == consumed[a], "candidate keys were not fixed at consumption")
            recorded = body["status_assessment"]
            notice = readable_notice(pull_raw)
            if notice is not None:
                recorded = _assessment(selected, policy, checks, registration, notice, body, recorded,
                                       offered, timeline, expected_id, tool_observations)
            else:
                need(recorded is None, "assessment without a readable notice")
            adopted = recorded is not None and recorded["adopted"]
            need((pending_pull is not None) == adopted, "missing or invented adopted pull event")
            if adopted:
                need(pending_pull[:5] == (a, pull_raw, offered, consumed[a], body["checked_at"]) and
                     same_json(pending_pull[5], recorded), "substituted pull")
                pending_pull = None
            timeline.check_use(body, notice, recorded)
            blocked = recorded is not None and recorded["verification"] == "unavailable"
            if kind == "verification_unavailable":
                unavailable = body["unavailable_checks"]
                need(isinstance(unavailable, dict) and 0 < len(unavailable) <= 2 and
                     set(unavailable) <= {"status", "proof"} and
                     all(type(v) is str and v in VERIFICATION_ERRORS for v in unavailable.values()),
                     "invalid verifier availability observation")
                need(("status" in unavailable) == blocked, "status verifier observation mismatch")
                if blocked:
                    need(unavailable["status"] == next(
                        row["unavailable"] for row in recorded["signatures"]
                        if row["result"] == "unavailable" and row["alg"] in recorded["required"]),
                        "status verifier observation mismatch")
                if "proof" in unavailable:
                    check_proof_outage_input(proof_raw)
                if checks is not None and "runtime" in checks.keys:
                    # A present proof observation cannot turn a historical outage into a decision.
                    try:
                        proof = verify_jws(proof_raw, checks.keys["runtime"], PROOF_TYP)
                        selected.proof_at(proof, challenges[a], body["checked_at"])
                        proof_result = "valid"
                    except ValueError:
                        proof_result = "invalid"
                    except VerificationUnavailable as exc:
                        proof_result = exc.code
                    proof_observations.append({"event": expected_id, "provider_error": unavailable.get("proof"),
                                               "reader": proof_result})
                unavailable_count += 1
                continue
            need(not blocked, "a required check was unavailable but a decision was recorded")
            if body["output_before_acceptance"] is not None:
                inventory(body["output_before_acceptance"])
            missing = ("status_unavailable" if pull_raw is None else
                       "status_malformed" if notice is None else recorded["hold_reason"])
            reason = check_decision(selected, checks, body, challenges[a], proof_raw, accepted is not None,
                                    timeline.clock_bad, timeline.summary(), notice.payload if adopted else None,
                                    missing)
            reasons.append(reason)
            if reason == "accepted":
                accepted = {"event_id": expected_id, "body": body}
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
    need(same_json(bundle["registration"], None if registration is None else {
        name: registration[name] for name in ("event_id", "key", "not_before", "expires_at", "payload_sha256")}),
        "registration summary differs from event originals")
    need(same_json(bundle["status_state"], timeline.summary()),
         "status summary differs from event originals")
    need(same_json(bundle["acceptance"], accepted) and same_json(bundle["native"], native),
         "summary differs from event originals")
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
    return {"profile": MIGRATION_PROFILE, "outcome": observation["status"],
            "accepted": accepted is not None,
            "observed_files": len(observation["files"]), "decisions": len(decisions) - unavailable_count,
            "decision_reasons": reasons, "verification_unavailable": unavailable_count,
            "status": {"adopted_notices": adopted_count, **timeline.summary()},
            "registration": {"registered": registration is not None, "outcomes": registration_outcomes},
            **({"reader_proof_observations": proof_observations} if proof_observations else {}),
            **({"clock": {"rollback_observed": True, "clock_high": timeline.last_time}} if timeline.clock_bad else {}),
            **({"history_closed": "evidence_capacity_reached"} if history_closed else {}),
            "provider_tool_observations": tool_observations,
            "boundary": "signatures, registrations, adoption decisions and refusal reasons were recomputed from "
                        "the exported originals under the separately supplied selection, status policy and "
                        "anchor; clock readings, verifier availability and file observations are the "
                        "provider's recorded local observations, not independent timestamp or completeness proof"}


def readable_notice(raw):
    # A malformed pull is a valid input to a recorded refusal.
    if raw is not None:
        try:
            return parse_notice(raw)
        except ValueError:
            pass
    return None

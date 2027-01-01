"""Offline reader for one logical job and a proposed dispatch."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import re

CONTRACT = "vate-unused-expiry-handoff-v1"
ASSESSMENT = "vate-unused-expiry-handoff-assessment-v1"
RECOVER = "recover_same_attempt"
RETRY = "retry_fresh_permit_same_operator"
TRANSFER = "transfer_to_operator_b"
PROCEED = {RECOVER: "proceed_recover", RETRY: "proceed_retry", TRANSFER: "proceed_transfer"}
SCOPE = "governed_slot_and_registered_attempts_only"
MAX_BYTES = 2 * 1024 * 1024
MAX_INTEGER = 9007199254740991
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]*")
TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt](?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
    r"(?:\.[0-9]{1,6})?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
CLAIMS = {
    "claimed_in_progress": ("slot_claimed_in_progress", "PRIOR_SLOT_CLAIMED_IN_PROGRESS"),
    "completed_executed": ("completed_executed", "PRIOR_ATTEMPT_EXECUTED"),
    "outcome_unknown": ("slot_outcome_unknown", "PRIOR_SLOT_OUTCOME_UNKNOWN"),
}
CLEAR = {"expired_unused_fenced", "fenced_unaccepted", "non_executable_admission"}


def require(condition):
    if not condition:
        raise ValueError("SCHEMA_INVALID")


def decode(raw: bytes):
    """Reject duplicate members and floating-point tokens before JSON loses them."""
    def members(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs))
        return obj

    def reject(_):
        raise ValueError("SCHEMA_INVALID")

    require(type(raw) is bytes and len(raw) <= MAX_BYTES)
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=members,
                          parse_constant=reject, parse_float=reject)
    except (ValueError, RecursionError) as exc:
        raise ValueError("SCHEMA_INVALID") from exc


def serialize(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def instant(value: str) -> int:
    """Integer UTC microseconds, including instants outside the local year at an offset."""
    require(type(value) is str and TIMESTAMP.fullmatch(value))
    normalized = re.sub(r"\.([0-9]+)", lambda m: "." + m[1].ljust(6, "0"), value.upper())
    try:
        delta = datetime.fromisoformat(normalized.replace("Z", "+00:00")) - EPOCH
    except ValueError as exc:
        raise ValueError("SCHEMA_INVALID") from exc
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def deadline(record: dict) -> str:
    fields = ("permit_expires_at", "admission_expires_at", "ticket_expires_at", "offer_expires_at")
    return min((record[k] for k in fields if k in record), key=instant)


def exact(obj, required, optional=()):
    require(type(obj) is dict and set(required) <= obj.keys() <= set(required).union(optional))


def identifier(value):
    require(type(value) is str and IDENTIFIER.fullmatch(value))
    return value


def generation(value):
    require(type(value) is int and 0 <= value <= MAX_INTEGER)
    return value


def digest(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value))


def unique(items, key):
    require(type(items) is list)
    require(len({key(item) for item in items}) == len(items))


def flags(obj, *fields):
    for name in fields:
        require(type(obj[name]) is bool)


AUTHORITY = {"attempt_id", "operator_id", "permit_id", "intent_digest", "runtime_key_status",
             "permit_expires_at", "admission_expires_at", "admission_outcome", "should_execute",
             "require_new_permit"}


def validate_authority(obj, *, prior):
    for field in ("attempt_id", "operator_id", "permit_id"):
        identifier(obj[field])
    digest(obj["intent_digest"])
    require(obj["runtime_key_status"] in ("active", "revoked", "suspended"))
    require(obj["admission_outcome"] in ("allow", "attenuate", "deny") or
            (prior and obj["admission_outcome"] == "unknown"))
    flags(obj, "should_execute", "require_new_permit")
    deadline(obj)


def validate_route(route):
    fields = ("governed_by_slot_clock", "route_sealed", "intake_closed", "late_admission_blocked")
    exact(route, (*fields, "route_id", "excluded_generations"))
    flags(route, *fields)
    unique(route["excluded_generations"], generation)
    return identifier(route["route_id"])


def validate_ticket(ticket, queued):
    fields = {"ticket_id", "worker_generation", "route_id"}
    exact(ticket, fields | {"accepted"} if queued else fields)
    identifier(ticket["route_id"])
    generation(ticket["worker_generation"])
    if queued:
        flags(ticket, "accepted")
    return identifier(ticket["ticket_id"])


def validate_attempt(a):
    exact(a, AUTHORITY | {"admission_status", "slot_snapshot", "routes", "queue_entries",
                          "known_issued_ticket_ids", "accounted_ticket_ids"},
          {"ticket_expires_at", "issued_tickets"})
    validate_authority(a, prior=True)
    require(a["admission_status"] in ("issued", "pending_reply_lost"))
    slot = a["slot_snapshot"]
    exact(slot, ("slot_state", "persisted_clock_high", "clock_monotonic_ok", "clock_write_committed"),
          ("claimed_at", "peeked_at"))
    require(slot["slot_state"] in ("unclaimed", *CLAIMS))
    flags(slot, "clock_monotonic_ok", "clock_write_committed")
    for field in ("persisted_clock_high", "claimed_at", "peeked_at"):
        if field in slot:
            instant(slot[field])
    unique(a["routes"], validate_route)
    for field in ("known_issued_ticket_ids", "accounted_ticket_ids"):
        unique(a[field], identifier)
    tickets = []
    for field in ("queue_entries", "issued_tickets"):
        rows = a.get(field, [])
        require(type(rows) is list)
        tickets.extend(validate_ticket(row, field == "queue_entries") for row in rows)
    require(len(set(tickets)) == len(tickets))
    return a["attempt_id"]


def validate_input(bundle):
    exact(bundle, ("schema_version", "job", "prior_attempts", "transition"))
    require(bundle["schema_version"] == CONTRACT)
    job, prior, t = bundle["job"], bundle["prior_attempts"], bundle["transition"]
    exact(job, ("job_id", "expected_intent_digest", "unmanaged_external_route_possible"))
    identifier(job["job_id"])
    digest(job["expected_intent_digest"])
    flags(job, "unmanaged_external_route_possible")
    unique(prior, validate_attempt)
    require(prior and type(t) is dict and t.get("kind") in tuple(PROCEED))
    if t["kind"] == RECOVER:
        names = ("target_attempt_id", "target_operator_id", "dispatch_route_id")
        exact(t, ("kind", "evaluated_at", "worker_generation", *names))
        for field in names:
            identifier(t[field])
        generation(t["worker_generation"])
        require(any(a["attempt_id"] == t["target_attempt_id"] for a in prior))
    else:
        exact(t, ("kind", "evaluated_at", "target"))
        dest = t["target"]
        exact(dest, AUTHORITY | {"target_clock_monotonic_ok"}, {"offer_expires_at", "target_persisted_clock_high"})
        validate_authority(dest, prior=False)
        flags(dest, "target_clock_monotonic_ok")
        if "target_persisted_clock_high" in dest:
            instant(dest["target_persisted_clock_high"])
    instant(t["evaluated_at"])


def executable(a):
    return (a["admission_outcome"] in ("allow", "attenuate")
            and a["should_execute"] and not a["require_new_permit"])


def _consistent(a, end, high, tickets):
    slot = a["slot_snapshot"]
    claimed = slot["slot_state"] != "unclaimed"
    pending = a["admission_status"] == "pending_reply_lost"
    if pending != (a["admission_outcome"] == "unknown") or (claimed and not executable(a)):
        return False
    if claimed != ("claimed_at" in slot):
        return False
    if claimed:
        when = instant(slot["claimed_at"])
        if when > end or when > high:
            return False
    accepted = sum(q["accepted"] for q in a["queue_entries"])
    if accepted > int(claimed):
        return False
    if "peeked_at" in slot and (slot["clock_write_committed"] or instant(slot["peeked_at"]) < high):
        return False
    routes = {r["route_id"] for r in a["routes"]}
    if not routes and (pending or executable(a)):
        return False
    known = set(a["known_issued_ticket_ids"])
    return (set(a["accounted_ticket_ids"]) <= known
            and all(q["route_id"] in routes and q["ticket_id"] in known for q in tickets))


def _classify(a, now, end, high, tickets):
    slot, routes = a["slot_snapshot"], a["routes"]
    if not slot["clock_monotonic_ok"]:
        return "clock_rollback_fault", "CLOCK_ROLLBACK_DETECTED"
    if not _consistent(a, end, high, tickets):
        return "snapshot_inconsistent", "SNAPSHOT_INCONSISTENT"
    if slot["slot_state"] in CLAIMS:
        return CLAIMS[slot["slot_state"]]
    if a["admission_status"] == "pending_reply_lost":
        if all(r["route_sealed"] and r["late_admission_blocked"] for r in routes):
            return "fenced_unaccepted", None
        return "application_pending_reply_lost", "PRIOR_ADMISSION_REPLY_UNRESOLVED"
    if not executable(a):
        return "non_executable_admission", None

    generations = {r["route_id"]: set() for r in routes}
    for ticket in tickets:
        generations[ticket["route_id"]].add(ticket["worker_generation"])
    remaining = [r for r in routes if not r["route_sealed"] and not (
        r["intake_closed"] and generations[r["route_id"]].issubset(r["excluded_generations"]))]
    if not remaining:
        return "fenced_unaccepted", None
    if slot["clock_write_committed"] and high > end:
        if all(r["governed_by_slot_clock"] for r in remaining):
            return "expired_unused_fenced", None
        return "unfenced_route_open", "UNFENCED_ROUTE_REMAINS_OPEN"
    if not slot["clock_write_committed"] and (
            max(now, high) > end or ("peeked_at" in slot and instant(slot["peeked_at"]) > end)):
        return "clock_unconfirmed", "CLOCK_OBSERVATION_NOT_FENCED"
    if high == end:
        return "active_at_inclusive_boundary", "PRIOR_ATTEMPT_AT_INCLUSIVE_BOUNDARY"
    if a["queue_entries"]:
        return "queued_still_executable", "QUEUED_ATTEMPT_STILL_EXECUTABLE"
    return "active_unclaimed", "PRIOR_ATTEMPT_STILL_EXECUTABLE"


def _assess_attempt(a, now):
    expiry = deadline(a)
    tickets = a["queue_entries"] + a.get("issued_tickets", [])
    slot = a["slot_snapshot"]
    state, reason = _classify(a, now, instant(expiry), instant(slot["persisted_clock_high"]), tickets)
    reasons = [reason] if reason else []
    # A ticket without a route/generation binding cannot rely on generation exclusion.
    accounted = set(a["accounted_ticket_ids"]).intersection(q["ticket_id"] for q in tickets)
    sealed = bool(a["routes"]) and all(r["route_sealed"] for r in a["routes"])
    if set(a["known_issued_ticket_ids"]) - accounted and not sealed:
        if (state in ("expired_unused_fenced", "fenced_unaccepted") and executable(a)
                and slot["clock_write_committed"] and instant(slot["persisted_clock_high"]) > instant(expiry)
                and all(r["route_sealed"] or r["governed_by_slot_clock"] for r in a["routes"])):
            state = "expired_unused_fenced"
        else:
            reasons.append("UNACCOUNTED_ISSUED_TICKET")
    return {"attempt_id": a["attempt_id"], "effective_expires_at": expiry, "authority_state": state,
            "cleared_for_successor": state in CLEAR and not reasons, "reason_codes": reasons}


def _operator_clock(prior, operator_id, evaluated_at):
    """A peek can rule out dispatch, but only a stored high can establish rollback."""
    committed = None
    observed = instant(evaluated_at)
    for attempt in prior:
        if attempt["operator_id"] != operator_id:
            continue
        slot = attempt["slot_snapshot"]
        high = instant(slot["persisted_clock_high"])
        committed = high if committed is None else max(committed, high)
        observed = max(observed, high)
        if "peeked_at" in slot:
            observed = max(observed, instant(slot["peeked_at"]))
    return committed, observed


def _recovery(job, prior, t, readings):
    target = next(a for a in prior if a["attempt_id"] == t["target_attempt_id"])
    if target["operator_id"] != t["target_operator_id"]:
        return "RECOVERY_OPERATOR_MISMATCH"
    for a in prior:
        if a is not target and a["slot_snapshot"]["slot_state"] != "unclaimed":
            return "OTHER_ATTEMPT_ALREADY_CLAIMED_OR_EXECUTED"
    for a, reading in zip(prior, readings):
        if a is not target and not reading["cleared_for_successor"]:
            return "CONFLICTING_EXECUTABLE_ATTEMPT"
    if target["slot_snapshot"]["slot_state"] != "unclaimed":
        return "ALREADY_ACCEPTED_REVIEW_REQUIRED"
    if job["unmanaged_external_route_possible"]:
        return "UNMANAGED_EXTERNAL_ROUTE_OPEN"
    if target["admission_status"] != "issued" or not executable(target):
        return "RECOVERY_AUTHORITY_NOT_EXECUTABLE"
    if target["intent_digest"] != job["expected_intent_digest"]:
        return "RECOVERY_INTENT_MISMATCH"
    if not any(r["route_id"] == t["dispatch_route_id"] and not r["route_sealed"] and
               not r["intake_closed"] and t["worker_generation"] not in r["excluded_generations"]
               for r in target["routes"]):
        return "INTAKE_CLOSED_BLOCKS_RECOVERY"
    _, observed = _operator_clock(prior, target["operator_id"], t["evaluated_at"])
    if observed > instant(deadline(target)):
        return "RECOVERY_ATTEMPT_EXPIRED"
    if target["runtime_key_status"] != "active":
        return "TARGET_KEY_NOT_ACTIVE"
    return None


def _successor(job, prior, t, readings):
    dest = t["target"]
    same = [a["operator_id"] == dest["operator_id"] for a in prior]
    reused = any(a["attempt_id"] == dest["attempt_id"] or a["permit_id"] == dest["permit_id"] for a in prior)
    if t["kind"] == RETRY:
        if not all(same):
            return "OPERATOR_MISMATCH_FOR_SAME_OPERATOR_RETRY"
        if reused:
            return "RETRY_MUST_USE_FRESH_PERMIT"
    elif any(same) or reused:
        return "TRANSFER_MUST_USE_DISTINCT_OPERATOR_AND_PERMIT"
    if job["unmanaged_external_route_possible"]:
        return "UNMANAGED_EXTERNAL_ROUTE_OPEN"
    for reading in readings:
        if not reading["cleared_for_successor"]:
            return reading["reason_codes"][0]
    if not executable(dest):
        return "TARGET_AUTHORITY_NOT_EXECUTABLE"
    if dest["runtime_key_status"] != "active":
        return "TARGET_KEY_REVOKED" if dest["runtime_key_status"] == "revoked" else "TARGET_KEY_NOT_ACTIVE"
    if dest["intent_digest"] != job["expected_intent_digest"]:
        return "TARGET_INTENT_MISMATCH"
    committed, observed = _operator_clock(prior, dest["operator_id"], t["evaluated_at"])
    if not dest["target_clock_monotonic_ok"]:
        return "TARGET_CLOCK_ROLLBACK_DETECTED"
    if "target_persisted_clock_high" in dest:
        high = instant(dest["target_persisted_clock_high"])
        if committed is not None and high < committed:
            return "TARGET_CLOCK_ROLLBACK_DETECTED"
        observed = max(observed, high)
    if observed > instant(deadline(dest)):
        return "TARGET_AUTHORITY_EXPIRED"
    return None


def assess_unused_expiry_handoff(bundle):
    """Assess a decoded JSON object or its original UTF-8 bytes. Never dispatch."""
    if type(bundle) is bytes:
        bundle = decode(bundle)
    validate_input(bundle)
    job, prior, t = bundle["job"], bundle["prior_attempts"], bundle["transition"]
    now = instant(t["evaluated_at"])
    readings = [_assess_attempt(a, now) for a in prior]
    reason = next((code for r in readings for code in r["reason_codes"]
                   if code in ("CLOCK_ROLLBACK_DETECTED", "SNAPSHOT_INCONSISTENT")), None)
    if not reason and any("UNACCOUNTED_ISSUED_TICKET" in r["reason_codes"] for r in readings):
        reason = "UNACCOUNTED_ISSUED_TICKET"
    if not reason:
        decide = _recovery if t["kind"] == RECOVER else _successor
        reason = decide(job, prior, t, readings)
    review = reason == "ALREADY_ACCEPTED_REVIEW_REQUIRED"
    return {"schema_version": ASSESSMENT, "job_id": job["job_id"], "transition_kind": t["kind"],
            "attempt_assessments": readings, "decision": "block" if reason else PROCEED[t["kind"]],
            "should_dispatch": not reason, "reason_codes": [reason] if reason else [],
            "recommended_next_step": "review_existing_execution" if review else "hold" if reason else "dispatch",
            "scope_note": SCOPE}

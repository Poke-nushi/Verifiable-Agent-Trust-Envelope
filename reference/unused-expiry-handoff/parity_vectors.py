"""Live cross-reader vectors. Expected actions and primary reasons are checked here first."""

from __future__ import annotations

from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
# Mount the reader as a private package. Python caches its siblings under qualified names.
if "_vate_unused_expiry_handoff" not in sys.modules:
    _spec = spec_from_file_location("_vate_unused_expiry_handoff", HERE / "unused_expiry_handoff.py",
                                    submodule_search_locations=[str(HERE)])
    _reader = module_from_spec(_spec)
    _spec.loader.exec_module(_reader)
    sys.modules.setdefault(_spec.name, _reader)

from _vate_unused_expiry_handoff.handoff_comparison import scenarios
from _vate_unused_expiry_handoff.run_examples import AFTER, BEFORE, END, LATER, LIMIT, OFFER, bundle, snapshot
from _vate_unused_expiry_handoff import RECOVER, RETRY, assess_unused_expiry_handoff, serialize


def edit(case, **changes):
    result = deepcopy(case)
    for path, value in changes.items():
        obj = result
        *keys, last = path.split(".")
        for key in keys:
            obj = obj[int(key) if key.isdigit() else key]
        if value is ...:
            del obj[last]
        else:
            obj[last] = value
    return result


A = "prior_attempts.0."
S = A + "slot_snapshot."
Q = A + "queue_entries.0."
R = A + "routes.0."
T = "transition."
D = T + "target."


def semantic(cases):
    expired, live, recovery, queued = (cases[k] for k in ("U01", "U03", "U08", "U10"))
    equal = "PRIOR_ATTEMPT_AT_INCLUSIVE_BOUNDARY"
    for text in (END, "2027-01-01t10:05:00.000000z", "2027-01-01T19:05:00+09:00", "2026-12-31T22:05:00-12:00"):
        yield "equal/" + text, edit(expired, **{S+"persisted_clock_high": text}), equal
    yield "plus-one-us", expired, "proceed_retry"
    yield "minimum-permit", edit(expired, **{A+"permit_expires_at": END, A+"admission_expires_at": LIMIT}), "proceed_retry"
    yield "ticket-minimum", cases["U11"], "proceed_transfer"
    yield "leap-day", edit(expired, **{A+"permit_expires_at": "2024-02-29T12:00:00.1Z"}), "proceed_retry"
    yield "earliest-offset", edit(expired, **{A+"permit_expires_at": "0001-01-01T00:00:00+23:59"}), "proceed_retry"
    yield "far-future", edit(expired, **{A+"permit_expires_at": "9999-12-31T23:59:59.999999-23:59"}), "proceed_retry"
    yield "peek-alone", edit(cases["U04"], **{T+"evaluated_at": BEFORE}), "CLOCK_OBSERVATION_NOT_FENCED"
    yield "committed-rollback", cases["U05"], "CLOCK_ROLLBACK_DETECTED"
    yield "explicit-before-expiry", bundle(snapshot(seal=True), now=BEFORE), "proceed_transfer"
    yield "secondary-open", cases["U12"], "UNFENCED_ROUTE_REMAINS_OPEN"
    yield "mixed-fences", edit(cases["U12"], **{A+"routes.1.governed_by_slot_clock": True}), "proceed_transfer"
    yield "exclusion-with-open-intake", edit(queued, **{R+"intake_closed": False}), "QUEUED_ATTEMPT_STILL_EXECUTABLE"
    yield "intake-without-exclusion", edit(queued, **{R+"excluded_generations": [6]}), "QUEUED_ATTEMPT_STILL_EXECUTABLE"
    issued = {"route_id": "queue_worker", "ticket_id": "T2", "worker_generation": 8}
    extra = edit(queued, **{A+"issued_tickets": [issued], A+"known_issued_ticket_ids": ["ticket-A2", "T2"],
                            A+"accounted_ticket_ids": ["ticket-A2", "T2"]})
    yield "issued-not-queued", extra, "QUEUED_ATTEMPT_STILL_EXECUTABLE"
    yield "all-generations-excluded", edit(extra, **{R+"excluded_generations": [7, 8]}), "proceed_transfer"
    yield "unaccounted", edit(queued, **{A+"accounted_ticket_ids": []}), "UNACCOUNTED_ISSUED_TICKET"
    yield "unknown-binding", edit(extra, **{A+"issued_tickets": []}), "UNACCOUNTED_ISSUED_TICKET"
    yield "slot-wide-clock", edit(cases["U11"], **{A+"accounted_ticket_ids": []}), "proceed_transfer"
    yield "clock-covers-missing-on-closed-intake", edit(queued, **{
        S+"persisted_clock_high": AFTER, A+"accounted_ticket_ids": []}), "proceed_transfer"
    yield "slot-wide-seal", edit(queued, **{A+"accounted_ticket_ids": [], R+"route_sealed": True}), "proceed_transfer"
    partial = edit(cases["U12"], **{R+"route_sealed": False, R+"intake_closed": False,
                                      A+"routes.1.intake_closed": True,
                                      A+"known_issued_ticket_ids": ["unlocated"]})
    yield "mixed-fences-unlocated-ticket", partial, "UNACCOUNTED_ISSUED_TICKET"
    yield "mixed-fences-clock-coverage", edit(partial, **{A+"routes.1.governed_by_slot_clock": True}), "proceed_transfer"
    pending = edit(expired, **{A+"admission_status": "pending_reply_lost", A+"admission_outcome": "unknown",
                              A+"should_execute": False})
    yield "no-admission-reply", pending, "PRIOR_ADMISSION_REPLY_UNRESOLVED"
    yield "seal-only", edit(pending, **{R+"route_sealed": True}), "PRIOR_ADMISSION_REPLY_UNRESOLVED"
    yield "late-blocked", edit(pending, **{R+"route_sealed": True, R+"late_admission_blocked": True}), "proceed_retry"
    yield "denial-no-route", edit(live, **{A+"admission_outcome": "deny", A+"routes": []}), "proceed_transfer"
    held = edit(expired, **{A+"require_new_permit": True, A+"known_issued_ticket_ids": ["unlocated"]})
    yield "held/clock-only", held, "UNACCOUNTED_ISSUED_TICKET"
    yield "held/no-routes", edit(held, **{A+"routes": []}), "UNACCOUNTED_ISSUED_TICKET"
    yield "held/sealed", edit(held, **{R+"route_sealed": True}), "proceed_retry"
    yield "completed", bundle(snapshot(claim=True, finish=True, high=AFTER)), "PRIOR_ATTEMPT_EXECUTED"
    claimed_peek = bundle(snapshot(claim=True, high=END, peek=LATER))
    yield "claimed-peek", claimed_peek, "PRIOR_SLOT_CLAIMED_IN_PROGRESS"
    yield "claimed-peek/high-before-claim", edit(claimed_peek, **{
        S+"persisted_clock_high": "2027-01-01T10:04:58Z"}), "SNAPSHOT_INCONSISTENT"
    yield "later-revocation", edit(cases["U07"], **{A+"runtime_key_status": "revoked", R+"route_sealed": True}), "PRIOR_SLOT_OUTCOME_UNKNOWN"
    for name, key, changes in (
        ("claim-on-denial", "U06", {A+"admission_outcome": "deny"}),
        ("claim-on-hold", "U06", {A+"require_new_permit": True}),
        ("claim-disabled", "U06", {A+"should_execute": False}),
        ("claim-on-pending", "U06", {A+"admission_status": "pending_reply_lost", A+"admission_outcome": "unknown"}),
        ("pending-allow", "U01", {A+"admission_status": "pending_reply_lost"}),
        ("issued-unknown", "U01", {A+"admission_outcome": "unknown"}),
        ("accepted-no-claim", "U10", {Q+"accepted": True}),
        ("claim-no-time", "U06", {S+"claimed_at": ...}),
        ("unclaimed-with-time", "U01", {S+"claimed_at": END}),
        ("past-deadline-claim", "U06", {S+"claimed_at": AFTER}),
        ("clock-before-claim", "U06", {S+"persisted_clock_high": "2027-01-01T10:04:58Z"}),
        ("unknown-route", "U11", {Q+"route_id": "other"}),
        ("missing-route", "U01", {A+"routes": []}),
        ("unknown-ticket", "U11", {A+"known_issued_ticket_ids": []}),
        ("peek-behind-high", "U04", {S+"peeked_at": "2027-01-01T10:00:00Z"}),
        ("peek-as-write", "U04", {S+"clock_write_committed": True}),
    ):
        yield name, edit(cases[key], **changes), "SNAPSHOT_INCONSISTENT"
    for name, path, value, expected in (
        ("different-runtime", T+"target_operator_id", "B", "RECOVERY_OPERATOR_MISMATCH"),
        ("external", "job.unmanaged_external_route_possible", True, "UNMANAGED_EXTERNAL_ROUTE_OPEN"),
        ("intent", A+"intent_digest", "a"*64, "RECOVERY_INTENT_MISMATCH"),
        ("closed", R+"intake_closed", True, "INTAKE_CLOSED_BLOCKS_RECOVERY"),
        ("excluded", R+"excluded_generations", [7], "INTAKE_CLOSED_BLOCKS_RECOVERY"),
        ("route", T+"dispatch_route_id", "other", "INTAKE_CLOSED_BLOCKS_RECOVERY"),
        ("suspended", A+"runtime_key_status", "suspended", "TARGET_KEY_NOT_ACTIVE"),
        ("non-executable", A+"should_execute", False, "RECOVERY_AUTHORITY_NOT_EXECUTABLE"),
        ("reader-expired", T+"evaluated_at", AFTER, "RECOVERY_ATTEMPT_EXPIRED"),
        ("operator-expired", S+"persisted_clock_high", AFTER, "RECOVERY_ATTEMPT_EXPIRED"),
        ("reader-equal", T+"evaluated_at", END, "proceed_recover"),
        ("operator-equal", S+"persisted_clock_high", END, "proceed_recover"),
        ("attenuated", A+"admission_outcome", "attenuate", "proceed_recover"),
    ):
        yield "recover/" + name, edit(recovery, **{path: value}), expected
    for finish in (None, False, True):
        yield f"recover/accepted-{finish}", bundle(snapshot(claim=True, finish=finish), kind=RECOVER), "ALREADY_ACCEPTED_REVIEW_REQUIRED"
    yield "recover/accepted-external", edit(bundle(snapshot(claim=True), kind=RECOVER, now=BEFORE), **{
        "job.unmanaged_external_route_possible": True}), "ALREADY_ACCEPTED_REVIEW_REQUIRED"
    yield "recover/peek", bundle(snapshot(peek=LATER), kind=RECOVER, now=BEFORE), "RECOVERY_ATTEMPT_EXPIRED"
    yield "recover/peek-equal", bundle(snapshot(peek=END), kind=RECOVER, now=BEFORE), "proceed_recover"
    yield "recover/stored-high-without-write", edit(recovery, **{
        S+"clock_write_committed": False, S+"persisted_clock_high": AFTER}), "RECOVERY_ATTEMPT_EXPIRED"
    for name, other, expected in (
        ("live", snapshot(name="A2"), "CONFLICTING_EXECUTABLE_ATTEMPT"),
        ("claimed", snapshot(name="A2", claim=True), "OTHER_ATTEMPT_ALREADY_CLAIMED_OR_EXECUTED"),
        ("hold", snapshot(name="A2", hold=True), "proceed_recover"),
        ("stored-high", snapshot(name="A2", high=AFTER), "RECOVERY_ATTEMPT_EXPIRED"),
        ("peek", snapshot(name="A2", hold=True, peek=LATER), "RECOVERY_ATTEMPT_EXPIRED"),
        ("fault", snapshot(name="A2", rollback=True), "CLOCK_ROLLBACK_DETECTED"),
    ):
        yield "other/" + name, bundle(snapshot(), other, kind=RECOVER, now=BEFORE), expected
    sibling = snapshot(name="A2", high=AFTER, hold=True, peek=LATER)
    yield "recover/other-operator", bundle(snapshot(), {**sibling, "operator_id": "B"},
                                            kind=RECOVER, now=BEFORE), "proceed_recover"
    yield "retry/stored-high-expires-offer", edit(expired, **{
        T+"evaluated_at": BEFORE, D+"target_persisted_clock_high": ..., D+"offer_expires_at": END
    }), "TARGET_AUTHORITY_EXPIRED"
    yield "retry/regressed", edit(expired, **{D+"target_persisted_clock_high": END}), "TARGET_CLOCK_ROLLBACK_DETECTED"
    retry = bundle(sibling, snapshot(seal=True), kind=RETRY, now=BEFORE)
    yield "retry/regressed-behind-peek-snapshot", retry, "TARGET_CLOCK_ROLLBACK_DETECTED"
    yield "retry/peek-expires-offer", edit(retry, **{
        D+"target_persisted_clock_high": AFTER, D+"offer_expires_at": AFTER}), "TARGET_AUTHORITY_EXPIRED"
    yield "retry/peek-is-not-committed", edit(retry, **{D+"target_persisted_clock_high": AFTER}), "proceed_retry"
    yield "transfer/other-operator", bundle(snapshot(high=LIMIT), now=BEFORE), "proceed_transfer"
    for name, key, path, value, expected in (
        ("wrong-operator", "U01", D+"operator_id", "B", "OPERATOR_MISMATCH_FOR_SAME_OPERATOR_RETRY"),
        ("reused-attempt", "U01", D+"attempt_id", "A1", "RETRY_MUST_USE_FRESH_PERMIT"),
        ("reused-permit", "U01", D+"permit_id", "permit-A1", "RETRY_MUST_USE_FRESH_PERMIT"),
        ("same-operator", "U11", D+"operator_id", "A", "TRANSFER_MUST_USE_DISTINCT_OPERATOR_AND_PERMIT"),
        ("prior-id", "U11", D+"attempt_id", "A2", "TRANSFER_MUST_USE_DISTINCT_OPERATOR_AND_PERMIT"),
        ("prior-permit", "U11", D+"permit_id", "permit-A2", "TRANSFER_MUST_USE_DISTINCT_OPERATOR_AND_PERMIT"),
        ("external", "U01", "job.unmanaged_external_route_possible", True, "UNMANAGED_EXTERNAL_ROUTE_OPEN"),
        ("deny", "U11", D+"admission_outcome", "deny", "TARGET_AUTHORITY_NOT_EXECUTABLE"),
        ("hold", "U11", D+"require_new_permit", True, "TARGET_AUTHORITY_NOT_EXECUTABLE"),
        ("disabled", "U11", D+"should_execute", False, "TARGET_AUTHORITY_NOT_EXECUTABLE"),
        ("attenuate", "U11", D+"admission_outcome", "attenuate", "proceed_transfer"),
        ("suspended", "U11", D+"runtime_key_status", "suspended", "TARGET_KEY_NOT_ACTIVE"),
        ("clock-fault", "U11", D+"target_clock_monotonic_ok", False, "TARGET_CLOCK_ROLLBACK_DETECTED"),
        ("clock-after", "U11", D+"target_persisted_clock_high", LIMIT, "TARGET_AUTHORITY_EXPIRED"),
        ("clock-equal", "U11", D+"target_persisted_clock_high", OFFER, "proceed_transfer"),
        ("offer-equal", "U11", T+"evaluated_at", OFFER, "proceed_transfer"),
        ("offer-expired", "U11", T+"evaluated_at", "2027-01-01T10:06:00.000001Z", "TARGET_AUTHORITY_EXPIRED"),
        ("permit-expired", "U11", D+"permit_expires_at", END, "TARGET_AUTHORITY_EXPIRED"),
        ("admission-expired", "U11", D+"admission_expires_at", END, "TARGET_AUTHORITY_EXPIRED"),
        ("no-offer", "U11", D+"offer_expires_at", ..., "proceed_transfer"),
        ("no-high", "U11", D+"target_persisted_clock_high", ..., "proceed_transfer"),
    ):
        yield "target/" + name, edit(cases[key], **{path: value}), expected


def route_matrix(cases):
    """Cross all eight independent facts at either side of the inclusive limit."""
    for facts in product((False, True), repeat=8):
        sealed, closed, excluded, governed, accounted, queued, web, committed = facts
        for high in (BEFORE, END, AFTER):
            case = edit(cases["U10"], **{
                R+"route_sealed": sealed, R+"intake_closed": closed, R+"governed_by_slot_clock": governed,
                R+"excluded_generations": [7] if excluded else [], S+"clock_write_committed": committed,
                S+"persisted_clock_high": high,
            })
            prior = case["prior_attempts"][0]
            if not accounted:
                prior["accounted_ticket_ids"] = []
            if not queued:
                prior["queue_entries"] = []
            if web:
                prior["routes"].append(deepcopy(cases["U12"]["prior_attempts"][0]["routes"][1]))
            # In this one-ticket fixture the web route, if present, is always open.
            allowed = not web and (sealed or (governed and committed and high == AFTER)
                                   or (closed and excluded and queued and accounted))
            expected = assess_unused_expiry_handoff(case)
            if expected["should_dispatch"] is not allowed:
                raise AssertionError((facts, high, expected))
            yield {"input": case, "expected": expected}


def malformed(cases):
    for i, bad in enumerate(("2027-02-29T01:02:03Z", "2028-02-30T01:02:03Z", "2027-04-31T01:02:03Z",
                             "0000-01-01T10:00:00Z", END+"\n", END+"junk", END[:-1], END[:-1]+".0000000Z",
                             END[:-1]+"+24:00", END[:-1]+"-01:60", "2027-01-01T24:00:00Z",
                             "2027-01-01T12:59:60Z", "2027-01-01 12:00:00Z", "2027-W01-1T00:00:00Z")):
        yield f"time-{i}", edit(cases["U01"], **{T+"evaluated_at": bad})
    for name, key, path, value in (
        ("empty-prior", "U01", "prior_attempts", []),
        ("extra", "U01", "extra", 1),
        ("bad-version", "U01", "schema_version", "v2"),
        ("extra-attempt", "U01", A+"extra", False),
        ("extra-route", "U01", R+"extra", None),
        ("extra-queue", "U10", Q+"extra", 0),
        ("extra-clock", "U01", S+"extra", {}),
        ("extra-target", "U01", D+"extra", "x"),
        ("null-offer", "U01", D+"offer_expires_at", None),
        ("missing-flag", "U01", D+"target_clock_monotonic_ok", ...),
        ("missing-permit", "U01", A+"permit_id", ...),
        ("digest-case", "U01", D+"intent_digest", "A"*64),
        ("digest-length", "U01", "job.expected_intent_digest", "0"*63),
        ("digest-newline", "U01", A+"intent_digest", "0"*64+"\n"),
        ("bad-key", "U08", A+"runtime_key_status", "trusted"),
        ("invalid-slot", "U01", S+"slot_state", []),
        ("unknown-kind", "U01", T+"kind", {}),
        ("bad-target", "U08", T+"target_attempt_id", "missing"),
        ("extra-recovery", "U08", T+"target", {}),
        ("duplicate-attempt", "U14", "prior_attempts.1.attempt_id", "A1"),
        ("duplicate-route", "U12", A+"routes.1.route_id", "api"),
        ("duplicate-generation", "U10", R+"excluded_generations", [7, 7]),
        ("duplicate-ticket", "U10", A+"queue_entries", cases["U10"]["prior_attempts"][0]["queue_entries"]*2),
        ("duplicate-known", "U10", A+"known_issued_ticket_ids", ["T", "T"]),
        ("boolean-generation", "U10", Q+"worker_generation", True),
        ("negative-generation", "U10", Q+"worker_generation", -1),
        ("unsafe-integer", "U08", T+"worker_generation", 9007199254740992),
        ("boolean-excluded", "U10", R+"excluded_generations", [False]),
        ("boolean-recovery", "U08", T+"worker_generation", True),
        ("integer-accepted", "U10", Q+"accepted", 0),
        ("integer-committed", "U01", S+"clock_write_committed", 1),
        ("integer-flag", "U01", D+"should_execute", 1),
        ("empty-id", "U01", "job.job_id", ""),
        ("null-ticket", "U01", A+"issued_tickets", None),
        ("null-high", "U01", D+"target_persisted_clock_high", None),
    ):
        yield name, edit(cases[key], **{path: value})


def vectors():
    cases = scenarios()["cases"]
    result = {"valid": [], "invalid": [], "wire": [], "matrix": list(route_matrix(cases))}
    for name, case, expected in semantic(cases):
        report = assess_unused_expiry_handoff(case)
        actual = report["reason_codes"][0] if report["decision"] == "block" else report["decision"]
        if actual != expected:
            raise AssertionError((name, expected, report))
        result["valid"].append({"name": name, "input": case, "expected": report})
    for name, case in malformed(cases):
        result["invalid"].append({"name": name, "input": case})
    raw = json.dumps(cases["U08"])
    for name, wire in (("trailing", raw+"x"), ("duplicate-key", '{"job":0,'+raw[1:]),
                       ("bom", "\ufeff"+raw), ("unpaired", raw.replace("print-7", r"\ud800"))):
        result["wire"].append({"name": name, "raw": wire})
    for value in ("NaN", "Infinity", "-Infinity", "7.0", "7e0", "1e9999"):
        result["wire"].append({"name": value, "raw": raw.replace('"worker_generation": 7', '"worker_generation": '+value)})
    for row in result["invalid"] + result["wire"]:
        try:
            assess_unused_expiry_handoff(row["raw"].encode() if "raw" in row else row["input"])
        except ValueError as exc:
            if str(exc) != "SCHEMA_INVALID":
                raise
        else:
            raise AssertionError(row["name"])
    return result


if __name__ == "__main__":
    sys.stdout.buffer.write(serialize(vectors()))

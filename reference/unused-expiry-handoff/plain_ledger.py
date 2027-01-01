"""Two plain ledger projections with fixture-only authentication."""

from __future__ import annotations

from copy import deepcopy
import hmac
from importlib.util import module_from_spec, spec_from_file_location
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

from _vate_unused_expiry_handoff import instant

# Public test material. The two policies verify their own projected event batch.
FIXTURE_KEY = b"print-job-ledger-fixture-v1"


def _tag(view, events):
    raw = json.dumps(events, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hmac.digest(FIXTURE_KEY, view + b"\x00" + raw, "sha256")


def _signed(view, events):
    return {"events": events, "tag": _tag(view, events)}


def _verified(view, batch):
    if not hmac.compare_digest(_tag(view, batch["events"]), batch["tag"]):
        raise ValueError("LEDGER_TAG_MISMATCH")
    return batch["events"]


def _permit(record):
    return dict(operator=record["operator_id"], permit=record["permit_id"], id=record["attempt_id"],
                intent=record["intent_digest"], key=record["runtime_key_status"],
                outcome=record["admission_outcome"], execute=record["should_execute"],
                renew=record["require_new_permit"], limits=[record[k] for k in (
                    "permit_expires_at", "admission_expires_at", "ticket_expires_at", "offer_expires_at")
                    if k in record])


def ledger_inputs(case):
    """Project the same observations before either policy runs. No verdicts or scenario IDs."""
    job, request = case["job"], case["transition"]
    limited = dict(job=job["job_id"], intent=job["expected_intent_digest"], when=request["evaluated_at"],
                   unmanaged=job["unmanaged_external_route_possible"], action=request["kind"], history=[])
    if "target" in request:
        limited["candidate"] = _permit(request["target"])
    else:
        limited.update(recover=request["target_attempt_id"], operator=request["target_operator_id"],
                       route=request["dispatch_route_id"], generation=request["worker_generation"])
    for a in case["prior_attempts"]:
        event = _permit(a)
        event.update(status=a["admission_status"], completed=a["slot_snapshot"]["slot_state"] == "completed_executed",
                     submissions=[(q["ticket_id"], q["route_id"], q["worker_generation"]) for q in a["queue_entries"]],
                     stops={r["route_id"]: (r["route_sealed"], r["intake_closed"], r["excluded_generations"])
                            for r in a["routes"] if r["route_sealed"] or r["intake_closed"] or r["excluded_generations"]})
        limited["history"].append(event)

    full = deepcopy(limited)
    for event, a in zip(full["history"], case["prior_attempts"]):
        event.update(observation=a["slot_snapshot"], inventory=a["routes"], queue=a["queue_entries"],
                     issued=a.get("issued_tickets", []), known=a["known_issued_ticket_ids"],
                     accounted=a["accounted_ticket_ids"])
    if "target" in request:
        dest = request["target"]
        full["candidate"].update(monotonic=dest["target_clock_monotonic_ok"],
                                 high=dest.get("target_persisted_clock_high"))
    return _signed(b"L-Full", full), _signed(b"L-Conventional", limited)


def _live(event):
    return event["outcome"] in ("allow", "attenuate") and event["execute"] and not event["renew"]


def _limit(event):
    return min(map(instant, event["limits"]))


def _availability(event):
    """Return (available for recovery checks, released for a different attempt)."""
    slot, routes = event["observation"], event["inventory"]
    if not slot["clock_monotonic_ok"] or slot["slot_state"] != "unclaimed" or "claimed_at" in slot:
        return False, False
    if "peeked_at" in slot and (slot["clock_write_committed"] or
                                instant(slot["peeked_at"]) < instant(slot["persisted_clock_high"])):
        return False, False
    pending = event["status"] != "issued"
    if pending != (event["outcome"] == "unknown") or (not routes and (pending or _live(event))):
        return False, False
    if any(q["accepted"] for q in event["queue"]):
        return False, False
    index = {r["route_id"]: r for r in routes}
    tickets = event["queue"] + event["issued"]
    known = set(event["known"])
    if not set(event["accounted"]) <= known or any(
            q["route_id"] not in index or q["ticket_id"] not in known for q in tickets):
        return False, False
    absent = known - (set(event["accounted"]) & {q["ticket_id"] for q in tickets})
    sealed = bool(routes) and all(r["route_sealed"] for r in routes)
    if pending:
        return False, sealed and all(r["late_admission_blocked"] for r in routes)
    if not _live(event):
        return False, sealed or not absent

    live_routes = {name for name, r in index.items() if not r["intake_closed"]}
    for q in tickets:
        route = index[q["route_id"]]
        if q["worker_generation"] not in route["excluded_generations"]:
            live_routes.add(q["route_id"])
    live_routes.difference_update(name for name, r in index.items() if r["route_sealed"])
    clock = slot["clock_write_committed"] and instant(slot["persisted_clock_high"]) > _limit(event)
    covers_inventory = clock and all(
        r["route_sealed"] or r["governed_by_slot_clock"] for r in routes)
    if absent and not (sealed or covers_inventory):
        return False, False
    released = not live_routes or (clock and all(index[name]["governed_by_slot_clock"] for name in live_routes))
    return not absent, released


def _clock_allows(view, event, now):
    limit = _limit(event)
    if now > limit or not event.get("monotonic", True):
        return False
    high = instant(event["high"]) if event.get("high") is not None else None
    if high is not None and high > limit:
        return False
    for prior in view["history"]:
        if prior["operator"] != event["operator"] or "observation" not in prior:
            continue
        slot = prior["observation"]
        stored = instant(slot["persisted_clock_high"])
        if stored > limit or (high is not None and high < stored):
            return False
        if "peeked_at" in slot and instant(slot["peeked_at"]) > limit:
            return False
    return True


def _recover(view, event, now):
    if event["completed"] or view["unmanaged"] or event["status"] != "issued" or not _live(event):
        return False
    if event["operator"] != view["operator"] or event["intent"] != view["intent"] or event["key"] != "active":
        return False
    route = view["route"]
    # Without a single-use slot record, avoid resubmitting a known queued request.
    if "inventory" not in event and event["submissions"]:
        return False
    if "inventory" in event:
        if not _availability(event)[0] or not any(r["route_id"] == route for r in event["inventory"]):
            return False
    sealed, closed, excluded = event["stops"].get(route, (False, False, []))
    return not sealed and not closed and view["generation"] not in excluded and _clock_allows(view, event, now)


def _candidate(view, now):
    dest, history = view["candidate"], view["history"]
    if view["unmanaged"] or dest["key"] != "active" or not _live(dest) or dest["intent"] != view["intent"]:
        return "block"
    if not _clock_allows(view, dest, now):
        return "block"
    retry = view["action"] == "retry_fresh_permit_same_operator"
    for old in history:
        if old["permit"] == dest["permit"] or old["id"] == dest["id"] or (old["operator"] == dest["operator"]) != retry:
            return "block"
    return "proceed_retry" if retry else "proceed_transfer"


def _decide(view, released):
    now = instant(view["when"])
    for event in view["history"]:
        if event["id"] == view.get("recover"):
            if not _recover(view, event, now):
                return "block"
        elif not released(event, now):
            return "block"
    if "recover" in view:
        return "proceed_recover"
    return _candidate(view, now)


def plain_ledger_full(batch):
    return _decide(_verified(b"L-Full", batch), lambda event, now: _availability(event)[1])


def plain_ledger_conventional(batch):
    def released(event, now):
        # A stop can prevent another submission. It cannot say whether a
        # worker had already accepted this one. Use the ledger's expiry rule.
        if event["completed"] or event["status"] != "issued":
            return False
        return not _live(event) or now > _limit(event)

    return _decide(_verified(b"L-Conventional", batch), released)

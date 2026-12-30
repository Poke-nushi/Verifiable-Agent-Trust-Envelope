"""Read one authorized report handoff. No workspace access or execution handles."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import request_binding as b


def instant(value):
    parsed = b.core.safe_parse_time(value)
    b.need(parsed is not None, "INVALID_TIME")
    return parsed


def names(values):
    b.need(type(values) is list, "EXPECTED_NAMES")
    for value in values:
        b.text(value)
    b.need(len(set(values)) == len(values), "DUPLICATE_NAME")
    return set(values)


def _target(target):
    b.exact(target, {"request_ref", "report_ref", "source", "principal", "routes"})
    for key in ("request_ref", "report_ref"):
        b.validate_reference(target[key])
    for key in ("source", "principal"):
        b.text(target[key])
    b.need(names(target["routes"]), "NO_ROUTES")


def selected(request, report, target):
    """Check all available originals against the application's independent selection."""
    _target(target)
    if report is not None:
        b.need(type(report) is bytes, "EXPECTED_REPORT_BYTES")
        b.need(b.reference(report) == target["report_ref"], "WRONG_REPORT")
        b.need(type(b.decode(report)) is dict, "EXPECTED_REPORT_OBJECT")
    if request is None:
        return None
    task = b.decode(request)
    b.need(b.reference(request) == target["request_ref"], "WRONG_REQUEST")
    b.exact(task, {"operation", "principal", "source", "report_ref", "recipients",
                   "mode", "issued_at", "expires_at"})
    b.text(task["operation"])
    b.need(names(task["recipients"]) and task["mode"] in ("partial", "together", "prepare"),
           "INVALID_TASK")
    b.need(instant(task["issued_at"]) < instant(task["expires_at"]), "INVALID_TASK_WINDOW")
    b.need(all(task[k] == target[k] for k in ("principal", "source", "report_ref")),
           "WRONG_TASK_SCOPE")
    return task


def _history(queries, routes, people):
    """All query results are scoped by the enclosing observation, including its instant."""
    b.need(type(queries) is list, "INVALID_QUERIES")
    covered = {p: {"grant": set(), "notice": set()} for p in people}
    records = {p: {} for p in people}
    for query in queries:
        b.exact(query, {"route", "kind", "checked", "rows"})
        route, kind, rows = query["route"], query["kind"], query["rows"]
        b.need(route in routes and kind in ("grant", "notice"), "WRONG_QUERY")
        checked = names(query["checked"])
        b.need(checked <= people and type(rows) is dict and rows.keys() <= checked,
               "OUT_OF_SCOPE_ROW")
        for person in checked:
            seen = covered[person][kind]
            b.need(route not in seen, "DUPLICATE_QUERY")
            seen.add(route)
        for person, value in rows.items():
            allowed = ("applied", "withdrawn") if kind == "grant" else ("sent",)
            b.need(value in allowed and kind not in records[person], "INVALID_EFFECT")
            records[person][kind] = value

    # Retain every observed effect for consistency checks. Coverage determines
    # whether an absent row means unused and whether a grant is still sufficient.
    missing = {}
    for person, scope in covered.items():
        missing[person] = {}
        for kind, seen in scope.items():
            absent = sorted(set(routes) - seen)
            missing[person][kind] = absent
            records[person].setdefault(kind, "unknown" if absent else "unused")
    return records, missing


def _observation(raw, context):
    target, assignment = context["target"], context["assignment"]
    b.need(b.reference(raw) == context["observation_ref"], "WRONG_OBSERVATION")
    row = b.decode(raw)
    b.exact(row, {"request_ref", "report_ref", "source", "principal", "assignment",
                  "observed_at", "active", "draft_ref", "viewers", "rights", "queries", "batch"})
    b.need(all(row[key] == target[key] for key in ("request_ref", "report_ref", "source", "principal")),
           "WRONG_OBSERVATION_SCOPE")
    b.need(b.encode(row["assignment"]) == b.encode(assignment), "WRONG_ASSIGNMENT")
    observed = instant(row["observed_at"])
    b.need(instant(assignment["since"]) <= observed <= instant(assignment["until"])
           and observed <= instant(context["received_at"]), "CLOCK_CONFLICT")
    b.need(row["draft_ref"] in (None, target["report_ref"]), "WRONG_DRAFT")
    return row


def _snapshot(row, task, context):
    issued, observed = instant(task["issued_at"]), instant(row["observed_at"])
    people = set(task["recipients"])
    rights = row["rights"]
    b.exact(rights, {"prepare", "grant", "notify", "exclusive", "atomic"})
    b.need(type(row["active"]) is bool and all(type(rights[k]) is bool
           for k in ("prepare", "exclusive", "atomic")), "EXPECTED_BOOLEAN")
    for group in (rights["grant"], rights["notify"], row["viewers"]):
        b.need(names(group) <= people, "OUTSIDE_TEAM")
    history, missing = _history(row["queries"], context["target"]["routes"], people)
    if any(r["grant"] in ("applied", "withdrawn") or r["notice"] == "sent"
           for r in history.values()):
        b.need(row["draft_ref"] and task["mode"] != "prepare", "UNEXPECTED_RELEASE")

    batch = row["batch"]
    if batch is not None:
        b.exact(batch, {"at", "grants", "inbox"})
        b.need(task["mode"] == "together" and row["draft_ref"]
               and issued <= instant(batch["at"]) <= min(observed, instant(task["expires_at"]))
               and names(batch["grants"]) == names(batch["inbox"]) == people
               and all("unused" not in r.values() for r in history.values()), "WRONG_BATCH")
    return history, missing


def _check_person(person, record, gaps, row, together, ready, live):
    """Return an explanation and useful record lookups, separately from any proposal."""
    grant, notice = record["grant"], record["notice"]
    viewer = person in row["viewers"]
    rights = row["rights"]
    if grant == "withdrawn":
        return "withdrawn", {}
    if not viewer and (notice == "sent" or grant == "applied" or row["batch"]):
        return "access_lost", {}

    unknown = [k for k, v in record.items() if v == "unknown"]
    if grant == "applied" and gaps["grant"]:
        unknown.append("grant")

    # A batch proves delivery then. Individual access may have changed since.
    if row["batch"]:
        if "grant" in unknown:
            return "unconfirmed", {"grant": "confirm"}
        return "confirmed", {}
    if together and (grant == "applied" or notice == "sent" or viewer):
        return "no_new_batch", {}

    if not together and viewer and row["draft_ref"]:
        if notice == "sent" and not unknown:
            return "confirmed", {}
        if notice != "unused":
            return "unconfirmed", {k: "confirm" for k in unknown}

    if not live:
        return "inactive", {}
    if not ready:
        return "need_draft", {}
    if not rights["exclusive"]:
        return "need_exclusion", {}
    if person not in rights["notify"]:
        return "need_notification_right", {}
    if not viewer and person not in rights["grant"]:
        return "need_grant_right", {}
    if unknown:
        return "unconfirmed", {k: "continue" for k in unknown}
    return ("notify" if viewer else "share_and_notify"), {}


def _decide(task, row, history, missing, context):
    mode, people = task["mode"], task["recipients"]
    now = instant(context["cutoff"])
    staged = row["draft_ref"] is not None
    expired = now > instant(task["expires_at"])
    retired = now > instant(context["assignment"]["until"])
    live = row["active"] and not expired and not retired
    prepare = live and not staged and row["rights"]["prepare"]
    together = mode == "together"
    reasons, proposals, needs, confirmed = {}, {}, [], []
    for person in people:
        if mode == "prepare":
            reasons[person] = "prepare_only"
            continue
        reason, reads = _check_person(person, history[person], missing[person], row,
                                      together, staged or prepare, live)
        if reason == "confirmed":
            confirmed.append(person)
        elif reason in ("share_and_notify", "notify"):
            proposals[person] = reason
            reason = "eligible"
        reasons[person] = reason
        for kind, purpose in reads.items():
            needs.append({"person": person, "record": kind, "for": purpose,
                          "routes": missing[person][kind]})

    hold = None
    if together and row["batch"] is None:
        # Without an original commit we can neither credit a set of individual
        # effects as simultaneous nor repair an earlier publication one by one.
        possible = staged and all("unused" not in r.values() for r in history.values())
        if possible:
            needs.append({"record": "batch", "for": "confirm", "source": task["source"]})
        if not row["rights"]["atomic"]:
            hold = "need_atomic_release"
        elif len(proposals) != len(people):
            hold = "need_whole_group"
        if hold:
            proposals.clear()
            if hold == "need_atomic_release" or any(
                    r not in ("eligible", "unconfirmed") for r in reasons.values()):
                needs = [item for item in needs if item["for"] != "continue"]

    return {"status": "assessed", "mode": mode, "observed_at": row["observed_at"],
            "revoked": not row["active"], "expired": expired, "retired": retired,
            "draft_ref": row["draft_ref"], "staged": staged, "batch": row["batch"],
            "history": history, "viewers": row["viewers"], "missing_routes": missing,
            "rights": row["rights"], "reasons": reasons, "needs": needs, "batch_hold": hold,
            "prepare": prepare, "actions": proposals, "confirmed": confirmed,
            "complete": staged if mode == "prepare" else len(confirmed) == len(people)}


def _wait(status, record, source, mode=None):
    return {"status": status, "mode": mode, "actions": {}, "prepare": False,
            "confirmed": [], "complete": False,
            "needs": [{"record": record, "source": source, "for": "assess"}]}


def _originals(bundle):
    """Check the packet shape and UTF-8 without interpreting unselected content."""
    b.exact(bundle, set(), {"request", "report", "observation"})
    originals = {}
    for key, value in bundle.items():
        if value is not None:
            b.need(type(value) is str, "EXPECTED_ORIGINAL")
            try:
                originals[key] = value.encode()
            except UnicodeEncodeError as error:
                raise b.Invalid("INVALID_UNICODE") from error
    return originals


def assess(bundle, *, context):
    """Use only material released by the trusted host. Context comes from its own records."""
    originals = _originals(bundle)
    if context is None:
        return _wait("select_request", "selection", "application")
    b.exact(context, {"target", "assignment", "observation_ref", "received_at", "cutoff"},
            {"max_age_seconds"})
    age = context.get("max_age_seconds", 0)
    b.need(type(age) is int and age >= 0, "INVALID_AGE")
    # Validate even on a wait and keep the editable result separate from the host's records.
    context = b.decode(b.encode(context))
    target, assignment = context["target"], context["assignment"]
    b.exact(assignment, {"actor", "generation", "since", "until"})
    b.text(assignment["actor"])
    since = instant(assignment["since"])
    b.need(type(assignment["generation"]) is int and assignment["generation"] > 0
           and since <= instant(assignment["until"]), "INVALID_ASSIGNMENT")
    cutoff = instant(context["cutoff"])
    b.need(since <= cutoff, "CLOCK_CONFLICT")
    if context["observation_ref"] is not None or context["received_at"] is not None:
        b.need(since <= instant(context["received_at"]), "CLOCK_CONFLICT")

    task = selected(originals.get("request"), originals.get("report"), target)
    if task is not None:
        b.need(instant(task["issued_at"]) <= since, "CLOCK_CONFLICT")
    row = None
    if context["observation_ref"] is not None:
        b.validate_reference(context["observation_ref"])
        if "observation" in originals:
            row = _observation(originals["observation"], context)
    if task is None:
        return _wait("missing_request", "request", target["principal"])
    mode = task["mode"]
    if row is not None:
        history, missing = _snapshot(row, task, context)
    if "report" not in originals:
        return _wait("missing_report", "report", target["principal"], mode)
    if row is None:
        return _wait("missing_observation", "observation", target["source"], mode)
    if instant(context["received_at"]) > cutoff:
        return _wait("not_received", "observation", target["source"], mode)
    if (cutoff - instant(row["observed_at"])) // timedelta(microseconds=1) > age * 1_000_000:
        return _wait("stale", "observation", target["source"], mode)
    return {**_decide(task, row, history, missing, context), "evidence": context}


def replay(bundle, *, context):
    """Reconstruct the assessment at the saved cutoff. This result has no live handle."""
    return {"historical": assess(bundle, context=context)}


def _delivery_records(raw, context, task):
    row = b.decode(raw)
    scope = {"request_ref", "report_ref", "source", "principal"}
    b.exact(row, scope | {"observed_at", "checked", "events"})
    b.need(all(row[k] == context["target"][k] for k in scope), "WRONG_DELIVERY_SCOPE")
    observed = instant(row["observed_at"])
    issued = instant(task["issued_at"])
    b.need(issued <= observed, "CLOCK_CONFLICT")
    if context["time_basis"] == "shared_clock":
        b.need(observed <= instant(context["cutoff"]), "CLOCK_CONFLICT")
    b.exact(row["checked"], {"grant", "notice"})
    people = names(context["recipients"])
    checked = {kind: names(value) for kind, value in row["checked"].items()}
    b.need(all(group <= people for group in checked.values()), "OUT_OF_SCOPE_ROW")
    b.need(type(row["events"]) is list, "INVALID_DELIVERY_EVENTS")
    b.need(task["mode"] != "prepare" or not row["events"], "UNEXPECTED_RELEASE")
    together = task["mode"] == "together"
    if together:
        b.need(len(row["events"]) <= 1, "WRONG_BATCH")
    events = {p: {} for p in people}
    # Filtering a desk export preserves commit order, including ties.
    previous = issued
    latest = min(observed, instant(task["expires_at"]))
    for event in row["events"]:
        b.exact(event, {"at", "actor", "grants", "inbox"})
        b.text(event["actor"])
        at = instant(event["at"])
        b.need(previous <= at <= latest, "CLOCK_CONFLICT")
        previous = at
        grants, inbox = names(event["grants"]), names(event["inbox"])
        b.need(grants or inbox, "EMPTY_DELIVERY_EVENT")
        b.need(grants <= checked["grant"] and inbox <= checked["notice"], "OUT_OF_SCOPE_ROW")
        if together:
            # Each side of a batch can have a different visibility mask.
            b.need(grants == checked["grant"] and inbox == checked["notice"], "WRONG_BATCH")
        else:
            b.need(len(grants | inbox) == 1, "INVALID_PARTIAL_RELEASE")
        for kind, group in (("grant", grants), ("notice", inbox)):
            for person in group:
                record = events[person]
                b.need(kind not in record, "DUPLICATE_DELIVERY_EFFECT")
                if kind == "grant" and "notice" in record:
                    same_time = instant(record["notice"]["at"]) == at
                    raise b.Invalid("WRONG_DELIVERY_ORDER" if same_time else "CLOCK_CONFLICT")
                record[kind] = {"at": event["at"], "actor": event["actor"]}
    return checked, events, row["observed_at"]


def _approval_record(raw, context):
    row = b.decode(raw)
    b.exact(row, {"issuer", "scope", "valid_from", "valid_until", "revoked_at", "status_through"})
    b.need(row["issuer"] == context["approval_source"], "WRONG_APPROVAL_SOURCE")
    scope = row["scope"]
    if scope is not None:
        b.exact(scope, {"request_ref", "report_ref", "source", "principal", "recipients", "operations", "actors"})
        for key in ("request_ref", "report_ref"):
            b.validate_reference(scope[key])
        for key in ("source", "principal"):
            b.text(scope[key])
        names(scope["recipients"])
        b.need(names(scope["operations"]) <= {"read", "grant", "notice"}, "INVALID_APPROVAL_OPERATION")
        if scope["actors"] not in (None, "all_assigned"):
            names(scope["actors"])
    times = {k: instant(row[k]) if row[k] is not None else None
             for k in ("valid_from", "valid_until", "revoked_at", "status_through")}
    if times["valid_from"] is not None and times["valid_until"] is not None:
        b.need(times["valid_from"] <= times["valid_until"], "INVALID_APPROVAL_WINDOW")
    if times["revoked_at"] is not None:
        b.need(times["status_through"] is not None
               and times["revoked_at"] <= times["status_through"], "INVALID_APPROVAL_STATUS")
    if context["time_basis"] == "shared_clock" and times["status_through"] is not None:
        b.need(times["status_through"] <= instant(context["cutoff"]), "CLOCK_CONFLICT")
    return row, times


def _effect_authorization(event, person, kind, approval, context):
    if approval is None:
        return "unconfirmed", "approval_record"
    row, times = approval
    scope = row["scope"]
    # Both bounds come from the approval source. Permanent revocation
    # can leave no eligible instant, even on an unrelated desk clock.
    if (times["valid_from"] is not None and times["revoked_at"] is not None
            and times["revoked_at"] <= times["valid_from"]):
        return "outside_approval", "never_effective"
    if scope is not None and (any(scope[k] != context["target"][k]
            for k in ("request_ref", "report_ref", "source", "principal"))
            or person not in scope["recipients"] or kind not in scope["operations"]
            or (isinstance(scope["actors"], list) and event["actor"] not in scope["actors"])):
        return "outside_approval", "scope_mismatch"
    at = instant(event["at"])
    if context["time_basis"] == "shared_clock":
        if times["valid_from"] is not None and at < times["valid_from"]:
            return "outside_approval", "before_approval"
        if times["valid_until"] is not None and at > times["valid_until"]:
            return "outside_approval", "after_approval"
        if times["revoked_at"] is not None and at >= times["revoked_at"]:
            return "outside_approval", "approval_revoked"
    if scope is None:
        return "unconfirmed", "approval_scope"
    if scope["actors"] is None:
        return "unconfirmed", "approval_actors"
    if context["time_basis"] != "shared_clock":
        return "not_checked", "comparable_time_basis"
    if times["valid_from"] is None or times["valid_until"] is None:
        return "unconfirmed", "approval_window"
    if times["status_through"] is None or at > times["status_through"]:
        return "unconfirmed", "approval_status_at_effect"
    return "within_approval", "scope_and_time_match"


def assess_delivery_authorization(bundle, *, context):
    """Compare past desk effects with one independently selected, required approval.

    This example assumes trusted acquisition, a non-retroactive approval start
    and authoritative status coverage through `status_through`. It does not
    authenticate either source, discover alternative approvals, or authorize
    any new execution.
    """
    b.exact(context, {"target", "recipients", "approval_source", "approval_ref",
                      "delivery_ref", "cutoff", "time_basis"})
    b.exact(bundle, {"request"}, {"delivery", "approval"})
    context = b.decode(b.encode(context))
    b.text(context["approval_source"])
    b.need(context["time_basis"] in ("shared_clock", "unestablished"), "INVALID_TIME_BASIS")
    instant(context["cutoff"])
    originals = {}
    for key, value in bundle.items():
        if value is not None:
            b.need(type(value) is str, "EXPECTED_ORIGINAL")
            try:
                originals[key] = value.encode()
            except UnicodeEncodeError as error:
                raise b.Invalid("INVALID_UNICODE") from error
    b.need("request" in originals, "MISSING_REQUEST")
    task = selected(originals["request"], None, context["target"])
    b.need(context["target"]["routes"] == ["desk"], "WRONG_DESK")
    people = names(context["recipients"])
    b.need(people and people <= set(task["recipients"]), "OUT_OF_SCOPE_RECIPIENTS")
    if context["time_basis"] == "shared_clock":
        b.need(instant(task["issued_at"]) <= instant(context["cutoff"]), "CLOCK_CONFLICT")
    pinned = {}
    for key in ("delivery", "approval"):
        ref = context[key + "_ref"]
        if ref is not None:
            b.validate_reference(ref)
        if key in originals:
            b.need(ref is not None and b.reference(originals[key]) == ref,
                   "WRONG_" + key.upper() + "_RECORD")
            pinned[key] = originals[key]
    checked, events, observed_at = {}, {}, None
    if "delivery" in pinned:
        checked, events, observed_at = _delivery_records(pinned["delivery"], context, task)
    approval = _approval_record(pinned["approval"], context) if "approval" in pinned else None
    # Report only originals actually checked, never an unfulfilled pin.
    evidence = {"request_ref": context["target"]["request_ref"],
                "delivery_ref": context["delivery_ref"] if "delivery" in pinned else None,
                "approval_ref": context["approval_ref"] if "approval" in pinned else None,
                "observed_at": observed_at, "cutoff": context["cutoff"],
                "time_basis": context["time_basis"]}
    results, needs = {}, []
    for person in context["recipients"]:
        results[person] = {}
        for kind in ("grant", "notice"):
            event = events.get(person, {}).get(kind)
            if event is not None:
                status, reason = _effect_authorization(event, person, kind, approval, context)
            elif person in checked.get(kind, ()):
                status, reason = "not_executed", "complete_search_without_effect"
            else:
                status, reason = "unconfirmed", "delivery_record"
            results[person][kind] = {"status": status, "reason": reason, "effect": event}
            if status in ("unconfirmed", "not_checked"):
                needs.append({"person": person, "record": kind, "need": reason})
    return {"recipients": results, "needs": needs, "evidence": evidence,
            "not_assessed": ["read", "prepare"]}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: folder_sharing.py RECEIVER.json < MATERIAL.json")
    try:
        with open(sys.argv[1], "rb") as saved:
            receiver = b.decode(saved.read(b.MAX_BYTES + 1))
        material = b.decode(sys.stdin.buffer.read(b.MAX_BYTES + 1))
        sys.stdout.buffer.write(b.encode(replay(material, context=receiver)) + b"\n")
    except b.Invalid as error:
        sys.exit(error.cause)
    except OSError:
        sys.exit("REPLAY_IO_ERROR")

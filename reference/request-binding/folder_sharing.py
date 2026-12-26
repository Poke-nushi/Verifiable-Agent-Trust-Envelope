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

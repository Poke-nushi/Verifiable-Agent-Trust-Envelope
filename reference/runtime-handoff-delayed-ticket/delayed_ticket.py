"""Capture or reread local histories of delayed tickets and repeat submissions."""
import argparse
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory

SAMPLE = Path(__file__).resolve().parents[1] / "runtime-handoff-sample"
# Keep the distribution free of unlisted bytecode even if a caller omits -B.
sys.dont_write_bytecode = True
sys.path.insert(0, str(SAMPLE))
try:
    import check_environment
    ENVIRONMENT = check_environment.check()
except (OSError, ValueError, ImportError, subprocess.SubprocessError) as error:
    if __name__ != "__main__":
        raise
    print(f"local handoff distribution or environment unavailable: {error}", file=sys.stderr)
    sys.exit(3)

sys.path.insert(0, str(SAMPLE / "sample"))
from dependencies import crypto
from handoff_contract import Context, decode, encode, need, unb64
from handoff_model import replay as replay_journal
from handoff_reader import assess

OPERATION = "operation-one"
# Submission order after A1's refusal. The reader derives outcomes from the journal.
CASES = {
    "no-handoff": ("A2",),
    "before-b-ticket": ("A2",),
    "handoff": ("A2", "B"),
    "handoff-both": ("A2", "B"),
    "b-revoked": ("A2", "B"),
    "b-first": ("B", "A2"),
    "return-to-a": ("A2", "A3"),
    "resend": ("A1",),
    "resend-handoff": ("A1", "B"),
}


class UsageParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(64, f"{self.prog}: {message}\n")


class AssessmentUnavailable(Exception):
    """The example could not obtain a usable selection or complete a local operation."""


def source_hashes():
    # check_environment has verified every file listed in this distribution.
    return {"SOURCE-MANIFEST.json": crypto.sha((SAMPLE / "SOURCE-MANIFEST.json").read_bytes()),
            "delayed_ticket.py": crypto.sha(Path(__file__).read_bytes())}


def selected_inputs(selection):
    return {name: (crypto.safe_read(selection / name / "context.json"),
                   crypto.safe_read(selection / name / "operation.json")) for name in CASES}


def input_hashes(inputs):
    return {name: {"context": crypto.sha(context), "operation": crypto.sha(operation)}
            for name, (context, operation) in inputs.items()}


def load_selection(selection):
    """Check the recipient's own capture record before opening any evidence."""
    try:
        record = decode(crypto.safe_read(selection / "capture.json"))
        crypto.exact(record, {"sources", "environment", "inputs"})
        if record["sources"] != source_hashes():
            raise AssessmentUnavailable("capture source mismatch: use the original distribution and example")
        inputs = selected_inputs(selection)
        if record["inputs"] != input_hashes(inputs):
            raise AssessmentUnavailable("capture input mismatch: restore the original selection")
        saved = record["environment"]
        crypto.exact(saved, ENVIRONMENT)
    except (OSError, ValueError) as error:
        raise AssessmentUnavailable(f"cannot read capture selection: {error}") from error
    # Both runs must pass the sample checks. Supported runtimes may differ.
    changed = sorted(key for key in ENVIRONMENT if saved[key] != ENVIRONMENT[key])
    if changed:
        print("environment differs from capture: " + ", ".join(changed), file=sys.stderr)
    return inputs


def require_response(action, response, expected):
    if response["status"] not in expected:
        reason = f" ({response['reason']})" if response.get("reason") else ""
        raise AssessmentUnavailable(f"{action} returned {response['status']}{reason}")


def record_case(name, case, selection, evidence):
    selection.mkdir()
    evidence.mkdir()
    crypto.exclusive_write(selection / "context.json", case.context_raw)
    crypto.exclusive_write(selection / "operation.json", encode(case.operation))

    def snapshot(phase):
        case.provider.export(OPERATION, evidence / (phase + ".json"))

    def deliver(attempt):
        ticket, proof = attempt
        response = case.provider.submit(OPERATION, ticket["attempt_id"], proof)
        require_response("submit", response, ("completed", "denied"))

    attempts = {"A1": case.attempt(), "A2": case.attempt()}
    case.clock.value += 1
    case.set_status("runtime-a", sequence=2, state="suspended", last_changed_at=case.clock())
    deliver(attempts["A1"])
    snapshot("refusal")

    def handoff(phase, **kwargs):
        # Each request uses the current revision, regardless of which attempts it cites.
        cited = ("A1", "A2") if name == "handoff-both" else ("A1",)
        ids = sorted(attempts[label][0]["attempt_id"] for label in cited)
        change = case.handoff(read_attempts=ids, **kwargs)
        require_response("handoff", change, ("committed",))
        case.reopen()
        snapshot(phase)

    case.clock.value += 1
    case.set_status("runtime-a", sequence=3, state="active", last_changed_at=case.clock())
    case.reopen()
    order = CASES[name]
    if "A3" in order:
        handoff("handoff")
        # Return to the original actor and admission before B gets any ticket.
        handoff("return", target="runtime-a", authorization=case.auth_a)
        attempts["A3"] = case.attempt()
        snapshot("a-ticket")
    elif name == "before-b-ticket":
        # Stop after A2. B never obtains a ticket in this history.
        handoff("handoff")
    elif "B" in order:
        handoff("handoff")
        attempts["B"] = case.attempt("runtime-b")
        snapshot("b-ticket")

    case.clock.value += 1
    if name == "b-revoked":
        case.set_status("runtime-b", sequence=2, state="revoked", last_changed_at=case.clock())
    for label in order:
        deliver(attempts[label])
    case.reopen()
    snapshot("final")


def capture(root):
    from fixture import Case, Keys

    sources = source_hashes()
    root.mkdir(mode=0o700)
    selection, evidence = root / "selection", root / "evidence"
    selection.mkdir()
    evidence.mkdir()
    with TemporaryDirectory(prefix="vate-delayed-ticket-") as temporary:
        for name in CASES:
            store = Path(temporary) / name
            store.mkdir()
            case = Case(store / "provider", Keys(store))
            record_case(name, case, selection / name, evidence / name)
    record = {"sources": sources, "environment": ENVIRONMENT, "inputs": input_hashes(selected_inputs(selection))}
    crypto.exclusive_write(selection / "capture.json", encode(record))
    return selection, evidence


def read_snapshots(name, context, operation, evidence):
    """Each checkpoint must extend the journal independently checked at the previous one."""
    phases = ["refusal"]
    if "A3" in CASES[name]:
        phases.extend(["handoff", "return", "a-ticket"])
    elif name == "before-b-ticket":
        phases.append("handoff")
    elif "B" in CASES[name]:
        phases.extend(["handoff", "b-ticket"])
    phases.append("final")
    checks, steps = {}, {}
    previous, last_time = [], 0
    for phase in phases:
        raw = crypto.safe_read(evidence / (phase + ".json"))
        result = assess(context.raw, operation, raw)
        bundle = decode(raw)
        records = bundle["records"]
        need(result["is_execution_ticket"] is False and result["operation_id"] == OPERATION,
             "unexpected assessment scope")
        need(len(records) > len(previous) and records[:len(previous)] == previous
             and bundle["observed_at"] >= last_time, "snapshots do not extend the same history")
        steps[phase] = [decode(unb64(item["raw"])) for item in records[len(previous):]]
        previous, last_time = records, bundle["observed_at"]
        checks[phase] = result
        if phase != "final":
            need(result["acceptance_count"] == 0 and not bundle["inventory"], "early acceptance or effects")
    return steps, checks, bundle


def identify_tickets(steps):
    """Label checked tickets by issue order within this store."""
    need([e["kind"] for e in steps["refusal"]] == ["registered", "ticket", "ticket", "status", "denied"],
         "expected two tickets before the first refusal")
    first, second = [e["body"] for e in steps["refusal"] if e["kind"] == "ticket"]
    need(first["runtime"] == second["runtime"] == "runtime-a"
         and first["generation"] == second["generation"] == 1
         and first["admission_sha256"] == second["admission_sha256"]
         and first["attempt_id"] != second["attempt_id"], "expected two distinct tickets for A's admission")
    tickets = {"A1": first, "A2": second}
    if "a-ticket" in steps:
        issued, = steps["a-ticket"]
        current = issued["body"]
        same = ("runtime", "runtime_spki_sha256", "authorization_sha256", "admission_sha256",
                "operation_id", "input_sha256")
        need(issued["kind"] == "ticket" and current["generation"] == 3
             and all(current[key] == second[key] for key in same), "expected the original A and admission")
        tickets["A3"] = current
    if "b-ticket" in steps:
        issued, = steps["b-ticket"]
        successor = issued["body"]
        need(issued["kind"] == "ticket" and successor["runtime"] == "runtime-b" and successor["generation"] == 2
             and successor["admission_sha256"] != first["admission_sha256"], "expected B's own admission")
        tickets["B"] = successor
    return tickets


def read_assignments(name, steps, tickets):
    """Index checked authorizations by the generation that issued each ticket."""
    labels = {ticket["attempt_id"]: label for label, ticket in tickets.items()}
    assignments = {1: steps["refusal"][0]["body"]["authorization"]}
    expected = ["A1", "A2"] if name == "handoff-both" else ["A1"]
    changes = []
    for phase in ("handoff", "return"):
        if phase not in steps:
            continue
        change, = steps[phase]
        need(change["kind"] == "handoff", "unexpected handoff sequence")
        request = decode(unb64(change["body"]["request_raw"]))
        cited = sorted(labels[t] for t in request["read_attempts"])
        retained = sorted(labels[t] for t in change["body"]["retained_attempts"])
        need(cited == expected and retained == ["A1", "A2"], "unexpected cited or retained attempts")
        generation = request["expected_generation"] + 1
        assignments[generation] = request["authorization"]
        changes.append({"event_index": change["index"], "cited": cited, "retained": retained,
                        "to_runtime": request["authorization"]["runtime"],
                        "to_generation": generation})
    return changes, assignments


def read_decisions(name, context, steps, tickets, assignments, records):
    # All handoffs occur between the initial refusal and the final submissions.
    need(all(e["kind"] in {"status", "accepted", "denied", "execution_clock", "native"}
             for e in steps["final"]), "unexpected final events")
    operation = steps["refusal"][0]["body"]["operation"]
    order = ("A1", *CASES[name])
    events = [e for e in steps["refusal"] + steps["final"] if e["kind"] in ("accepted", "denied")]
    need([e["body"]["attempt_id"] for e in events] == [tickets[t]["attempt_id"] for t in order],
         "unexpected attempt order")
    decisions = []
    suspension = None
    for index, (label, event) in enumerate(zip(order, events, strict=True)):
        body = event["body"]
        ticket = tickets[label]
        status = context.status(unb64(body["status"]), event["at"]).payload
        changed = status["last_changed_at"]
        need(ticket["issued_at"] <= event["at"] < min(ticket["expires_at"], status["next_update_at"]),
             "ticket or status outside its time window")
        # A provider can return old_generation before it checks the admission.
        # Check the ticket's original authorization even if the assignment changed.
        auth = assignments[ticket["generation"]]
        need(context.admission_current(operation, auth, event["at"]), "ticket admission outside its time window")
        current = 1 if index == 0 else max(assignments)
        if index == 0:
            need(status["state"] == "suspended" and changed > max(tickets[t]["issued_at"] for t in ("A1", "A2")),
                 "expected suspension after both tickets were issued")
            suspension = changed
        elif label == "B" and name == "b-revoked":
            need(status["state"] == "revoked", "unexpected key status for B")
            need(changed > ticket["issued_at"], "expected revocation after ticket issue")
        else:
            need(status["state"] == "active", "unexpected key status for " + label)
            if label == "A1":
                need(body["proof"] == events[0]["body"]["proof"], "expected identical signed A1 bytes")
            if label != "B":
                need(changed > suspension, "expected A to return after suspension")
                # The pull says active, but an earlier revocation or conflicting
                # update can still apply. Exclude notifications after this decision.
                prefix = replay_journal(context, records[:event["index"] - 1])
                subject = prefix["subjects"][ticket["runtime"]]
                need(not subject["revoked"] and not subject["conflict"]
                     and subject["sequence"] == status["sequence"],
                     "key history does not support active status for " + label)
        decisions.append({"ticket": label, "ticket_runtime": ticket["runtime"], "generation": ticket["generation"],
                          "assigned_runtime": assignments[current]["runtime"], "assigned_generation": current,
                          "issued_at": ticket["issued_at"], "expires_at": ticket["expires_at"],
                          "decided_at": event["at"], "key_status": status["state"],
                          "decision": event["kind"], "reason": body["reason"], "event_index": event["index"],
                          "files_at_decision": len(body["inventory"])})
    return decisions


def read_case(name, context_raw, operation, evidence):
    context = Context(context_raw)
    steps, checks, final = read_snapshots(name, context, operation, evidence)
    result = checks["final"]
    tickets = identify_tickets(steps)
    changes, assignments = read_assignments(name, steps, tickets)
    return {"tickets_issued": list(tickets), "handoffs": changes,
            "decisions": read_decisions(name, context, steps, tickets, assignments, final["records"]),
            "states": {phase: check["effect_state"] for phase, check in checks.items()},
            "snapshot_sha256": {phase: check["bundle_sha256"] for phase, check in checks.items()},
            "accepted_by": (result["accepted"] or {}).get("runtime"),
            "acceptances": result["acceptance_count"], "files": len(final["inventory"]),
            "linkage": result["linkage"]["outcome"],
            "final_bundle_sha256": result["bundle_sha256"], "is_execution_ticket": result["is_execution_ticket"]}


def replay(selection, evidence):
    inputs = load_selection(selection)
    return {name: read_case(name, *inputs[name], evidence / name) for name in CASES}


def main():
    parser = UsageParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("capture", help="run the local sample and reread the saved records")
    create.add_argument("directory", type=Path, help="new directory outside the sample")
    read = commands.add_parser("replay", help="reread a local capture without running the provider")
    read.add_argument("selection", type=Path, help="your saved capture record, contexts and operations")
    read.add_argument("evidence", type=Path, help="the saved histories")
    args = parser.parse_args()
    try:
        if args.command == "capture":
            try:
                selection, evidence = capture(args.directory)
            except (ValueError, KeyError, TypeError) as error:
                raise AssessmentUnavailable(f"capture failed: {error}") from error
        else:
            selection, evidence = args.selection, args.evidence
        print(json.dumps(replay(selection, evidence), indent=2))
    except (AssessmentUnavailable, OSError, sqlite3.Error, subprocess.SubprocessError, RuntimeError) as error:
        parser.exit(3, f"assessment unavailable: {error}\n")
    except (ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"invalid comparison input: {error}\n")


if __name__ == "__main__":
    main()

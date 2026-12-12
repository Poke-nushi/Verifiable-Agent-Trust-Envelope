"""Capture locally, then compare ordinary purchase records and Recipient Inbox on detached replay."""
import argparse
from contextlib import closing, contextmanager
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
from order_replay import (DELIVERY, PLAN, ROOT, Engine, encoded, local_path, need, read_file,
                          replay as replay_inbox, sha, within_directory)
from order_report_issuer import assess_order, input_directories, jcs, read
from order_review import compare_order
from authority import PRINCIPAL, SELECTED_AT, purchase as order_for_offer, request_id
from recipient_inbox import Inbox
from run_issuer_trial import assessor, capture_order
from payment import (ACCOUNT, CHANNELS, LOADED_SOURCE_SHA256 as PAYMENT_SOURCE_SHA256,
                     PURCHASE, b, capture_loaded_source, reconcile, selected_scope)

TRIAL_SOURCE_SHA256, _ = capture_loaded_source(Path(__file__), sys._getframe().f_code)
SLOTS = ("bridge", "authorisation", "capture")
CUTOFFS = ("2026-11-27T09:00:06Z", "2026-11-27T09:00:07Z", "2026-11-27T09:00:09Z")
HISTORIES = {"matching": "capture-a.json", "other": "capture-other.json"}
NAMESPACE = "mock-payments"
LIMIT = 64 * 1024
DB_LIMIT = 32 * 1024 * 1024
PENDING_RECORD = "pending-assessment.json"
BUYER_FILES = ("effective.json", "original.json", "selected_request.json", "selection.json")
BUYER_READBACK_AND_POLICY = ("readback.json", "selection-without-merchant.json")
STORE_FILES = ("admission.json", "merchant.json", "merchant.jws", "observer.json", "observer.jws")
PENDING_DECISION_FIELDS = {
    "merchant_order", "authorisation_report", "order_authorisation_confirmed",
    "buyer_partial_permission", "capture_report", "order_capture",
    "submitted_minor_with_buyer_permission", "settlement", "remaining_amount_disposition",
}


def sources(history):
    files = {"bridge": "merchant-link.json", "authorisation": "authorisation.json"}
    if history != "pending":
        files["capture"] = "capture.json" if history == "received" else HISTORIES[history]
    return files


def source_for(slot, scope):
    return scope["merchant_journal"] if slot == "bridge" else scope["processor_endpoint"]


def payment_reader_sources():
    loaded = {"payment.py": PAYMENT_SOURCE_SHA256, "trial.py": TRIAL_SOURCE_SHA256}
    for name, digest in loaded.items():
        need(digest is not None and sha(read(HERE, name, LIMIT)) == digest,
             f"{name}: cannot match the running payment reader to its source")
    return loaded


def read_payment_selection(receiver, expected_sha256=None):
    raw = read(receiver, "payment-selection.json", LIMIT)
    try:
        scope = b.decode(raw)
    except ValueError as exc:
        raise ValueError(f"payment-selection.json: {exc}") from exc
    need(isinstance(scope, dict) and set(scope) == {"purchase", "processor_account", "processor_endpoint",
         "merchant_journal", "capture_mode", "selected_at", "buyer_permission_sha256", "store_selection_sha256"}
         and scope["purchase"] == PURCHASE and scope["processor_account"] == ACCOUNT
         and scope["processor_endpoint"] == CHANNELS["capture"] and scope["merchant_journal"] == CHANNELS["bridge"]
         and scope["capture_mode"] == "multiple_partial" and scope["selected_at"] == "2026-11-27T09:00:05Z"
         and all(isinstance(scope[k], str) and b.HASH_RE.fullmatch(scope[k])
                 for k in ("buyer_permission_sha256", "store_selection_sha256")),
         "payment-selection.json: unsupported local purchase or trust selection")
    if expected_sha256 is not None:
        need(sha(raw) == expected_sha256, "payment-selection.json differs from the pending checkpoint")
    return raw, scope


def collect(box, scope_bytes, ordinary, files):
    scope = b.decode(scope_bytes)
    journal = []
    selection_ref = box.put(scope_bytes)
    plan = {"document_type": PLAN, "version": 1, "receiver_id": "mock-buyer",
            "review_set_selected_at": scope["selected_at"], "inventory_state": "partial",
            "selection_basis_ref": selection_ref, "collection_basis_ref": box.put(b"Local test intake.", "text/plain"),
            "revision_basis_ref": None, "native_policy_refs": {"s3": None, "signature": None},
            "review_set": {"document_type": "receiver_review_set_design", "design_revision": 2,
                           "revision": 1, "review_set_id": "partial-capture", "namespace": NAMESPACE,
                           "population_basis_refs": [selection_ref], "collection_scope": "receiver_selected_set_only",
                           "requirements": []}}
    for slot, filename in files.items():
        raw = read(ordinary, filename, LIMIT)
        when = CUTOFFS[SLOTS.index(slot)]
        row = {"slot": slot, "source": source_for(slot, scope), "received_at": when, "raw_sha256": sha(raw)}
        journal.append(row)
        box.receive(encoded({"document_type": DELIVERY, "version": 1, "source_namespace": NAMESPACE,
                             "event_id": "received-" + slot, "entry_id": slot, "native_input_kind": "payment_record",
                             "received_at": when, "receipt_basis_ref": box.put(encoded(row)),
                             "originals": {"record": box.put(raw)}}))
        plan.update(assessment_cutoff=when, assessment_time=when)
        if slot != "bridge":
            plan["revision_basis_ref"] = box.put(("Received " + slot + ".").encode(), "text/plain")
        state = box.run(box.prepare(encoded(plan))["run_id"])
        need(state["status"] == "completed", "Inbox assessment did not complete")
    return state["run_id"], journal


@contextmanager
def new_output(root):
    root = local_path(root)
    need(not root.exists(), "capture output already exists")
    root.parent.mkdir(parents=True, exist_ok=True)
    # Build privately. An interrupted capture leaves no apparently complete set of evidence.
    with tempfile.TemporaryDirectory(dir=root.parent) as temporary:
        stage = Path(temporary)
        yield stage
        root.mkdir(exist_ok=False)
        try:
            stage.rename(root)
        except OSError:
            root.rmdir()
            raise


def copy_inputs(source, target, required, optional=()):
    target.mkdir(parents=True, exist_ok=True)
    for name in (*required, *optional):
        raw = read(source, name, optional=name in optional)
        if raw is not None:
            (target / name).write_bytes(raw)


def capture(root, *, pending=False, from_saved_order=False):
    with new_output(root) as stage:
        receiver, records = stage / "receiver", stage / "records"
        receiver.mkdir()
        records.mkdir()
        scope = selected_scope()
        consent = encoded(scope.pop("buyer_permission"))
        (receiver / "buyer-permission.json").write_bytes(consent)
        if from_saved_order:
            order = HERE / "fixtures/saved-order"
            copy_inputs(order / "buyer", receiver / "buyer", (*BUYER_FILES, *BUYER_READBACK_AND_POLICY))
            copy_inputs(order / "store", records / "store", STORE_FILES)
        else:
            capture_order(stage)
            (stage / "buyer").rename(receiver / "buyer")
            (stage / "delivery").rename(records / "store")
        scope.update(buyer_permission_sha256=sha(consent), store_selection_sha256=sha(read(receiver / "buyer", "selection.json")))
        scope_bytes = encoded(scope)
        (receiver / "payment-selection.json").write_bytes(scope_bytes)
        ordinary = records / "ordinary"
        ordinary.mkdir()
        histories = ("pending",) if pending else HISTORIES
        for name in set().union(*(sources(h).values() for h in histories)):
            (ordinary / name).write_bytes(read(HERE / "fixtures", name, LIMIT))
        for history in histories:
            with tempfile.TemporaryDirectory() as temporary:
                db = Path(temporary) / "inbox.sqlite3"
                export = records / ("inbox-" + history)
                with closing(Inbox(db, Engine(ROOT), create=True)) as box:
                    head, journal = collect(box, scope_bytes, ordinary, sources(history))
                    box.export(head, export)
                (receiver / (history + "-intake.json")).write_bytes(encoded(journal))
                if pending:
                    operator = stage / "operator"
                    operator.mkdir()
                    state = read_file(db, DB_LIMIT)
                    (operator / "inbox.sqlite3").write_bytes(state)
                    saved = assess(receiver, records, "compare", histories)
                    checkpoint = {"version": 1, "selection_sha256": sha(scope_bytes),
                                  "intake_sha256": sha(encoded(journal)), "operator_db_sha256": sha(state),
                                  "runs": b.decode(read(export, "runs.json", LIMIT))["runs"],
                                  "assessment": saved}
                    (receiver / PENDING_RECORD).write_bytes(encoded(checkpoint))


def check_pending_entry(entry, when, slots):
    """Validate the saved v1 fields independently of today's payment decision."""
    need(entry["cutoff"] == when, "invalid saved decision time")
    originals = entry["original_sha256"]
    need(isinstance(originals, dict) and originals.keys() == slots
         and all(isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v) for v in originals.values()),
         "invalid saved payment references")
    decision = entry["decision"]
    need(isinstance(decision, dict) and PENDING_DECISION_FIELDS <= decision.keys()
         and type(decision["order_authorisation_confirmed"]) is bool
         and all(isinstance(decision[k], str) and decision[k] for k in
                 ("merchant_order", "buyer_partial_permission", "order_capture",
                  "settlement", "remaining_amount_disposition"))
         and decision["capture_report"] is None and decision["submitted_minor_with_buyer_permission"] is None,
         "invalid saved pending decision")
    report = decision["authorisation_report"]
    if "authorisation" in slots:
        need(isinstance(report, dict) and {"reference", "original_reference", "merchant_account",
             "merchant_reference", "currency", "success"} <= report.keys(),
             "incomplete saved authorisation report")
        need(type(report.get("amount_minor")) is int,
             "saved authorisation_report.amount_minor must be an integer")
    else:
        need(report is None, "unexpected saved authorisation report")


def read_pending(receiver):
    """Check the saved envelope before using it to extend or reassess the buyer's history."""
    raw = read(receiver, PENDING_RECORD, LIMIT)
    try:
        anchor = b.decode(raw)
        digests = ("selection_sha256", "intake_sha256", "operator_db_sha256")
        need(isinstance(anchor, dict) and set(anchor) == {"version", "runs", "assessment", *digests}
             and type(anchor["version"]) is int and anchor["version"] == 1
             and all(isinstance(anchor[k], str) and re.fullmatch("[0-9a-f]{64}", anchor[k]) for k in digests),
             "invalid envelope")
        runs = anchor["runs"]
        need(isinstance(runs, list) and len(runs) == 2
             and all(isinstance(run, dict) and set(run) == {"run_id", "status", "job_ref", "result_ref"}
                     for run in runs), "invalid saved Inbox revisions")
        stages = anchor["assessment"]["histories"]["pending"]
        need(isinstance(stages, list) and len(stages) == 2, "expected two saved judgments")
        for index, (stage, when) in enumerate(zip(stages, CUTOFFS), 1):
            need(stage["cutoff"] == when and type(stage["equal_payment_inputs_and_decisions"]) is bool,
                 "invalid saved cutoff or comparison")
            slots = set(SLOTS[:index])
            check_pending_entry(stage["store_and_processor"], when, slots - {"bridge"})
            check_pending_entry(stage["supplemented_ledger"], when, slots)
            check_pending_entry(stage["recipient_inbox"], when, slots)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"invalid pending checkpoint ({PENDING_RECORD}): {exc}") from exc
    return raw, anchor


def arrive(pending, notice, output):
    """Fork the operator's closed two-delivery Inbox and append one synthetic notice."""
    pending, notice, output = map(local_path, (pending, notice, output))
    need(pending.is_dir(), "expected a pending run directory")
    need(not within_directory(output, pending), "arrival output must be outside the pending run")
    receiver = pending / "receiver"
    saved, anchor = read_pending(receiver)
    selected, scope = read_payment_selection(receiver, anchor["selection_sha256"])
    state = read(pending / "operator", "inbox.sqlite3", DB_LIMIT, optional=True)
    need(state is not None, "arrival requires the original pending run with its operator database")
    need(sha(state) == anchor["operator_db_sha256"], "operator Inbox differs from the pending checkpoint")
    journal = journal_rows(receiver, "pending", scope, pending_intake_sha256=anchor["intake_sha256"])
    raw_notice = read_file(notice, LIMIT)
    with new_output(output) as stage:
        for directory, required, optional in (
            ("receiver", (), ("buyer-permission.json",)),
            ("receiver/buyer", BUYER_FILES, BUYER_READBACK_AND_POLICY),
            ("records/store", (), STORE_FILES),
            ("records/ordinary", sources("pending").values(), ()),
        ):
            copy_inputs(pending / directory, stage / directory, required, optional)
        next_receiver, records = stage / "receiver", stage / "records"
        (next_receiver / "payment-selection.json").write_bytes(selected)
        (next_receiver / PENDING_RECORD).write_bytes(saved)
        (records / "ordinary/capture.json").write_bytes(raw_notice)
        with tempfile.TemporaryDirectory() as temporary:
            db = Path(temporary) / "inbox.sqlite3"
            db.write_bytes(state)
            with closing(Inbox(db, Engine(ROOT))) as box:
                head, delivery = collect(box, selected, records / "ordinary", {"capture": "capture.json"})
                box.export(head, records / "inbox-received")
        (next_receiver / "received-intake.json").write_bytes(encoded(journal + delivery))
        replay(next_receiver, records, history="received")


def signed_store_evidence(receiver, records, scope):
    buyer = receiver / "buyer"
    policy = read(buyer, "selection.json")
    need(sha(policy) == scope["store_selection_sha256"], "different buyer store selection")
    signed = assess_order(assessor(), buyer, records / "store", issuer="merchant", selection="selection.json")
    need(signed["receiver_policy_sha256"] == sha(policy), "store assessor used a different buyer selection")
    # This example uses one store assessment at every payment cutoff.
    need(b.core.parse_time(signed["receiver_evaluation_time"]) <= b.core.parse_time(scope["selected_at"]),
         "store evaluation follows payment selection")
    # assess_order has bound the buyer's request to this offer, approval and operation.
    choice = b.decode(policy)["purchase"]
    purchase = scope["purchase"]
    terms = choice["offer"]["terms"]
    amount = {"currency": purchase["currency"], "value": str(purchase["total_minor"])}
    need(choice["order_id"] == terms["order_id"] == purchase["order_id"]
         and choice["operation_id"] == purchase["operation_id"] and terms.get("sku") == purchase["sku"]
         and choice["offer"]["revision"] == purchase["revision"] and terms["amount"] == amount
         and request_id(choice["offer"], choice["approval"]) == purchase["request_id"],
         "payment and store selections differ")
    return signed


def ordinary_order(receiver, scope):
    # The ledger can check the buyer's selected terms without the signed report's policy or request files.
    purchase = scope["purchase"]
    offer = {"operation_id": purchase["operation_id"], "revision": purchase["revision"],
             "terms": {"order_id": purchase["order_id"], "sku": purchase["sku"],
                       "amount": {"currency": purchase["currency"], "value": str(purchase["total_minor"])}}}
    raw = read(receiver / "buyer", "readback.json", optional=True)
    row = received_at = None
    if raw is not None:
        try:
            view = b.decode(raw)
            need(view["source"] == "mock-store/order-read" and view["principal"] == PRINCIPAL,
                 "unexpected readback source")
            row, received_at = b.encode(view["view"]), view["received_at"]
            b.core.parse_time(received_at)
        except (ValueError, TypeError, KeyError, OverflowError) as exc:
            raise ValueError(f"readback.json: {exc}") from exc
    order = compare_order(row, None, order_for_offer(offer), offer, received_at=received_at,
                          max_store_clock_lead_seconds=0)
    timing = order["order_timing"]
    timestamp = b.core.parse_time
    accepted = (order["readback_status"] == "recorded" and timing["status"] == "no_conflict"
                and all(state == "matched" for state in order["selected_terms"].values())
                and SELECTED_AT <= timestamp(timing["recorded_at"])
                and timestamp(received_at) <= timestamp(scope["selected_at"]))
    return accepted, order["readback_status"], sha(raw) if raw is not None else None


def journal_rows(receiver, history, scope, received_intake=None, *, pending_intake_sha256=None):
    if received_intake is None:
        raw = read(receiver, history + "-intake.json", LIMIT, optional=history == "received")
        need(raw is not None, "supply the buyer's later journal with --received-intake")
    else:
        raw = read_file(received_intake, LIMIT)
    rows = b.decode(raw)
    slots = sources(history)
    need(isinstance(rows, list) and len(rows) == len(slots), "unexpected number of receiver intake records")
    for slot, time, row in zip(slots, CUTOFFS, rows):
        need(isinstance(row, dict) and set(row) == {"slot", "source", "received_at", "raw_sha256"},
             "unexpected receiver intake fields")
        need(row["slot"] == slot and row["source"] == source_for(slot, scope) and row["received_at"] == time,
             "receiver source or arrival differs")
    if pending_intake_sha256 is not None:
        need(sha(encoded(rows[:2])) == pending_intake_sha256, "receiver intake differs from the pending checkpoint")
    return rows


def ordinary_at(ordinary, history, rows, cutoff, *, supplemented):
    files = sources(history)
    found = {}
    for row in rows:
        slot = row["slot"]
        if row["received_at"] <= cutoff and (supplemented or slot != "bridge"):
            raw = read(ordinary, files[slot], LIMIT)
            need(sha(raw) == row["raw_sha256"], "ordinary original differs from receiver intake")
            found[slot] = raw
    return found


def checkpoint(scope, originals, accepted, cutoff, *, supplemented):
    return {"cutoff": cutoff, "original_sha256": {k: sha(raw) for k, raw in originals.items()},
            "decision": reconcile(scope, originals, accepted, supplemented=supplemented)}


def inbox_history(receiver, records, history, scope, selected_bytes, rows, signed_accepted, scratch, retained_runs):
    def from_inbox(report, get, selected_raw):
        selection = report["selection"]
        cutoff = selection["assessment_cutoff"]
        need(cutoff in CUTOFFS and selected_raw == selected_bytes == get(selection["selection_basis_ref"])
             and report["native_calls"] == [], "unexpected Inbox selection or evaluator")
        snapshot = b.decode(get(selection["submission_snapshot_ref"]))
        expected = {r["slot"]: r for r in rows if r["received_at"] <= cutoff}
        originals = {}
        for entry in snapshot["entries"]:
            slot = entry["entry_id"]
            need(slot in expected and entry["source_namespace"] == NAMESPACE
                 and entry["native_input_kind"] == "payment_record" and set(entry["originals"]) == {"record"},
                 "unexpected payment entry")
            observation = entry["originals"]["record"]
            raw = get(observation["ref"])
            row = expected[slot]
            need(observation["cutoff_membership"] == "included" and observation["received_at"] == row["received_at"]
                 and get(observation["receipt_basis_ref"]) == encoded(row) and sha(raw) == row["raw_sha256"],
                 "Inbox observation differs from receiver intake")
            originals[slot] = raw
        need(originals.keys() == expected.keys(), "incomplete Inbox cutoff")
        return checkpoint(scope, originals, signed_accepted, cutoff, supplemented=True)

    revisions = replay_inbox(records / ("inbox-" + history), receiver / "payment-selection.json",
                             scratch / history, from_inbox, revisions=len(rows), retained_runs=retained_runs)
    need([r["cutoff"] for r in revisions] == [r["received_at"] for r in rows], "unexpected cutoff sequence")
    return revisions


def assess(receiver, records, method, histories, anchor=None, *, received_intake=None):
    receiver, records = input_directories(receiver, records)
    if received_intake is not None:
        received_intake = local_path(received_intake)
        need(not within_directory(received_intake, records),
             "receiver intake must be outside the delivered records")
    selected_raw, scope = read_payment_selection(receiver, anchor["selection_sha256"] if anchor is not None else None)
    consent = read(receiver, "buyer-permission.json", LIMIT, optional=True)
    scope["buyer_permission"] = None
    if consent is not None:
        need(sha(consent) == scope["buyer_permission_sha256"], "different buyer permission original")
        try:
            scope["buyer_permission"] = b.decode(consent)
        except ValueError as exc:
            raise ValueError(f"buyer-permission.json: {exc}") from exc
    result = {"purchase": scope["purchase"], "receiver_selection_sha256": sha(selected_raw),
              "buyer_permission_original": {"selected_sha256": scope["buyer_permission_sha256"], "available": consent is not None},
              "processor_endpoint": scope["processor_endpoint"], "histories": {}}
    if method in ("ledger", "compare"):
        accepted, result["readback_status"], result["readback_sha256"] = ordinary_order(receiver, scope)
    if method in ("inbox", "compare"):
        signed = signed_store_evidence(receiver, records, scope)
        result["signed_store_assessment"] = signed
        if method == "compare":
            need(signed["readback_sha256"] == result["readback_sha256"], "store readers used different readbacks")
    with tempfile.TemporaryDirectory() as temporary:
        for history in histories:
            rows = journal_rows(receiver, history, scope, received_intake,
                                pending_intake_sha256=anchor["intake_sha256"] if anchor is not None else None)
            stages = [{"cutoff": row["received_at"]} for row in rows]
            if method in ("ledger", "compare"):
                for stage in stages:
                    for name, supplemented in (("store_and_processor", False), ("supplemented_ledger", True)):
                        originals = ordinary_at(records / "ordinary", history, rows, stage["cutoff"], supplemented=supplemented)
                        stage[name] = checkpoint(scope, originals, accepted, stage["cutoff"], supplemented=supplemented)
            if method in ("inbox", "compare"):
                revisions = inbox_history(receiver, records, history, scope, selected_raw, rows,
                                          signed["conclusion"] == "merchant_reported_acceptance", Path(temporary),
                                          anchor["runs"] if anchor is not None else None)
                for stage, revision in zip(stages, revisions):
                    stage["recipient_inbox"] = revision
                    if method == "compare":
                        stage["equal_payment_inputs_and_decisions"] = stage["supplemented_ledger"] == revision
            result["histories"][history] = stages
    result["payment_reader_sha256"] = payment_reader_sources()
    return result


def replay(receiver, records, method="compare", history=None, *, received_intake=None):
    need(received_intake is None or history == "received", "--received-intake requires --history received")
    if history is None:
        return assess(receiver, records, method, HISTORIES)
    need(history in ("pending", "received"), "unknown staged payment history")
    receiver, records = input_directories(receiver, records)
    raw, anchor = read_pending(receiver)
    current = assess(receiver, records, method, (history,), anchor, received_intake=received_intake)
    saved = anchor["assessment"]
    old = saved["histories"]["pending"]
    now = current["histories"][history][:2]
    same_inputs = all(k in saved and encoded(saved[k]) == encoded(v) for k, v in current.items() if k != "histories")
    same_stages = all(encoded(previous[k]) == encoded(v) for previous, stage in zip(old, now) for k, v in stage.items())
    recorded = {key: old[-1][key] for key in now[-1]}
    current["recorded_pending"] = {"checkpoint_sha256": sha(raw), "at_cutoff": recorded,
                                   "matches_reassessment": same_inputs and same_stages}
    return current


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    prepare = sub.add_parser("prepare", help="build a pending history offline from the supplied signed order")
    prepare.add_argument("output", type=Path)
    record = sub.add_parser("capture")
    record.add_argument("output", type=Path)
    record.add_argument("--pending", action="store_true", help="stop after the authorisation arrives")
    later = sub.add_parser("arrive")
    later.add_argument("pending", type=Path, help="operator's original pending run")
    later.add_argument("notice", type=Path, help="one local synthetic CAPTURE notice")
    later.add_argument("output", type=Path, help="fresh destination for this continuation")
    check = sub.add_parser("replay")
    check.add_argument("receiver", type=Path)
    check.add_argument("records", type=Path)
    check.add_argument("--method", choices=("compare", "ledger", "inbox"), default="compare")
    check.add_argument("--history", choices=("pending", "received"), help="read a staged purchase")
    check.add_argument("--received-intake", type=Path, help="buyer's later journal to pair with the retained receiver directory")
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            capture(args.output, pending=True, from_saved_order=True)
        elif args.command == "capture":
            capture(args.output, pending=args.pending)
        elif args.command == "arrive":
            arrive(args.pending, args.notice, args.output)
        else:
            result = replay(args.receiver, args.records, args.method, args.history, received_intake=args.received_intake)
            print(json.dumps(result, indent=2, sort_keys=True))
    except (OSError, ValueError, jcs.TrialError, subprocess.TimeoutExpired) as exc:
        parser.exit(2, f"Partial capture {args.command}: {exc}\n")


if __name__ == "__main__":
    main()

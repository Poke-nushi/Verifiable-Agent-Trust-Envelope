"""Two authenticated fixture projections. Neither receives current answers or case IDs."""

from copy import deepcopy
import hmac
from hashlib import sha256
from importlib import import_module
from pathlib import Path
import sys
from types import ModuleType

HERE = Path(__file__).resolve().parent
# Resolve siblings from this directory even with isolated imports and safe paths.
_PACKAGE = "_vate_receiver_authority_selection_" + sha256(str(HERE).encode()).hexdigest()[:16]
if _PACKAGE not in sys.modules:
    sys.modules[_PACKAGE] = ModuleType(_PACKAGE)
    sys.modules[_PACKAGE].__path__ = [str(HERE)]

jcs = import_module(".jcs_p256_stdlib", _PACKAGE)
reader = import_module(".receiver_selection", _PACKAGE)

FIXTURE_KEY = b"receiver-comparison-public-ledger-key"


def tag(view, records):
    return hmac.digest(FIXTURE_KEY, view + b"\0" + reader.canonical_json_bytes(records), "sha256")


def checked(view, batch):
    records = batch["records"]
    if not hmac.compare_digest(batch["tag"], tag(view, records)):
        raise ValueError("LEDGER_TAG_MISMATCH")
    return records


def ledger_inputs(case):
    archive, _ = reader.validate(case)
    plan = archive["current_revision"]
    full = dict(owner=archive["receiver_id"], rules=plan, history=archive["prior_saved_reports"],
                blobs=archive["objects"], log=archive["deliveries"])
    limited = dict(keys=deepcopy(plan["authority_policy"]["verification_keys"]),
                   evaluator=plan["evaluator_profile"], submissions=[
                       dict(text=archive["objects"][e["payload_sha256"]], proof=e["proof_jws"])
                       for e in archive["deliveries"][:plan["included_delivery_count"]]])
    return (dict(records=full, tag=tag(b"L-Full", full)),
            dict(records=limited, tag=tag(b"L-Conventional", limited)))


def _full_snapshot(ledger, receipts, plan, prior, number):
    cutoff = reader.instant(plan["assessment_cutoff"])
    prefix = [{k: v for k, v in e.items() if k != "sender_hint"}
              for e in ledger["log"][:plan["included_delivery_count"]]]
    events = [e for e in prefix if e["received_at"] is None or reader.instant(e["received_at"]) <= cutoff]
    prefix_hash = jcs.sha(reader.canonical_json_bytes(prefix))
    fingerprint = jcs.sha(reader.canonical_json_bytes(events))
    rows, selected, admissions = [], {}, {}
    for req in plan["requirements"]:
        ctx = req["expected_context"]
        matches = []
        for event in events:
            r = receipts[event["payload_sha256"]]
            if r["receipt_type"] == req["record_kind"] and all(r[k] == ctx[k] for k in ("transaction_id", "runtime")):
                matches.append(event)
        dated = [e for e in matches if e["received_at"] is not None]
        entries = {e["entry_id"] for e in dated}
        event = min(dated, key=lambda e: reader.instant(e["received_at"])) if len(entries) == 1 else None
        unknown = any(e["entry_id"] not in entries for e in matches)
        record = None
        if event and (req["record_kind"] == "admission" or req["obligation"] != "waived_by_receiver"):
            record = reader.check_record(req["record_kind"], plan, event, ledger["blobs"], receipts)
            if req["record_kind"] == "admission":
                admissions[req["operation_id"]] = record
        selected[req["requirement_id"]] = record, len(entries), unknown
    for req in plan["requirements"]:
        record, size, unknown = selected[req["requirement_id"]]
        state, timing = "unresolved", "not_assessed"
        if req["obligation"] == "waived_by_receiver":
            state, timing, reason = "waived_by_receiver", "not_applicable", "RECEIVER_WAIVER"
        elif req["obligation"] == "undetermined":
            reason = "OBLIGATION_UNDETERMINED"
        elif size > 1:
            reason = "AMBIGUOUS_CANDIDATES"
        elif unknown:
            reason = "UNKNOWN_ARRIVAL_TIME"
        else:
            deadline = reader.instant(req["due_at"])
            if record:
                timing = "late" if reader.instant(record.received_at) > deadline else "on_time"
            if plan["inventory_state"] != "closed":
                reason = "INVENTORY_NOT_CLOSED"
            elif record:
                state, reason = "present", "RECORD_PRESENT"
            elif cutoff > deadline:
                state, timing, reason = "missing", "missing", "REQUIRED_RECORD_MISSING"
            else:
                state, timing, reason = "pending", "pending", "DUE_TIME_NOT_PASSED"
        row = reader.inspect_record(req, plan, record, admissions.get(req["operation_id"]))
        rows.append(dict(row, record_coverage=state, timeliness=timing, coverage_reason=reason))
    decisions = [reader.SATISFIED]
    for row in rows:
        if row["receipt_linkage"] == "mismatch":
            decisions.append(reader.LINKAGE)
        if (row["linkage_reason"] == "UNVERIFIED_ADMISSION_FOR_LINKAGE"
                or (row["event_id"] and row["issuer_authority"]["status"] != "authorized_under_policy")):
            decisions.append(reader.AUTHORITY)
        if (row["record_coverage"] in ("missing", "unresolved") or row["timeliness"] == "late"
                or row["linkage_reason"] == "MISSING_ADMISSION_FOR_LINKAGE"):
            decisions.append(reader.MISSING)
        if row["record_coverage"] == "pending":
            decisions.append(reader.WAIT)
    verdict = min(decisions, key=(reader.LINKAGE, reader.AUTHORITY, reader.MISSING, reader.WAIT, reader.SATISFIED).index)
    return reader.report(ledger["owner"], plan, prefix_hash, fingerprint, rows, prior, number - 1, None, verdict)


def _obligations(plan):
    fields = ("requirement_id", "operation_id", "record_kind", "expected_context")
    return {reader.canonical_json_bytes([r[k] for k in fields]) for r in plan["requirements"]}


def plain_ledger_full(batch):
    ledger = checked(b"L-Full", batch)
    receipts = {key: jcs.parse(raw.encode()) for key, raw in ledger["blobs"].items()}
    prior = None
    for number, saved in enumerate([*ledger["history"], None], 1):
        rules = saved["selection_snapshot"] if saved is not None else ledger["rules"]
        if rules["revision"] != number or rules["previous_report_sha256"] != (reader.report_sha256(prior) if prior else None):
            return reader.HISTORY
        if prior:
            old = prior["selection_snapshot"]
            if (any(rules[k] != old[k] for k in ("namespace", "review_set_id"))
                    or not rules.get("revision_basis_digest")
                    or reader.instant(rules["assessment_cutoff"]) < reader.instant(old["assessment_cutoff"])
                    or reader.instant(rules["evaluation_time"]) < reader.instant(old["evaluation_time"])
                    or rules["included_delivery_count"] < old["included_delivery_count"]):
                return reader.HISTORY
            if _obligations(old) - _obligations(rules):
                return reader.HISTORY
        record = _full_snapshot(ledger, receipts, rules, prior, number)
        if saved is None:
            return record["review_disposition"]
        if reader.canonical_json_bytes(record) != reader.canonical_json_bytes(saved):
            return reader.HISTORY
        prior = record


def plain_ledger_conventional(batch):
    ledger = checked(b"L-Conventional", batch)
    latest = {}
    for event in ledger["submissions"]:
        raw = event["text"].encode()
        receipt = jcs.parse(raw)
        key = receipt["transaction_id"], receipt["runtime"], receipt["receipt_type"]
        latest[key] = receipt, raw, event["proof"]
    failures = set()
    for (txn, runtime, kind), (receipt, raw, proof) in latest.items():
        result = jcs.verify_jcs_es256(raw, None if proof is None else proof.encode(),
                                       reader.expected_type(kind), ledger["keys"])
        if result["status"] != "verified":
            failures.add(reader.AUTHORITY)
        pair = latest.get((txn, runtime, "admission"))
        if not pair:
            failures.add(reader.LINKAGE if reader.invalid_window(receipt, None) else reader.MISSING)
            continue
        admission = pair[0]
        context = dict(admission, expected_effective_request_hash=reader.effective(admission))
        if reader.linkage(receipt, admission, context, ledger["evaluator"])[0] == "mismatch":
            failures.add(reader.LINKAGE)
    default = reader.SATISFIED if latest else reader.MISSING
    return next((d for d in (reader.LINKAGE, reader.AUTHORITY, reader.MISSING) if d in failures), default)

"""HMAC-tagged ledger projections. The public test key models a trusted local log."""

import hmac
from hashlib import sha256
from importlib import import_module
from pathlib import Path
import sys
from types import ModuleType

HERE = Path(__file__).resolve().parent
_PACKAGE = "_vate_workflow_" + sha256(str(HERE).encode()).hexdigest()[:16]
if _PACKAGE not in sys.modules:
    sys.modules[_PACKAGE] = ModuleType(_PACKAGE)
    sys.modules[_PACKAGE].__path__ = [str(HERE)]

reader = import_module(".workflow_engine", _PACKAGE)
FIXTURE_KEY = b"public-workflow-ledger-test-key"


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
    blobs = archive["objects"]
    full = dict(owner=archive["receiver_id"], rules=plan, history=archive["prior_saved_reports"],
                blobs=blobs, log=archive["deliveries"])
    limited = dict(keys=plan["authority_policy"]["verification_keys"],
                   algorithms=plan["verifier_capabilities"]["enabled_algorithms"], submissions=[
        dict(text=blobs[e["payload_sha256"]], proof=blobs.get(e["proof_sha256"]))
        for e in archive["deliveries"][:plan["included_delivery_count"]]
        if e["received_at"] is not None and reader.instant(e["received_at"]) <= reader.instant(plan["assessment_cutoff"])])
    return (dict(records=full, tag=tag(b"L-Full", full)),
            dict(records=limited, tag=tag(b"L-Conventional", limited)))


def _snapshot(ledger, receipts, plan, previous, count):
    # Query rows by operation and kind, independently of the inbox index.
    prefix = ledger["log"][:plan["included_delivery_count"]]
    cutoff = reader.instant(plan["assessment_cutoff"])
    visible = [e for e in prefix if e["received_at"] is None or reader.instant(e["received_at"]) <= cutoff]
    selected, parents, rows = [], {}, []
    for req in plan["requirements"]:
        op, kind = req["operation_id"], req["record_kind"]
        matching = [e for e in visible if e["record_kind"] == kind and e["operation_id"] == op]
        dated = [e for e in matching if e["received_at"] is not None]
        entries = {}
        for event in sorted(dated, key=lambda e: reader.instant(e["received_at"])):
            entries.setdefault(event["entry_id"], event)
        unknown = any(e["entry_id"] not in entries for e in matching)
        candidates = list(entries.values())
        first = candidates[0] if len(candidates) == 1 and not unknown else None
        if kind == "admission" and first:
            parents[op] = reader.check_record(req, plan, ledger["blobs"], receipts, first)
        event = None if req["obligation"] == "waived_by_receiver" else first
        record = reader.check_record(req, plan, ledger["blobs"], receipts, event)
        selected.append((req, record, reader.coverage(req, plan, candidates, unknown)))
    lineage = reader.Lineage(plan, visible, parents)
    for req, record, (state, timing, why) in selected:
        status, reason = reader.linkage(req, record, lineage)
        row = dict(requirement_id=req["requirement_id"], event_id=record.event_id,
                   record_coverage=state, timeliness=timing, coverage_reason=why,
                   signature=record.signature, issuer_authority=record.issuer_authority,
                   receipt_linkage=status, linkage_reason=reason)
        rows.append(dict(row, primary_reason=reader.primary(row)))
    return reader.report(ledger["owner"], plan, reader.report_sha256(prefix), reader.report_sha256(visible),
                         rows, previous, count, None, reader.disposition(rows))


def plain_ledger_full(batch):
    ledger = checked(b"L-Full", batch)
    _, receipts = reader.validate(dict(schema_version=reader.CONTRACT, receiver_id=ledger["owner"],
                                       objects=ledger["blobs"], deliveries=ledger["log"],
                                       prior_saved_reports=ledger["history"], current_revision=ledger["rules"]))
    previous = None
    for count, saved in enumerate([*ledger["history"], None]):
        plan = saved["selection_snapshot"] if saved is not None else ledger["rules"]
        if reader.revision_fault(plan, previous, count + 1):
            return reader.HISTORY
        report = _snapshot(ledger, receipts, plan, previous, count)
        if saved is None:
            return report["review_disposition"]
        if reader.canonical_json_bytes(report) != reader.canonical_json_bytes(saved):
            return reader.HISTORY
        previous = saved


def plain_ledger_conventional(batch):
    ledger = checked(b"L-Conventional", batch)
    parents, posts = {}, []
    for submission in ledger["submissions"]:
        raw = submission["text"].encode()
        r = reader.jcs.parse(raw)
        proof = submission["proof"]
        signature = reader.jcs.verify_jcs_agile(raw, None if proof is None else proof.encode(),
                                                reader.expected_type(r["receipt_type"]), ledger["keys"], ledger["algorithms"])
        if signature["status"] != "verified":
            return reader.AUTHORITY
        if r["receipt_type"] == "admission":
            parents[r["receipt_id"]] = r
        else:
            posts.append(r)
    for post in posts:
        parent = parents.get(post["admission"]["receipt_id"])
        if not parent:
            return reader.MISSING
        if (parent["decision"]["outcome"] == "deny" or parent.get("attenuation", {}).get("require_new_permit")
                or reader.post_reason(parent, post, None)):
            return reader.LINKAGE
    return reader.SATISFIED if parents else reader.MISSING

"""Offline, receiver-selected receipt and history review. No execution authority."""

from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
import re
import sys
from types import ModuleType
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
# Resolve siblings from this directory even with isolated imports and safe paths.
_PACKAGE = "_vate_receiver_authority_selection_" + sha256(str(HERE).encode()).hexdigest()[:16]
if _PACKAGE not in sys.modules:
    sys.modules[_PACKAGE] = ModuleType(_PACKAGE)
    sys.modules[_PACKAGE].__path__ = [str(HERE)]

jcs = import_module(".jcs_p256_stdlib", _PACKAGE)
sha = jcs.sha

CONTRACT = "vate-receiver-authority-selection-v1"
ASSESSMENT = "vate-receiver-authority-selection-assessment-v1"
V1, V2 = "vate-receiver-eval-v1", "vate-receiver-eval-v2"
KINDS = ("admission", "post_execution")
HISTORY = "historical_archive_integrity_failed"
LINKAGE = "linkage_or_constraint_mismatch"
AUTHORITY = "signature_or_authority_unsatisfied"
MISSING = "missing_or_ambiguous_records"
WAIT = "awaiting_records"
SATISFIED = "all_selected_checks_satisfied"
DISPOSITIONS = (HISTORY, LINKAGE, AUTHORITY, MISSING, WAIT, SATISFIED)
MAX_BYTES = 2 * 1024 * 1024
TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt](?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
    r"(?:\.[0-9]{1,6})?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


def require(valid):
    if not valid:
        raise ValueError("SCHEMA_INVALID")


def exact(obj, fields, optional=""):
    names = set(fields.split())
    require(type(obj) is dict and names <= obj.keys() <= names.union(optional.split()))


def identifier(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", value))


def digest(value):
    require(type(value) is str and jcs.HEX.fullmatch(value))


def instant(value):
    require(type(value) is str and TIMESTAMP.fullmatch(value))
    text = re.sub(r"\.([0-9]+)", lambda m: "." + m[1].ljust(6, "0"), value.upper())
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValueError("SCHEMA_INVALID") from exc


def canonical_json_bytes(value):
    """VATE fixture basis, distinct from the JCS signature basis."""
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def report_sha256(report):
    return sha(canonical_json_bytes(report))


def decode(raw):
    require(type(raw) is bytes and len(raw) <= MAX_BYTES)
    try:
        return jcs.parse(raw)
    except ValueError as exc:
        raise ValueError("SCHEMA_INVALID") from exc


def expected_type(kind):
    return f"urn:vate:local:jcs-es256:{kind}:v1"


def check_plan(plan, delivery_count):
    exact(plan, "revision review_set_id namespace evaluator_profile assessment_cutoff evaluation_time "
          "included_delivery_count inventory_state previous_report_sha256 requirements authority_policy",
          "revision_basis_digest")
    require(type(plan["revision"]) is int and plan["revision"] >= 1)
    count = plan["included_delivery_count"]
    require(type(count) is int and 0 <= count <= delivery_count)
    identifier(plan["review_set_id"])
    identifier(plan["namespace"])
    require(plan["evaluator_profile"] in (V1, V2))
    require(instant(plan["assessment_cutoff"]) <= instant(plan["evaluation_time"]))
    require(plan["inventory_state"] in ("closed", "partial", "unavailable"))
    for field in ("previous_report_sha256", "revision_basis_digest"):
        if plan.get(field) is not None:
            digest(plan[field])
    if plan["revision"] == 1:
        require("revision_basis_digest" in plan and plan["revision_basis_digest"] is None)

    requirements = plan["requirements"]
    require(type(requirements) is list and 1 <= len(requirements) <= 64)
    ids, pairs, subjects = set(), set(), set()
    for req in requirements:
        exact(req, "requirement_id operation_id record_kind expected_context obligation", "due_at waiver_digest")
        identifier(req["requirement_id"])
        identifier(req["operation_id"])
        kind = req["record_kind"]
        require(kind in KINDS)
        ctx = req["expected_context"]
        exact(ctx, "transaction_id runtime action expected_effective_request_hash action_binding_digest")
        for key in ("transaction_id", "runtime", "action"):
            identifier(ctx[key])
        digest(ctx["expected_effective_request_hash"])
        digest(ctx["action_binding_digest"])
        ids.add(req["requirement_id"])
        pairs.add((req["operation_id"], kind))
        subjects.add((kind, ctx["transaction_id"], ctx["runtime"]))
        obligation = req["obligation"]
        require(obligation in ("required", "waived_by_receiver", "undetermined"))
        require(obligation != "required" or "due_at" in req)
        if "due_at" in req:
            instant(req["due_at"])
        require(("waiver_digest" in req) == (obligation == "waived_by_receiver"))
        if "waiver_digest" in req:
            digest(req["waiver_digest"])
    require(len(ids) == len(pairs) == len(subjects) == len(requirements))

    policy = plan["authority_policy"]
    exact(policy, "policy_id verification_keys grants")
    identifier(policy["policy_id"])
    keys = jcs.validate_keys(policy["verification_keys"])
    grants = policy["grants"]
    require(type(grants) is list and len(grants) <= 64)
    for grant in grants:
        exact(grant, "grant_id issuer_id role record_kind key_sha256 transaction_id runtime "
              "action_binding_digest valid_from valid_until")
        for field in ("grant_id", "issuer_id", "role", "transaction_id", "runtime"):
            identifier(grant[field])
        digest(grant["action_binding_digest"])
        digest(grant["key_sha256"])
        require(grant["record_kind"] in KINDS and grant["key_sha256"] in keys)
        require(instant(grant["valid_from"]) < instant(grant["valid_until"]))
    require(len({g["grant_id"] for g in grants}) == len(grants))


def check_receipt(r):
    common = "receipt_type receipt_id transaction_id runtime action action_binding_digest issuer_id role issued_at "
    require(type(r) is dict and r.get("receipt_type") in KINDS)
    if r["receipt_type"] == "admission":
        exact(r, common + "expires_at request decision", "attenuation")
        instant(r["expires_at"])
        exact(r["request"], "input_hash")
        digest(r["request"]["input_hash"])
        exact(r["decision"], "outcome", "require_new_permit")
        require(r["decision"]["outcome"] in ("allow", "deny", "attenuate"))
        require(type(r["decision"].get("require_new_permit", False)) is bool)
        require(("attenuation" in r) == (r["decision"]["outcome"] == "attenuate"))
        if "attenuation" in r:
            att = r["attenuation"]
            exact(att, "effective_request_hash effective_constraints require_new_permit")
            digest(att["effective_request_hash"])
            require(type(att["require_new_permit"]) is bool)
            limits = att["effective_constraints"]
            exact(limits, "", "max_amount allowed_tools")
            if "max_amount" in limits:
                cap = limits["max_amount"]
                exact(cap, "currency value")
                require(type(cap["value"]) is int and cap["value"] >= 0)
                require(type(cap["currency"]) is str and re.fullmatch("[A-Z]{3}", cap["currency"]))
            if "allowed_tools" in limits:
                require(type(limits["allowed_tools"]) is list)
                for name in limits["allowed_tools"]:
                    identifier(name)
    else:
        exact(r, common + "admission_receipt_id admission_digest effective_request_hash executed_at", "side_effects")
        identifier(r["admission_receipt_id"])
        digest(r["admission_digest"])
        digest(r["effective_request_hash"])
        instant(r["executed_at"])
        effects = r.get("side_effects", {})
        exact(effects, "", "reported_amount currency tool_used")
        if "reported_amount" in effects:
            require(type(effects["reported_amount"]) is int and effects["reported_amount"] >= 0)
        for field in ("currency", "tool_used"):
            if field in effects:
                identifier(effects[field])
    for field in ("receipt_id", "transaction_id", "runtime", "action", "issuer_id", "role"):
        identifier(r[field])
    digest(r["action_binding_digest"])
    instant(r["issued_at"])


def validate(bundle):
    """Apply the same structural error boundary to both readers and ledger projections."""
    try:
        return _validate_archive(bundle)
    except (ValueError, RecursionError) as exc:
        raise ValueError("SCHEMA_INVALID") from exc


def _validate_archive(bundle):
    if type(bundle) is bytes:
        archive = decode(bundle)
    else:
        jcs.domain(bundle)
        archive = deepcopy(bundle)
    exact(archive, "schema_version receiver_id objects deliveries prior_saved_reports current_revision")
    require(archive["schema_version"] == CONTRACT)
    identifier(archive["receiver_id"])
    objects, deliveries = archive["objects"], archive["deliveries"]
    require(type(objects) is dict and type(deliveries) is list and len(deliveries) <= 256)
    require(type(archive["prior_saved_reports"]) is list and len(archive["prior_saved_reports"]) <= 63)
    for saved in archive["prior_saved_reports"]:
        require(type(saved) is dict and "selection_snapshot" in saved)
        check_plan(saved["selection_snapshot"], len(deliveries))
    check_plan(archive["current_revision"], len(deliveries))
    receipts = {}
    for key, text in objects.items():
        digest(key)
        require(type(text) is str and sha(text.encode()) == key)
        receipt = json.loads(jcs.canonicalize_jcs_json(text.encode()))
        check_receipt(receipt)
        receipts[key] = receipt
    events, slots = set(), {}
    for event in deliveries:
        exact(event, "event_id entry_id received_at record_slot payload_sha256 proof_jws", "sender_hint")
        identifier(event["event_id"])
        identifier(event["entry_id"])
        require(event["event_id"] not in events)
        events.add(event["event_id"])
        if event["received_at"] is not None:
            instant(event["received_at"])
        require(event["record_slot"] in KINDS)
        digest(event["payload_sha256"])
        require(event["payload_sha256"] in receipts)
        require(event["proof_jws"] is None or type(event["proof_jws"]) is str)
        slot = event["entry_id"], receipts[event["payload_sha256"]]["receipt_type"]
        identity = event["payload_sha256"], event["proof_jws"]
        require(slots.setdefault(slot, identity) == identity)
        if "sender_hint" in event:
            hint = event["sender_hint"]
            exact(hint, "", "claimed_issuer_id claimed_spki_der_base64 candidate_requirement_id")
            require(all(type(v) is str for v in hint.values()))
    return archive, receipts


def authority(signature, receipt, plan):
    if signature["status"] != "verified":
        return {"status": "not_assessed", "reason": "SIGNATURE_NOT_VERIFIED"}
    issued, now = instant(receipt["issued_at"]), instant(plan["evaluation_time"])
    grants = plan["authority_policy"]["grants"]

    def denied(reason):
        return {"status": "denied", "reason": reason}

    if issued > now:
        return denied("ISSUED_AFTER_EVALUATION_TIME")
    grants = [g for g in grants if g["key_sha256"] == signature["key_sha256"]
              and g["issuer_id"] == receipt["issuer_id"]]
    if not grants:
        return denied("KEY_NOT_GRANTED_TO_ISSUER")
    grants = [g for g in grants if g["role"] == receipt["role"] and g["record_kind"] == receipt["receipt_type"]]
    if not grants:
        return denied("ROLE_OR_RECORD_KIND_NOT_GRANTED")
    grants = [g for g in grants if all(g[k] == receipt[k] for k in ("transaction_id", "runtime", "action_binding_digest"))]
    if not grants:
        return denied("SCOPE_NOT_GRANTED")
    if not any(instant(g["valid_from"]) <= issued <= now < instant(g["valid_until"]) for g in grants):
        return denied("GRANT_EXPIRED_OR_NOT_YET_VALID")
    return {"status": "authorized_under_policy", "reason": "GRANT_MATCHED"}


def effective(admission):
    if admission["decision"]["outcome"] == "attenuate":
        return admission["attenuation"]["effective_request_hash"]
    return admission["request"]["input_hash"]


def within_limits(admission, post):
    limits = admission.get("attenuation", {}).get("effective_constraints", {})
    effects = post.get("side_effects", {})
    cap = limits.get("max_amount")
    if cap and (effects.get("currency") != cap["currency"] or "reported_amount" not in effects
                or effects["reported_amount"] > cap["value"]):
        return False
    return "allowed_tools" not in limits or effects.get("tool_used") in limits["allowed_tools"]


def invalid_window(receipt, received_at):
    issued = instant(receipt["issued_at"])
    if received_at is not None and issued > instant(received_at):
        return True
    if receipt["receipt_type"] == "admission":
        return issued > instant(receipt["expires_at"])
    return instant(receipt["executed_at"]) > issued


def linkage(receipt, admission, context, profile, *, received_at=None, admission_received_at=None):
    if receipt is None:
        return "not_assessed", "NO_SELECTED_RECORD"
    post = receipt["receipt_type"] == "post_execution"
    if not post:
        admission = receipt
    if admission is None:
        return "not_assessed", "MISSING_ADMISSION_FOR_LINKAGE"
    if post:
        if receipt["admission_receipt_id"] != admission["receipt_id"]:
            return "mismatch", "POST_EXEC_ADMISSION_ID_MISMATCH"
        if receipt["admission_digest"] != sha(canonical_json_bytes(admission)):
            return "mismatch", "POST_EXEC_ADMISSION_DIGEST_MISMATCH"
    if invalid_window(receipt, received_at) or (post and invalid_window(admission, admission_received_at)):
        return "mismatch", "INVALID_RECEIPT_WINDOW"
    if (admission["decision"]["outcome"] == "deny" or admission["decision"].get("require_new_permit")
            or admission.get("attenuation", {}).get("require_new_permit")):
        return "mismatch", "ADMISSION_NOT_EXECUTABLE"
    for field in ("transaction_id", "runtime", "action", "action_binding_digest"):
        if not receipt[field] == admission[field] == context[field]:
            return "mismatch", field.upper() + "_MISMATCH"
    if effective(admission) != context["expected_effective_request_hash"]:
        return "mismatch", "ADMISSION_EFFECTIVE_REQUEST_HASH_MISMATCH"
    if post:
        if receipt["effective_request_hash"] != effective(admission):
            return "mismatch", "POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH"
        if not instant(admission["issued_at"]) <= instant(receipt["executed_at"]) <= instant(admission["expires_at"]):
            return "mismatch", "POST_EXEC_OUTSIDE_ADMISSION_WINDOW"
        if profile == V2 and not within_limits(admission, receipt):
            return "mismatch", "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED"
    return "matched", "LINKAGE_MATCHED"


def subject(kind, obj):
    return kind, obj["transaction_id"], obj["runtime"]


def inventory(deliveries, receipts, plan):
    cutoff = instant(plan["assessment_cutoff"])
    included, undated, visible = {}, set(), []
    prefix = [{k: v for k, v in event.items() if k != "sender_hint"}
              for event in deliveries[:plan["included_delivery_count"]]]
    for event in prefix:
        when = event["received_at"]
        if when is not None and instant(when) > cutoff:
            continue
        visible.append(event)
        receipt = receipts[event["payload_sha256"]]
        key = subject(receipt["receipt_type"], receipt)
        if when is None:
            undated.add((key, event["entry_id"]))
            continue
        entries = included.setdefault(key, {})
        first = entries.get(event["entry_id"])
        if first is None or instant(when) < instant(first["received_at"]):
            entries[event["entry_id"]] = event
    unknown = {key for key, entry in undated if entry not in included.get(key, {})}
    return included, unknown, sha(canonical_json_bytes(prefix)), sha(canonical_json_bytes(visible))


def coverage(req, plan, candidates, unknown):
    if req["obligation"] == "waived_by_receiver":
        return "waived_by_receiver", "not_applicable", "RECEIVER_WAIVER"
    if req["obligation"] == "undetermined":
        return "unresolved", "not_assessed", "OBLIGATION_UNDETERMINED"
    if len(candidates) > 1:
        return "unresolved", "not_assessed", "AMBIGUOUS_CANDIDATES"
    if unknown:
        return "unresolved", "not_assessed", "UNKNOWN_ARRIVAL_TIME"
    due = instant(req["due_at"])
    timing = "not_assessed"
    if candidates:
        timing = "on_time" if instant(candidates[0]["received_at"]) <= due else "late"
    if plan["inventory_state"] != "closed":
        return "unresolved", timing, "INVENTORY_NOT_CLOSED"
    if candidates:
        return "present", timing, "RECORD_PRESENT"
    if instant(plan["assessment_cutoff"]) <= due:
        return "pending", "pending", "DUE_TIME_NOT_PASSED"
    return "missing", "missing", "REQUIRED_RECORD_MISSING"


class CheckedRecord(NamedTuple):
    event_id: str | None
    received_at: str | None
    receipt: dict | None
    signature: dict
    issuer_authority: dict

    @property
    def trusted_parent(self):
        return (self.signature["status"] == "verified"
                and self.issuer_authority["status"] == "authorized_under_policy")


def check_record(kind, plan, event=None, objects=None, receipts=None):
    source = proof = receipt = None
    if event is not None:
        key = event["payload_sha256"]
        source, receipt = objects[key].encode(), receipts[key]
        if event["proof_jws"] is not None:
            proof = event["proof_jws"].encode()
    signature = jcs.verify_jcs_es256(source, proof, expected_type(kind), plan["authority_policy"]["verification_keys"])
    return CheckedRecord(event and event["event_id"], event and event["received_at"], receipt,
                         signature, authority(signature, receipt, plan))


def inspect_record(req, plan, record, parent):
    # The waiver suppresses the collection row, never the checks on a post's parent.
    kind = req["record_kind"]
    if req["obligation"] == "waived_by_receiver" or record is None:
        record = check_record(kind, plan)
    if kind == "post_execution" and record.receipt is not None and parent is not None and not parent.trusted_parent:
        status, reason = "not_assessed", "UNVERIFIED_ADMISSION_FOR_LINKAGE"
    else:
        status, reason = linkage(record.receipt, parent and parent.receipt, req["expected_context"],
                                 plan["evaluator_profile"], received_at=record.received_at,
                                 admission_received_at=parent and parent.received_at)
    return dict(requirement_id=req["requirement_id"], event_id=record.event_id,
                signature=record.signature, issuer_authority=record.issuer_authority,
                receipt_linkage=status, linkage_reason=reason)


def disposition(rows):
    if any(r["receipt_linkage"] == "mismatch" for r in rows):
        return LINKAGE
    if any(r["linkage_reason"] == "UNVERIFIED_ADMISSION_FOR_LINKAGE"
           or (r["event_id"] is not None and r["issuer_authority"]["status"] != "authorized_under_policy")
           for r in rows):
        return AUTHORITY
    if any(r["record_coverage"] in ("missing", "unresolved") or r["timeliness"] == "late"
           or (r["record_coverage"] == "present" and r["receipt_linkage"] != "matched") for r in rows):
        return MISSING
    if any(r["record_coverage"] == "pending" for r in rows):
        return WAIT
    return SATISFIED


def revision_fault(plan, previous, index):
    if plan["revision"] != index or plan["previous_report_sha256"] != (report_sha256(previous) if previous else None):
        return "PREVIOUS_REPORT_CHAIN_BROKEN"
    if previous is None:
        return None
    old = previous["selection_snapshot"]
    if any(plan[k] != old[k] for k in ("review_set_id", "namespace")):
        return "PREVIOUS_REPORT_CHAIN_BROKEN"
    if not plan.get("revision_basis_digest"):
        return "REVISION_BASIS_REQUIRED"
    if instant(plan["assessment_cutoff"]) < instant(old["assessment_cutoff"]):
        return "REVISION_CUTOFF_REGRESSED"
    if instant(plan["evaluation_time"]) < instant(old["evaluation_time"]):
        return "REVISION_EVALUATION_TIME_REGRESSED"
    if plan["included_delivery_count"] < old["included_delivery_count"]:
        return "REVISION_DELIVERY_COUNT_REGRESSED"
    current = {r["requirement_id"]: r for r in plan["requirements"]}
    for prior in old["requirements"]:
        new = current.get(prior["requirement_id"])
        if not new or any(new[k] != prior[k] for k in ("operation_id", "record_kind", "expected_context")):
            return "REQUIREMENT_REMOVED"
    return None


def report(receiver_id, plan, prefix_hash, inventory_hash, rows, previous, count, fault, decision):
    old = previous["selection_snapshot"] if previous else {}
    return dict(schema_version=ASSESSMENT, receiver_id=receiver_id, selection_snapshot=plan,
                selection_sha256=sha(canonical_json_bytes(plan)), delivery_prefix_sha256=prefix_hash,
                inventory_sha256=inventory_hash,
                archive_integrity=dict(ok=fault is None, reason=fault or "VERIFIED"),
                history_summary=dict(
                    preserved_report_count=count,
                    evaluator_changed_from_previous=bool(old and old["evaluator_profile"] != plan["evaluator_profile"]),
                    policy_changed_from_previous=bool(old and old["authority_policy"] != plan["authority_policy"]),
                    previous_disposition=previous["review_disposition"] if previous else None),
                requirements=rows, review_disposition=HISTORY if fault else decision)


def evaluate(archive, receipts, plan, previous, count, fault):
    included, unknown, prefix_hash, inventory_hash = inventory(archive["deliveries"], receipts, plan)
    admissions, selected, rows = {}, [], []
    for req in plan["requirements"]:
        kind = req["record_kind"]
        key = subject(kind, req["expected_context"])
        candidates = list(included.get(key, {}).values())
        record = None
        if len(candidates) == 1 and (kind == "admission" or req["obligation"] != "waived_by_receiver"):
            record = check_record(kind, plan, candidates[0], archive["objects"], receipts)
            if kind == "admission":
                admissions[req["operation_id"]] = record
        selected.append((req, record, coverage(req, plan, candidates, key in unknown)))
    for req, record, (state, timing, reason) in selected:
        row = inspect_record(req, plan, record, admissions.get(req["operation_id"]))
        rows.append(dict(row, record_coverage=state, timeliness=timing, coverage_reason=reason))
    return report(archive["receiver_id"], plan, prefix_hash, inventory_hash, rows, previous, count, fault,
                  disposition(rows))


def assess_receiver_authority_selection(bundle):
    """Replay each frozen selection in order, then evaluate the current revision."""
    archive, receipts = validate(bundle)
    previous, count, fault = None, 0, None
    for saved in archive["prior_saved_reports"]:
        plan = saved["selection_snapshot"]
        fault = revision_fault(plan, previous, count + 1)
        if fault:
            break
        replay = evaluate(archive, receipts, plan, previous, count, None)
        if canonical_json_bytes(saved) != canonical_json_bytes(replay):
            fault = "HISTORICAL_REPORT_TAMPERED"
            break
        previous, count = saved, count + 1
    current = archive["current_revision"]
    fault = fault or revision_fault(current, previous, count + 1)
    return evaluate(archive, receipts, current, previous, count, fault)

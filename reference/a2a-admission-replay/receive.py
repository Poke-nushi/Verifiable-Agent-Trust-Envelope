"""Check the client's saved admission before attributing a later report to it."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "request-binding"))
sys.path.insert(0, str(HERE.parent / "recipient-assessment"))

import request_binding as binding
from vate_recipient import AssessmentError, RecipientAssessor

import exchange
from exchange import Stop, obj, require, text

API = "vate-recipient-assessment-api-v1"
RECEIPT_LIMIT = 1024 * 1024
REQUEST, ADMISSION, POST = "admission_request", "admission_receipt", "post_execution_receipt"
URIS = {REQUEST: "urn:vate:example:purchase-cap-request",
        ADMISSION: "urn:vate:example:purchase-cap-admission",
        POST: "urn:vate:example:purchase-cap-report"}
BAD_REF = "reference_mismatch"
OTHER = "selected_admission_mismatch"
UNUSABLE = "admission_unusable"


def document(raw):
    try:
        return obj(binding.decode(raw))
    except binding.Invalid as exc:
        raise Stop("invalid_input") from exc


def content(value):
    try:
        return binding.digest(binding.encode(value))
    except binding.Invalid as exc:
        raise Stop("invalid_input") from exc


def reference(data, kind, record=None, *, selected=None):
    require(kind in data, "reference_missing")
    ref = data[kind]
    require(exchange.REFERENCE.is_valid(ref) and text(ref["type"]) and text(ref["media_type"]))
    require(ref["type"] == kind
            and ref["media_type"] == "application/vate-" + kind.replace("_", "-") + "+json", BAD_REF)
    if selected is not None:
        require(ref == selected, OTHER)
    else:
        require(ref["uri"] == URIS[kind], BAD_REF)
    digest = ref["digest"]
    if record is not None:
        require(digest == content(record), BAD_REF)
    return digest


def metadata(data, kinds):
    require(exchange.SCHEMA.is_valid(data) and text(data["transaction_id"]))
    require(set(data).intersection(URIS) == set(kinds))
    issued_at = binding.core.safe_parse_time(data["issued_at"])
    require(issued_at is not None)
    if POST in kinds:
        require("expires_at" not in data and "decision" not in data)
    else:
        require(binding.core.safe_parse_time(data.get("expires_at")) is not None)
        require(("decision" in data) == (ADMISSION in kinds))
    return issued_at


def identities(policy, *transactions):
    require(all(text(txn) for txn in transactions))
    require(all(txn == policy["transaction_id"] for txn in transactions), "transaction_mismatch")


@dataclass(frozen=True)
class Issuance:
    settings: dict
    sent: dict
    requested: dict
    task: dict
    message: dict
    metadata: dict


@dataclass(frozen=True)
class Retrieval:
    path: str
    task: dict
    message: dict
    metadata: dict


@dataclass(frozen=True)
class Saved:
    settings: dict
    choice: dict
    admission: bytes
    reference: dict
    effective: dict


def read_issuance(start):
    policy = document(start["settings"])
    require(policy.get("basis") == binding.CANONICALIZATION, "basis_unknown")
    require(all(text(policy.get(key)) for key in (
        "peer", "requester", "verifier", "reporter", "runtime", "resource", "transaction_id", "message_id")))
    exchange.declaration(document(start["card"]), policy)
    exchange.http(document(start["issued_http"]), "POST")
    sent, issued = document(start["send"]), document(start["issued"])
    config = exchange.wire_object(sent.get("configuration", {}), "return_immediately")
    require("tenant" not in sent and config.get("returnImmediately") is True, exchange.UNSUPPORTED)
    ask = obj(sent.get("message"))
    requested = exchange.message(ask, exchange.ASK)
    exchange.no_placement(sent)
    require(ask["messageId"] == policy["message_id"] and "taskId" not in ask and "contextId" not in ask,
            exchange.UNSUPPORTED)
    if "message" in issued:
        raise Stop(exchange.UNSUPPORTED)
    task = obj(issued.get("task"))
    if start["choice"] is None and obj(task.get("status")).get("state") == "TASK_STATE_COMPLETED":
        raise Stop("no_selection")
    msg, data = exchange.task_message(task, exchange.ISSUE, [ask])
    exchange.no_placement(issued)
    return Issuance(policy, ask, requested, task, msg, data)


def read_retrieval(completed_http, completed, initial):
    http = document(completed_http)
    exchange.http(http, "GET")
    task = document(completed)
    previous = [initial.sent, initial.message, *initial.task.get("history", [])]
    msg, data = exchange.task_message(task, exchange.REPORT, previous)
    return Retrieval(http["path"], task, msg, data)


def select(start, initial, assessor, details):
    """No later Task, reference or report is an input to this decision."""
    policy, requested = initial.settings, initial.requested
    task, msg, data = initial.task, initial.message, initial.metadata
    details["checked"].append("request_and_issuance")
    require(start["choice"] is not None, "no_selection")
    choice = document(start["choice"])
    stored = obj(choice.get("stored_sha256"))
    for name in ("request", "original", "effective", "admission"):
        require(stored.get(name) == binding.digest(start[name])["value"], "stored_copy_changed")
    details["checked"].append("stored_bytes")
    raw = start["admission"]
    require(len(raw) <= RECEIPT_LIMIT)
    request, receipt = document(start["request"]), document(raw)
    reference(requested, REQUEST, request)
    digest = reference(data, ADMISSION, receipt)
    require(exchange.DIGEST.is_valid(choice.get("selected_admission")))
    require(digest == choice.get("selected_admission") and msg["messageId"] == choice.get("issued_message_id"),
            BAD_REF)
    metadata(requested, [REQUEST])
    require(requested["issuer"] == policy["requester"])
    metadata(data, [ADMISSION])
    for description, record in ((requested, request), (data, receipt)):
        require(description["issued_at"] == record.get("issued_at")
                and description["expires_at"] == record.get("expires_at"))
    details["checked"].append("initial_references")

    first = assessor.assess_receipts(raw, None, requested_checks=("receipt_linkage",))
    details["admission_review"] = first
    require(first["native_result"]["input_issues"] == [{"input": "post", "kind": "not_supplied"}], UNUSABLE)
    narrowed = receipt.get("attenuation")
    require(receipt["verifier"]["id"] == policy["verifier"] and receipt["subject"]["runtime"] == policy["runtime"]
            and receipt["decision"]["outcome"] == "attenuate"
            and isinstance(narrowed, dict) and narrowed.get("mode") == "narrow"
            and narrowed.get("require_new_permit") is False, UNUSABLE)
    # Distinguish a usable original from an inconsistent copy in the Message.
    require(data["issuer"] == receipt["verifier"]["id"]
            and data["decision"] == receipt["decision"]["outcome"])
    original, effective = document(start["original"]), document(start["effective"])
    refs = {name: binding.reference(start[name]) for name in ("request", "original", "effective")}
    artifacts = {ref["uri"]: start[name] for name, ref in refs.items()}
    result = binding.assess_request_binding(
        raw, artifacts, expected_admission_request_ref=refs["request"])
    details["request_binding"] = result
    # Resolution by URI alone cannot tell which local file supplied each operation.
    passed = {c["name"] for c in result["checks"] if c.get("pass") is True}
    require(result["status"] == "checked" and result["pass"] is True and result["binding_requirement_met"] is True
            and {"receiver.admission_request", "attenuation.reconstruction", "effective.action_binding"} <= passed
            and receipt["request_binding"]["original_ref"] == refs["original"]
            and receipt["request_binding"]["effective_ref"] == refs["effective"]
            and request["principal"] == policy["requester"] and request["audience"] == policy["peer"]
            and request["target"]["resource"] == policy["resource"], "request_mismatch")
    require(effective["payload"]["tool"] == "merchant.checkout.confirm"
            and effective["constraints"]["max_amount"]["currency"] == "USD", UNUSABLE)
    identities(policy, request["transaction_id"], receipt["request"]["transaction_id"],
               original["operation_id"], effective["operation_id"], requested["transaction_id"], data["transaction_id"])
    exchange.task_ids(choice, task, msg, receipt["request"])
    details["checked"].append("selected_admission")
    details["selection"] = choice
    return Saved(policy, choice, raw, data[ADMISSION], effective)


def resume(saved, retrieval, post, assessor, details):
    """Use the saved R, even when the later message names the same URI."""
    policy, choice = saved.settings, saved.choice
    task, msg, data = retrieval.task, retrieval.message, retrieval.metadata
    identities(policy, data.get("transaction_id"))
    require(retrieval.path == "/tasks/" + choice["task_id"], "task_mismatch")
    exchange.task_ids(choice, task, msg)
    details["checked"].append("retrieved_task")
    require(ADMISSION in data and POST in data, "reference_missing")
    reference(data, ADMISSION, selected=saved.reference)
    expected = reference(data, POST)
    reported_at = metadata(data, [ADMISSION, POST])
    require(data["issuer"] == policy["reporter"])
    admission = document(saved.admission)
    # No execution inside this admission could have been reported earlier.
    require(binding.core.parse_time(admission["issued_at"]) <= reported_at)
    details["checked"].append("reported_references")
    require(post is not None, "awaiting_receipt")
    require(len(post) <= RECEIPT_LIMIT)
    report = document(post)
    require(content(report) == expected, BAD_REF)
    require(obj(report.get("issuer")).get("id") == policy["reporter"]
            and report.get("issued_at") == data["issued_at"])
    execution = obj(report.get("execution"))
    finished = binding.core.safe_parse_time(execution.get("finished_at"))
    require(finished is not None and finished <= reported_at)
    identities(policy, execution.get("transaction_id"))
    require(execution.get("a2a_task_id") == choice["task_id"], "task_mismatch")
    require(execution.get("a2a_context_id") == choice["context_id"], "context_mismatch")
    link = obj(report.get("admission"))
    require(text(link.get("receipt_id")) and exchange.is_absolute_uri(link.get("uri"))
            and exchange.DIGEST.is_valid(link.get("digest")))
    require(link["receipt_id"] == admission["receipt_id"]
            and link["uri"] == URIS[ADMISSION] and link["digest"] == choice["selected_admission"], OTHER)
    details["checked"].append("report_identity")
    pair = assessor.assess_receipts(saved.admission, post, requested_checks=("receipt_linkage",))
    details["receipt_review"] = pair
    return compare_purchase(saved.effective, report, pair["native_result"], details)


SUCCESS = {
    "ADMISSION_RECEIPT_LINKED", "ADMISSION_DIGEST_MATCH", "ADMISSION_DECISION_EXECUTABLE",
    "TRANSACTION_MATCH", "RUNTIME_MATCH", "ADMISSION_WINDOW_VALID", "EFFECTIVE_REQUEST_HASH_MATCH",
    "EFFECTIVE_CONSTRAINTS_OBSERVED", "NO_POLICY_VIOLATIONS",
}
CONSTRAINT = "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED"
BLOCKERS = {
    "POST_EXEC_ADMISSION_DIGEST_MISMATCH", "POST_EXEC_ADMISSION_DENIED", "POST_EXEC_ADMISSION_EXPIRED",
    "POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH", "POST_EXEC_LINKAGE_MISMATCH",
    "POST_EXEC_RUNTIME_MISMATCH", "POST_EXEC_TRANSACTION_MISMATCH",
}


def compare_purchase(operation, report, review, details):
    """Interpret only the fixed API vocabulary and this single-purchase effect."""
    core = review["core_result"]
    require(core and not review["input_issues"] and review["record_linkage"] != "not_assessed")
    reasons = set(core["reason_codes"])
    matched = review["record_linkage"] == "matched"
    if matched:
        require(core["outcome"] == "success" and reasons == SUCCESS
                and not review["side_effect_check_failures"], "inconsistent_result")
    else:
        require(review["record_linkage"] == "mismatch" and core["outcome"] == "failed"
                and reasons and reasons <= BLOCKERS | {CONSTRAINT}, "inconsistent_result")
        require(not reasons.intersection(BLOCKERS), "linkage_mismatch")

    # The receipt API checks the required effective hash. If the writer
    # also supplied an action binding, this example supports only O1's.
    execution = report["execution"]
    if "action_binding" in execution:
        require(execution["action_binding"] == binding.action_binding(operation), "linkage_mismatch")

    invalid = "amount_not_comparable"
    result, payload, limits = report["result"], operation["payload"], operation["constraints"]
    effects = result["side_effects"]
    require(result["outcome"] == "success" and not result["policy_violations"] and len(effects) == 1, invalid)
    effect = effects[0]
    amount, price, cap = effect.get("amount"), payload["amount"], limits["max_amount"]
    require(effect.get("type") == operation["action"] == "commerce.purchase"
            and effect.get("tool") == payload["tool"] == "merchant.checkout.confirm"
            and payload["tool"] in limits["tool_allowlist"] and isinstance(amount, dict)
            and amount.get("currency") == price["currency"] == cap["currency"] == "USD", invalid)
    try:
        value = binding.amount(amount.get("value"))
    except binding.Invalid as exc:
        # The receipt API also accepts integers. This example needs a decimal string.
        raise Stop("invalid_input") from exc
    within = value <= binding.amount(cap["value"])
    require(within == matched, "inconsistent_result")
    details["amounts"] = {"requested": price, "cap": cap, "reported": amount}
    details["checked"].append("purchase_amount")
    return {"reported_amount": "within_limit" if within else "over_limit", "first_stop": None,
            "same_as_requested_amount": value == binding.amount(price["value"])}


def assess(start, delivery, assessor):
    def hashes(records):
        return {key: binding.digest(raw)["value"] if raw is not None else None for key, raw in records.items()}

    details = {"checked": [], "input_sha256": {"start": hashes(start), "delivery": hashes(delivery)}}
    try:
        initial = read_issuance(start)
        retrieval = read_retrieval(delivery["completed_http"], delivery["completed"], initial)
        saved = select(start, initial, assessor, details)
        result = resume(saved, retrieval, delivery["post"], assessor, details)
    except Stop as exc:
        result = {"reported_amount": "not_assessed", "first_stop": str(exc), "same_as_requested_amount": None}
    return result, details

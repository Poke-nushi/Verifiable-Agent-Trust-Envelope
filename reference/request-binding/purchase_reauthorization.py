"""Read one buyer's approval and the selected admissions. No issuance, lookup or dispatch."""

from __future__ import annotations

from dataclasses import dataclass

import request_binding as b


@dataclass(frozen=True)
class Admission:
    request: bytes
    original: bytes
    effective: bytes | None
    receipt: bytes
    offer: bytes


def _time(value):
    instant = b.core.safe_parse_time(value)
    b.need(instant is not None, "INVALID_TIME")
    return instant


def _offer(raw, operation):
    """The merchant assigns immutable, increasing revisions within an order."""
    offer = b.decode(raw)
    b.exact(offer, {"operation_id", "revision", "terms", "expires_at"})
    terms = offer["terms"]
    b.exact(terms, {"order_id", "sku", "amount"}, {"delivery_at"})
    if "delivery_at" in terms:
        _time(terms["delivery_at"])
    b.text(terms["sku"])
    revision = offer["revision"]
    b.text(revision)
    b.need(len(revision) <= 19 and revision.isascii() and revision.isdecimal()
           and revision[0] != "0", "INVALID_REVISION")
    b.need(offer["operation_id"] == operation["operation_id"]
           and terms["order_id"] == operation["payload"]["order_id"]
           and terms["amount"] == operation["payload"]["amount"], "OTHER_OFFER")
    _time(offer["expires_at"])
    return offer


def _bound(record, selected_ref):
    b.need(type(record) is Admission and all(type(x) is bytes for x in (
        record.request, record.original, record.receipt, record.offer))
        and (record.effective is None or type(record.effective) is bytes), "MISSING_INPUT")
    b.need(selected_ref == b.reference(record.receipt), "UNSELECTED_RECEIPT")
    inputs = {"admission_request_ref": record.request, "original_ref": record.original}
    if record.effective is not None:
        inputs["effective_ref"] = record.effective
    artifacts = {b.reference(raw)["uri"]: raw for raw in inputs.values()}
    check = b.assess_request_binding(record.receipt, artifacts,
                                     expected_admission_request_ref=b.reference(record.request))
    b.need(check["binding_requirement_met"], "UNBOUND_ADMISSION")
    receipt = b.decode(record.receipt)
    roles = receipt["request_binding"]
    b.need(all(roles.get(key) == b.reference(raw) for key, raw in inputs.items())
           and ("effective_ref" in roles) == (record.effective is not None), "WRONG_INPUT_ROLE")
    verifier = receipt.get("verifier")
    b.need(type(verifier) is dict, "SCHEMA_INVALID")
    b.text(verifier.get("id"))
    if "key_id" in verifier:
        b.text(verifier["key_id"])
    return receipt, check["decision_allows_immediate_execution"]


def _held(record, selected_ref, statement, permit, original, offer, request_id):
    b.need(record is not None and selected_ref == permit["held_receipt_ref"], "OTHER_HOLD")
    receipt, eligible = _bound(record, selected_ref)
    b.need(not eligible and receipt["decision"]["outcome"] == "attenuate"
           and receipt["attenuation"]["require_new_permit"], "NOT_A_HOLD")
    old = b.decode(record.request)
    previous = _offer(record.offer, b.decode(record.original))
    reported = b.decode(statement)
    b.need(type(reported) is dict and old["principal"] == permit["principal"]
           and old["request_id"] == request_id(previous, reported)
           and _time(old["expires_at"]) <= _time(previous["expires_at"]), "OTHER_PURCHASE")
    # The buyer can approve a revised product and price. The held cap is not a price.
    narrowed = b.decode(record.effective)
    limit = narrowed["constraints"]["max_amount"]
    cap = original["constraints"]["max_amount"]
    b.need(b.amount(cap["value"]) <= b.amount(limit["value"]), "OUTSIDE_PROPOSAL")
    narrowed["constraints"]["max_amount"]["value"] = cap["value"]
    narrowed["payload"]["amount"] = offer["terms"]["amount"]
    b.need(original == narrowed, "OUTSIDE_PROPOSAL")
    b.need(previous == offer or int(previous["revision"]) < int(offer["revision"]), "STALE_REVISION")
    b.need(_time(receipt["issued_at"]) <= _time(permit["issued_at"]), "PERMIT_BEFORE_HOLD")
    return receipt, previous != offer


def check_submission(request, original, *, offer, approval, request_id, at):
    """Match the signed inputs before admission or the bound inputs on later review."""
    wrapper = b.decode(request)
    b.need(type(wrapper) is dict and b.decode(original) == approval["operation"]
           and wrapper.get("request_id") == request_id(offer, approval)
           and wrapper.get("principal") == approval["principal"], "OTHER_SUBMISSION")
    b.need(_time(approval["issued_at"]) <= _time(wrapper.get("issued_at")) <= at,
           "ADMISSION_OUT_OF_ORDER")
    b.need(_time(wrapper.get("expires_at")) <= min(_time(approval["expires_at"]), _time(offer["expires_at"])),
           "SUBMISSION_OUTLASTS_APPROVAL")


def review(*, principal, current_offer, permit, authorized_permit_ref, request_id, at,
           held=None, held_receipt_ref=None, held_statement=b"{}", later=None, later_receipt_ref=None):
    """Use receiver-selected evidence at a fixed time. request_id is the merchant's commitment rule."""
    if permit is None or authorized_permit_ref is None:
        return "approval_unconfirmed"
    b.need(type(permit) is bytes and type(current_offer) is bytes, "MISSING_INPUT")
    b.need(b.reference(permit) == authorized_permit_ref, "UNSELECTED_PERMIT")
    approval = b.decode(permit)
    fields = {"principal", "offer_ref", "operation", "issued_at", "expires_at", "held_receipt_ref"}
    scheduled = {"operation_id", "revision", "display_ref"}
    b.exact(approval, fields, scheduled)
    b.text(principal)
    b.need(approval["principal"] == principal, "OTHER_BUYER")
    b.need(approval["offer_ref"] == b.reference(current_offer), "OFFER_CHANGED")
    original = approval["operation"]
    b.validate_operation(original)
    b.need(b.payload_within_constraints(original), "OUTSIDE_CAP")
    offer = _offer(current_offer, original)
    # The scheduled checkout uses this same statement in the order reader.
    if "delivery_at" in offer["terms"]:
        b.exact(approval, fields | scheduled)
        b.validate_reference(approval["display_ref"])
        b.need(approval["operation_id"] == offer["operation_id"]
               and approval["revision"] == offer["revision"], "OTHER_OFFER")
    else:
        b.exact(approval, fields)
    issued, now, end = map(_time, (approval["issued_at"], at, approval["expires_at"]))
    deadline = min(end, _time(offer["expires_at"]))
    if later is None and later_receipt_ref is not None:
        b.validate_reference(later_receipt_ref)
        # A valid admission time must be possible by now. The actual time is unknown.
        b.need(issued <= min(now, deadline), "OUTSIDE_APPROVAL_WINDOW")
        decision_at = None
    else:
        decision_at = now
        if later is not None:
            receipt, eligible = _bound(later, later_receipt_ref)
            decision_at = _time(receipt["issued_at"])
            b.need(decision_at <= now, "ADMISSION_OUT_OF_ORDER")
        b.need(issued <= decision_at <= deadline, "OUTSIDE_APPROVAL_WINDOW")

    prior = None
    if approval["held_receipt_ref"] is not None:
        b.validate_reference(approval["held_receipt_ref"])
        prior, revised = _held(held, held_receipt_ref, held_statement, approval,
                               original, offer, request_id)
        if decision_at is None:
            b.need(later_receipt_ref != held_receipt_ref, "OTHER_ADMISSION")
            b.need(issued <= _time(prior["expires_at"]), "HOLD_EXPIRED")
        else:
            b.need(decision_at <= _time(prior["expires_at"]), "HOLD_EXPIRED")

    if later is None:
        return "admission_missing" if decision_at is None else "admission_required"
    b.need(later.offer == current_offer, "OTHER_SUBMISSION")
    check_submission(later.request, later.original, offer=offer, approval=approval,
                     request_id=request_id, at=decision_at)
    if prior is not None:
        b.need(receipt["request"]["request_id"] != prior["request"]["request_id"]
               and receipt["receipt_id"] != prior["receipt_id"]
               and receipt["verifier"]["id"] == prior["verifier"]["id"], "OTHER_ADMISSION")
    if not eligible:
        return "not_accepted_as_approved"
    if prior is None:
        return "independent_admission"
    return "hold_resolved_with_revision" if revised else "hold_resolved"

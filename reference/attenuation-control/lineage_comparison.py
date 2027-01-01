"""Offline permit lineage and paired ledger observations for attenuation control."""

from __future__ import annotations

import argparse
import base64
from copy import deepcopy
from decimal import Decimal
import importlib.util
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
COMPARISONS = HERE / "comparisons"
CONTRACT = "vate-attenuation-lineage-comparison-v1"
PERMIT = "vate-attenuation-permit-v1"
SUBJECT = ("principal", "actor", "runtime", "audience", "action")
RESOLVED = "hold_resolved"
INDEPENDENT = "independent_reauthorization"
OPEN = "blocked_by_open_predecessor"
UNCONFIRMED = "approval_unconfirmed"
MISMATCH = "candidate_or_hold_mismatch"
LINEAGE_INPUTS = frozenset({"permit_bytes", "authorized_permit_ref", "prior_admission_receipt_bytes",
                            "prior_artifacts", "prior_expected_admission_request_ref", "prior_attempt_state"})


def _examples():
    spec = importlib.util.spec_from_file_location("_lineage_examples", HERE / "run_examples.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("attenuation examples unavailable")
    examples = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(examples)
    return examples


ex = _examples()
ac = ex.ac


def selected_permit(raw, selected):
    """The caller supplies the authority decision separately from the bytes."""
    ac.need(raw is not None and selected is not None, "PERMIT_NOT_SELECTED")
    try:
        ac.binding.validate_reference(selected)
        ac.need(type(raw) is bytes and len(raw) <= ac.binding.MAX_BYTES
                and ac.same(selected, ac.reference(raw)), "PERMIT_NOT_SELECTED")
    except ac.Invalid as exc:
        raise ac.Invalid("PERMIT_NOT_SELECTED") from exc
    try:
        permit = ac.decode(raw)
        ac.exact(permit, {*SUBJECT, "contract", "permit_id", "approved_operation_hash",
                          "issued_at", "expires_at", "resolves_hold_receipt_ref"}, {"approved_max_amount"})
        ac.need(permit["contract"] == PERMIT, "SCHEMA_INVALID")
        for name in (*SUBJECT, "permit_id", "approved_operation_hash"):
            ac.text(permit[name])
        ac.need(re.fullmatch(r"sha-256:[0-9a-f]{64}", permit["approved_operation_hash"]), "SCHEMA_INVALID")
        if permit["resolves_hold_receipt_ref"] is not None:
            ac.binding.validate_reference(permit["resolves_hold_receipt_ref"])
        if "approved_max_amount" in permit:
            ac.money(permit["approved_max_amount"])
        ac.need(ac._instant(permit["issued_at"]) <= ac._instant(permit["expires_at"]), "INVALID_TIMESTAMP")
        return permit
    except ac.Invalid as exc:
        raise ac.Invalid("PERMIT_SCHEMA_INVALID") from exc


def _bounded(price, limit):
    return price["currency"] == limit["currency"] and ac.amount(price["value"]) <= ac.amount(limit["value"])


def _fits(operation, limit):
    cap = operation["constraints"].get("max_amount")
    if cap is not None:
        # Admission checked all money terms against this cap.
        return _bounded(cap, limit)
    totals = ac._totals(ac._money_terms(operation).values())
    return all(c == limit["currency"] and value <= ac.amount(limit["value"]) for c, value in totals.items())


def _inherits_candidate(held, operation):
    limits, current = held["constraints"], operation["constraints"]
    return (operation["operation_id"] == held["operation_id"]
            and ac.same(operation["target"], held["target"])
            and set(current["tool_allowlist"]) <= set(limits["tool_allowlist"])
            and ("target_resource" not in limits or
                 ("target_resource" in current and ac._covers(limits["target_resource"], current["target_resource"])))
            and ("expires_at" not in limits or
                 ("expires_at" in current and ac._instant(current["expires_at"]) <= ac._instant(limits["expires_at"]))))


def assess_hold_lineage(admission_receipt_bytes, artifacts, *, expected_admission_request_ref=None,
                        caller_policy=None, post_execution_receipt=None, purpose_requirements=None,
                        permit_bytes=None, authorized_permit_ref=None, prior_admission_receipt_bytes=None,
                        prior_artifacts=None, prior_expected_admission_request_ref=None, prior_attempt_state=None):
    """Return the successor assessment intact, plus a separate lineage decision."""
    assessment, checked = ac._assess(
        admission_receipt_bytes, artifacts, expected_admission_request_ref=expected_admission_request_ref,
        caller_policy=caller_policy, post_execution_receipt=post_execution_receipt,
        purpose_requirements=purpose_requirements)

    def result(status, *codes):
        return {"contract": CONTRACT, "assessment": assessment,
                "lineage_layer": {"lineage_status": status, "pass": status in (RESOLVED, INDEPENDENT),
                                  "reason_codes": list(codes)}}

    prior = None
    if prior_admission_receipt_bytes is not None:
        previous_report, previous = ac._assess(
            prior_admission_receipt_bytes, prior_artifacts,
            expected_admission_request_ref=prior_expected_admission_request_ref)
        prior = previous_report["admission_layer"]
    if prior_attempt_state == "unresolved_open" or (
            prior and prior["verifier_gate_open"] and prior_attempt_state != "confirmed_unused_or_closed"):
        return result(OPEN, "UNFENCED_EXECUTABLE_PREDECESSOR")

    try:
        permit = selected_permit(permit_bytes, authorized_permit_ref)
    except ac.Invalid as exc:
        return result(UNCONFIRMED, exc.cause)

    ref = permit["resolves_hold_receipt_ref"]
    successor = assessment["admission_layer"]
    if not successor["verifier_gate_open"] or (ref and successor["control_kind"] not in (ac.ALLOW, ac.NARROW)):
        return result(MISMATCH, "SUCCESSOR_NOT_EXECUTABLE")
    request, original, effective = checked.request, checked.original, checked.effective
    if any(permit[key] != request[key] for key in SUBJECT):
        return result(UNCONFIRMED, "PERMIT_SUBJECT_MISMATCH")
    issued = ac._instant(permit["issued_at"])
    if issued > ac._instant(request["issued_at"]):
        return result(UNCONFIRMED, "PERMIT_AFTER_SUBMISSION")
    if ac._instant(request["expires_at"]) > ac._instant(permit["expires_at"]):
        return result(UNCONFIRMED, "SUBMISSION_OUTLASTS_PERMIT")
    approved = permit.get("approved_max_amount")
    if ref is not None:
        if (type(prior_admission_receipt_bytes) is not bytes
                or len(prior_admission_receipt_bytes) > ac.binding.MAX_BYTES
                or not ac.same(ref, ac.reference(prior_admission_receipt_bytes))):
            return result(MISMATCH, "HOLD_REFERENCE_MISMATCH")
        if not prior["pass"] or prior["control_kind"] != ac.HOLD or prior["verifier_gate_open"]:
            return result(MISMATCH, "NOT_A_HOLD")
        if prior_attempt_state != "not_executable":
            return result(MISMATCH, "PRIOR_ATTEMPT_STATE_UNCONFIRMED")
        if any(previous.request[key] != request[key] for key in ("principal", "audience", "action")):
            return result(UNCONFIRMED, "PERMIT_SUBJECT_MISMATCH")
        if ac._instant(previous.receipt["issued_at"]) > issued:
            return result(UNCONFIRMED, "PERMIT_BEFORE_HOLD")
        held = previous.effective
        if not all(_inherits_candidate(held, op) for op in (original, effective)):
            return result(MISMATCH, "PERMIT_CANDIDATE_MISMATCH")
        limit = held["constraints"].get("max_amount")
        if limit and ((approved and not _bounded(approved, limit))
                      or not all(_fits(op, limit) for op in (original, effective))):
            return result(UNCONFIRMED, "PERMIT_AMOUNT_MISMATCH")
    elif prior is not None:
        if not prior["pass"] or prior_attempt_state not in ("not_executable", "confirmed_unused_or_closed"):
            return result(MISMATCH, "PRIOR_ATTEMPT_STATE_UNCONFIRMED")
    elif any(v is not None for v in (prior_attempt_state, prior_artifacts, prior_expected_admission_request_ref)):
        return result(MISMATCH, "PRIOR_ATTEMPT_STATE_UNCONFIRMED")

    if permit["approved_operation_hash"] != ac.object_hash(original):
        return result(UNCONFIRMED, "PERMIT_OPERATION_MISMATCH")
    if approved and not all(_fits(op, approved) for op in (original, effective)):
        return result(UNCONFIRMED, "PERMIT_AMOUNT_MISMATCH")
    return result(RESOLVED if ref is not None else INDEPENDENT)


# Each inner object is serialized separately on the fixture JSON basis.
def attempt_inputs(bundle):
    raw = [ac.encode(bundle[k]) for k in ("admission_request", "original", "effective") if k in bundle]
    return {"admission_receipt_bytes": ac.encode(bundle["admission_receipt"]),
            "artifacts": {ac.reference(value)["uri"]: value for value in raw},
            "expected_admission_request_ref": bundle["expected_admission_request_ref"]}


def inputs(case):
    args = attempt_inputs(case)
    for key in ("caller_policy", "purpose_requirements", *LINEAGE_INPUTS):
        if key in case:
            args[key] = case[key]
    for key, dest in (("permit", "permit_bytes"), ("post_execution_receipt", "post_execution_receipt")):
        if key in case:
            args[dest] = ac.encode(case[key])
    if "prior" in case:
        args.update({"prior_" + k: v for k, v in attempt_inputs(case["prior"]).items()})
    return args


def wire(value):
    """Transport exact bytes without requiring a second JSON canonicalizer."""
    if type(value) is bytes:
        return base64.b64encode(value).decode("ascii")
    if type(value) is dict:
        return {k: wire(v) for k, v in value.items()}
    return value


def read_case(case):
    args = inputs(case)
    if LINEAGE_INPUTS.intersection(args):
        return assess_hold_lineage(**args)
    receipt = args.pop("admission_receipt_bytes")
    return {"contract": CONTRACT, "assessment": ac.assess_attenuation_control(receipt, **args),
            "lineage_layer": None}


EVIDENCE = {
    "mcp-oauth": "oauth_access_token", "ucp": "ucp_checkout_session",
    "ap2": "payment_mandate", "x402": "payment_authority",
    "openid-connect": "openid_subject", "oap_aport": "oap_decision",
}
SUBMITTED = "2026-12-26T10:02:00Z"
ISSUED = "2026-12-26T10:01:00Z"
APPROVED = "2026-12-26T10:01:30Z"


def _attempt(operation, policy, hint, *, prior=False):
    request = ex.admission_request(operation)
    request["issued_at"] = ex.START if prior else SUBMITTED
    request["request_id"] += "-first" if prior else "-next"
    facts = {
        "mcp-oauth": {"scope": operation["action"], "resource": operation["target"]["resource"]},
        "ucp": {"checkout_id": operation["operation_id"], "terms": operation["target"].get("requested_terms")},
        "ap2": {"mandate_id": "mandate-42", "max_amount": operation["constraints"].get("max_amount")},
        "x402": {"resource": operation["target"]["resource"], "price": operation["target"].get("requested_terms", {}).get("price")},
        "openid-connect": {"sub": request["principal"]},
        "oap_aport": {"request_id": request["request_id"], "decision": "reviewed"},
    }
    evidence = []
    request["evidence_refs"] = []
    for protocol in (hint, "oap_aport"):
        item = {"type": EVIDENCE[protocol], "protocol_hint": protocol, "record": facts[protocol]}
        evidence.append(item)
        request["evidence_refs"].append({"type": item["type"], "protocol_hint": protocol,
                                         **ac.reference(ac.encode(item["record"]))})
    raw = ac.encode(request)
    receipt, effective = ac.issue_admission(
        raw, ac.encode(operation), receiver_policy={**ex.POLICY, **policy},
        issued_at=ISSUED if prior else SUBMITTED, receipt_id="urn:example:" + request["request_id"],
        verifier_id="urn:example:receiver")
    case = {"original": operation, "admission_request": request, "admission_receipt": ac.decode(receipt),
            "expected_admission_request_ref": ac.reference(raw), "evidence_inputs": evidence}
    if effective is not None:
        case["effective"] = ac.decode(effective)
    return case


def _report(case, effects, outcome="success"):
    post = ex.post(case["admission_receipt"], case["effective"], effects)
    post["execution"]["started_at"] = SUBMITTED
    post["result"]["outcome"] = outcome
    case["post_execution_receipt"] = post


def _state(terms, charge=None):
    transitions = {key: {"before": 0 if key == "quantity" else None, "after": value}
                   for key, value in terms.items()}
    row = {"effect_type": "state_transition", "transitions": transitions}
    if charge is not None:
        row["amount"] = charge
    return row


def _disclosure(*, district=False, silent=False):
    fields = ex.OWN + ex.DISTRICT
    policy = {"allowed_fields": fields if silent else ex.OWN, "withheld": ex.DISTRICT}
    case = _attempt(ex.operation(ac.DISCLOSE, fields), policy, "mcp-oauth")
    case["caller_policy"] = {**ex.CALLER, "required_fields": ["sales"]}
    case["purpose_requirements"] = {"needed_fields": ["sales", "district_total"] if district else ["sales"]}
    _report(case, [{"effect_type": "field_disclosure", "disclosed_fields": ex.OWN}])
    return case


def _order(*, drift=False, stale=False, independent=False, open_prior=False):
    terms = {"quantity": 100, "delivery_date": "2027-01-15", "goods": ex.usd("25.00")}
    initial = ex.operation("commerce.order", terms, max_amount=ex.usd("35.00"))
    policy = {"supported_terms": list(terms), "constraints": {"max_amount": ex.usd("30.00")}}
    if not open_prior:
        policy["term_replacements"] = {"quantity": 60}
    revised = {**terms, "quantity": 60}
    if drift:
        revised["delivery_date"] = "2027-01-16"
    operation = ex.operation("commerce.order", revised, max_amount=ex.usd("30.00"))
    case = _attempt(operation, {"supported_terms": list(revised)}, "ucp")
    case["caller_policy"] = {**ex.CALLER, "required_terms": list(revised)}
    case["purpose_requirements"] = {"needed_terms": list(revised)}
    ref = None
    if not independent or open_prior:
        prior = case["prior"] = _attempt(initial, policy, "ucp", prior=True)
        case["prior_attempt_state"] = "unresolved_open" if open_prior else "not_executable"
        if not open_prior:
            ref = ac.reference(ac.encode(prior["admission_receipt"]))
    permit = {"contract": PERMIT, "permit_id": "permit-42",
              **{key: case["admission_request"][key] for key in SUBJECT},
              "approved_operation_hash": ac.object_hash(operation), "approved_max_amount": ex.usd("30.00"),
              "issued_at": ex.START if stale else APPROVED, "expires_at": ex.END, "resolves_hold_receipt_ref": ref}
    case.update(permit=permit, authorized_permit_ref=ac.reference(ac.encode(permit)))
    if not (drift or stale or open_prior):
        _report(case, [_state(revised, revised["goods"])])
    return case


def _settlement(charge):
    terms = {"goods": ex.usd("25.00"), "shipping": ex.usd("5.00")}
    case = _attempt(ex.operation("commerce.order", terms, max_amount=ex.usd("35.00")),
                    {"supported_terms": list(terms)}, "ap2")
    case.update(caller_policy=ex.CALLER, purpose_requirements={"needed_terms": ["goods"]})
    _report(case, [_state({"goods": terms["goods"]}, ex.usd(charge))], "partial_success")
    return case


def _removed_price():
    op = ex.operation("commerce.order", {"quantity": 1, "price": ex.usd("2.00")}, max_amount=ex.usd("5.00"))
    case = _attempt(op, {"supported_terms": ["quantity"]}, "x402")
    case.update(caller_policy=ex.CALLER, purpose_requirements={"needed_terms": ["quantity"]})
    _report(case, [_state({"quantity": 1}, ex.usd("2.00"))])
    return case


def _echo():
    terms = {"delivery_date": "2027-01-15", "credit_amount": 5000}
    case = _attempt(ex.operation("reservation.modify", terms), {"supported_terms": list(terms)}, "openid-connect")
    case.update(caller_policy=ex.CALLER, purpose_requirements={"needed_terms": list(terms)})
    _report(case, [{"condition_id": "slot-available", **terms}])
    return case


SLUGS = {
    "C01": "mcp-partial-disclosure-accepted",
    "C02": "mcp-partial-disclosure-purpose-split",
    "C03": "mcp-silent-omission-rejected",
    "C04": "ucp-hold-resolved-quantity-revision",
    "C05": "ucp-hold-candidate-drift-rejected",
    "C06": "ucp-stale-pre-hold-permit-rejected",
    "C07": "ucp-independent-fresh-permit",
    "C08": "ucp-open-predecessor-unfenced-blocked",
    "C09": "ap2-partial-settlement-completed-fee-only",
    "C10": "ap2-partial-settlement-overcharge-rejected",
    "C11": "x402-removed-price-term-zero-charge",
    "C12": "oidc-conditional-oracle-vs-raw-echo",
    "C13": "ucp-hold-resolved-before-dispatch",
    "C14": "mcp-report-after-caller-refusal",
}


def scenarios():
    pending = _order()
    del pending["post_execution_receipt"]
    declined = _disclosure()
    declined["caller_policy"]["accept_partial"] = False
    return {"contract": CONTRACT, "cases": deepcopy({
        "C01": _disclosure(),
        "C02": _disclosure(district=True),
        "C03": _disclosure(silent=True),
        "C04": _order(),
        "C05": _order(drift=True),
        "C06": _order(stale=True),
        "C07": _order(independent=True),
        "C08": _order(open_prior=True),
        "C09": _settlement("25.00"),
        "C10": _settlement("30.00"),
        "C11": _removed_price(),
        "C12": _echo(),
        "C13": pending,
        "C14": declined,
    })}


# Ledger controls operate on projected rows. Neither receives a reader verdict.
# These rules cover only the operation and report shapes in this experiment.
def _ledger_attempt(bundle):
    receipt = bundle["admission_receipt"]
    att = receipt.get("attenuation", {})
    request = bundle["admission_request"]
    if not ac.same(ac.reference(ac.encode(request)), bundle["expected_admission_request_ref"]):
        raise ValueError("ledger projection requires the selected request")
    return {"request": request, "original": bundle["original"],
            "candidate": bundle.get("effective"), "changes": att.get("changes", []),
            "issued_at": receipt["issued_at"], "ref": ac.reference(ac.encode(receipt)),
            "gate": receipt["decision"]["outcome"] != "deny" and not att.get("require_new_permit", False),
            "held": att.get("require_new_permit", False)}


def _final_row(effects):
    """Return None if any part of the reported final row is unobservable."""
    final = {}
    for row in effects:
        if "disclosed_fields" in row:
            final["fields"] = row["disclosed_fields"]
        elif "transitions" in row or row.get("effect_type") == "state_transition":
            transitions = row.get("transitions")
            if not isinstance(transitions, dict) or not transitions:
                return None
            for key, change in transitions.items():
                if not isinstance(change, dict):
                    return None
                branch = "after"
                if branch not in change:
                    oracle = change.get("oracle")
                    if not isinstance(oracle, dict) or type(oracle.get("met")) is not bool:
                        return None
                    branch = "after_if_met" if oracle["met"] else "after_if_unmet"
                    if branch not in change:
                        return None
                final[key] = change[branch]
        else:
            final.update({k: v for k, v in row.items() if k != "condition_id"})
    return final


def ledger_inputs(case):
    full = _ledger_attempt(case)
    post = case.get("post_execution_receipt")
    result = post["result"] if post else None
    # Even a null selector requests lineage checks. A supplied empty map
    # still claims prior material, unlike a null optional argument.
    full.update(caller=case["caller_policy"], purpose=case.get("purpose_requirements"), result=result,
                lineage_present=bool(LINEAGE_INPUTS.intersection(case) or "permit" in case or "prior" in case),
                prior_supplied=[key for key in ("prior_admission_receipt_bytes", "prior_artifacts",
                                                "prior_expected_admission_request_ref")
                                if "prior" in case or case.get(key) is not None],
                prior=_ledger_attempt(case["prior"]) if "prior" in case else None,
                state=case.get("prior_attempt_state"), permit=case.get("permit"),
                selected=case.get("authorized_permit_ref"))
    op = case["original"]
    # Flatten the final row and lose the admission diff, before values and condition history.
    summary = None
    if result:
        final = _final_row(result["side_effects"])
        charges = ac._totals(row["amount"] for row in result["side_effects"] if "amount" in row)
        summary = {"final": final, "charged": {k: format(v, "f") for k, v in charges.items()},
                   "success": result["outcome"] in ("success", "partial_success")}
    # Keep only the selected scope, order ID and budget for the reduced authorization.
    selected = full["request"]
    conventional = {"scope": selected["action"], "approved_order_id": selected["transaction_id"],
                    "action": op["action"], "order_id": op["operation_id"],
                    "max_amount": selected["constraints"].get("max_amount"), "summary": summary}
    return deepcopy(full), deepcopy(conventional)


def _ledger_approved(row):
    req, op = row["request"], row["original"]
    if (req["action"] != op["action"] or req["transaction_id"] != op["operation_id"]
            or req["input_hash"] != ac.object_hash(op)):
        return False
    prior, permit = row["prior"], row["permit"]
    if row["state"] == "unresolved_open" or (prior and prior["gate"] and row["state"] != "confirmed_unused_or_closed"):
        return False
    if not permit:
        return not row["lineage_present"]
    issued = ac._instant(permit["issued_at"])
    if (row["selected"] != ac.reference(ac.encode(permit))
            or permit["approved_operation_hash"] != ac.object_hash(row["original"])
            or any(permit[k] != req[k] for k in SUBJECT)
            or not issued <= ac._instant(req["issued_at"]) <= ac._instant(req["expires_at"]) <= ac._instant(permit["expires_at"])):
        return False
    operations = (op, row["candidate"])

    def within(limit):
        for operation in operations:
            cap = operation["constraints"].get("max_amount")
            if cap is not None:
                if not _bounded(cap, limit):
                    return False
            else:
                totals = ac._totals(ac._money_terms(operation).values())
                if any(c != limit["currency"] or total > ac.amount(limit["value"]) for c, total in totals.items()):
                    return False
        return True

    approved = permit.get("approved_max_amount")
    if approved and not within(approved):
        return False
    if permit["resolves_hold_receipt_ref"] is None:
        return (row["state"] in ("not_executable", "confirmed_unused_or_closed")
                if prior else row["state"] is None and not row["prior_supplied"])
    if (not prior or prior["gate"] or not prior["held"] or row["state"] != "not_executable"
            or any(edit["path"].startswith("/target/") for edit in row["changes"])
            or permit["resolves_hold_receipt_ref"] != prior["ref"] or ac._instant(prior["issued_at"]) > issued
            or any(prior["request"][k] != req[k] for k in ("principal", "audience", "action"))):
        return False
    held = prior["candidate"]
    limits = held["constraints"]
    for operation in operations:
        constraints = operation["constraints"]
        if (operation["operation_id"] != held["operation_id"] or not ac.same(held["target"], operation["target"])
                or set(constraints["tool_allowlist"]) - set(limits["tool_allowlist"])):
            return False
        if "target_resource" in limits and ("target_resource" not in constraints or
                not ac._covers(limits["target_resource"], constraints["target_resource"])):
            return False
        if "expires_at" in limits and ("expires_at" not in constraints or
                ac._instant(constraints["expires_at"]) > ac._instant(limits["expires_at"])):
            return False
    limit = limits.get("max_amount")
    return limit is None or (within(limit) and (not approved or _bounded(approved, limit)))


def _ledger_scope(row):
    caller = row["caller"]
    replay = deepcopy(row["original"])
    target, constraints = replay["target"], replay["constraints"]
    for edit in row["changes"]:
        path, old = edit["path"], edit["from"]
        if path.startswith("/constraints/"):
            if edit["op"] != "replace" or not caller.get("allow_envelope_narrowing"):
                return False
            key = path.removeprefix("/constraints/")
            new = edit["to"]
            if key == "max_amount/value" and "max_amount" in constraints:
                key = "max_amount"
                old, new = ({"currency": constraints[key]["currency"], "value": v} for v in (old, new))
            if key not in constraints or not ac.same(old, constraints[key]):
                return False
            if key == "max_amount":
                narrower = _bounded(new, old) and ac.amount(new["value"]) < ac.amount(old["value"])
            elif key == "tool_allowlist":
                narrower = set(new) < set(old)
            elif key == "target_resource":
                narrower = old != new and ac._covers(old, new)
            elif key == "expires_at":
                narrower = ac._instant(new) < ac._instant(old)
            else:
                return False
            if not narrower:
                return False
            constraints[key] = new
            continue
        if not caller.get("accept_partial"):
            return False
        if path == "/target/requested_fields" and edit["op"] == "replace":
            if not ac.same(target.get("requested_fields"), old) or not set(edit["to"]) < set(old):
                return False
            target["requested_fields"] = list(edit["to"])
            continue
        parts = path.split("/")
        if len(parts) != 4 or parts[:2] != ["", "target"] or edit["op"] != "remove":
            return False
        group, token = parts[2:]
        if group == "requested_fields":
            fields = target.get(group, [])
            if token not in map(str, range(len(fields))):
                return False
            removed = fields.pop(int(token))
        elif group == "requested_terms":
            name = ac.al2.decode_json_pointer_segment(token)
            if name not in target.get(group, {}):
                return False
            removed = target[group].pop(name)
        else:
            return False
        if not ac.same(removed, old):
            return False
    return (ac.same(row["candidate"], replay)
            and set(caller.get("required_fields", [])) <= set(target.get("requested_fields", []))
            and set(caller.get("required_terms", [])) <= set(target.get("requested_terms", {})))


def _ledger_transition(key, change, expected, observations, completed):
    def normalized(value):
        return ac._term_value(key, value, expected=expected, completed=completed)

    if not isinstance(change, dict):
        return False
    if set(change) == {"before", "after"}:
        after = change["after"]
    elif set(change) == {"before", "condition_id", "oracle", "after_if_met", "after_if_unmet"}:
        condition, oracle = change["condition_id"], change["oracle"]
        if (not isinstance(condition, str) or not condition or not isinstance(oracle, dict)
                or set(oracle) != {"condition_id", "met"} or condition != oracle["condition_id"]
                or type(oracle["met"]) is not bool
                or observations.setdefault(condition, oracle["met"]) is not oracle["met"]):
            return False
        after = change["after_if_met" if oracle["met"] else "after_if_unmet"]
        normalized(change["after_if_unmet" if oracle["met"] else "after_if_met"])
    else:
        return False
    before, after = normalized(change["before"]), normalized(after)
    return not completed or (after == normalized(expected) and before != after)


def _ledger_effects(row):
    result, op = row["result"], row["candidate"]
    completed = result["outcome"] not in ac.INCOMPLETE_OUTCOMES
    effects = result["side_effects"]
    target = op["target"]
    charged = ac._totals(e["amount"] for e in effects if "amount" in e)
    cap = op["constraints"].get("max_amount")
    if result["policy_violations"] or (cap and any(
            c != cap["currency"] or v > ac.amount(cap["value"]) for c, v in charged.items())):
        return None
    seen = set()
    if "requested_fields" in target:
        admitted = set(target["requested_fields"])
        for effect in effects:
            if (effect.get("effect_type") != "field_disclosure" or "disclosed_fields" not in effect
                    or effect.keys() - {"effect_type", "disclosed_fields", "amount"}):
                return None
            seen.update(ac._names(effect["disclosed_fields"]))
        if not seen <= admitted or (not cap and any(charged.values())):
            return None
    else:
        terms = target["requested_terms"]
        admitted = set(terms)
        observations = {}
        for effect in effects:
            transitions = effect.get("transitions")
            if (effect.get("effect_type") != "state_transition" or not isinstance(transitions, dict) or not transitions
                    or effect.keys() - {"effect_type", "transitions", "amount"}):
                return None
            for key, change in transitions.items():
                if key not in terms or key in seen or not _ledger_transition(
                        key, change, terms[key], observations, completed):
                    return None
                seen.add(key)
        due = ac._totals(v for k, v in terms.items() if isinstance(v, dict) and (not completed or k in seen))
        if not completed:
            return None if any(v > due.get(c, 0) for c, v in charged.items()) else set()
        if any(due.get(c, 0) != charged.get(c, 0) for c in due.keys() | charged.keys()):
            return None
    if result["outcome"] == "success" and seen != admitted:
        return None
    return seen if completed else set()


def decision(execute, accept=None, satisfied=None):
    return {"should_execute": execute, "accept_report": accept, "purpose_satisfied": satisfied}


def plain_ledger_full(row):
    if not row["gate"] or not _ledger_approved(row) or not _ledger_scope(row):
        return decision(False)
    if row["result"] is None:
        return decision(True)
    try:
        seen = _ledger_effects(row)
    except ac.Invalid:
        return decision(True, False)
    if seen is None:
        return decision(True, False)
    needed = row["purpose"]
    disclosure = "requested_fields" in row["candidate"]["target"]
    try:
        ac.exact(needed, set(), {"needed_fields", "needed_terms"})
        fields = ac._names(needed.get("needed_fields", []), maximum=64)
        terms = ac._names(needed.get("needed_terms", []), maximum=32)
    except ac.Invalid:
        return decision(True, True)
    if not fields and not terms:
        return decision(True, True)
    satisfied = (not terms and fields <= seen) if disclosure else (not fields and terms <= seen)
    return decision(True, True, satisfied)


def plain_ledger_conventional(row):
    if row["action"] != row["scope"] or row["order_id"] != row["approved_order_id"]:
        return decision(False)
    summary, cap = row["summary"], row["max_amount"]
    if summary is None:
        return decision(True)
    if summary["final"] is None:
        return decision(True, False)
    # The projection validated each charge before summing. A total can
    # exceed the 18 integer digits allowed for a single amount.
    charged = {c: Decimal(v) for c, v in summary["charged"].items()}
    fits = not cap or all(c == cap["currency"] and v <= ac.amount(cap["value"]) for c, v in charged.items())
    # A metered disclosure has a budget, but no price terms in its field list.
    if row["action"] != ac.DISCLOSE:
        due = ac._totals(v for v in summary["final"].values()
                         if isinstance(v, dict) and v.keys() == {"currency", "value"})
        fits = fits and all(due.get(c, 0) == charged.get(c, 0) for c in due.keys() | charged.keys())
    elif not cap:
        fits = not any(charged.values())
    return decision(True, bool(summary["final"]) and summary["success"] and fits)


def reader_decision(reading):
    report, lineage = reading["assessment"], reading["lineage_layer"]
    if (not report["admission_layer"]["verifier_gate_open"] or (lineage and not lineage["pass"])
            or report["caller_acceptance_layer"]["caller_should_execute"] is not True):
        return decision(False)
    accept = report["execution_effect_layer"]["pass"]
    status = report["purpose_layer"]["purpose_status"]
    satisfied = None
    if accept is True and status in ("satisfied", "unmet_despite_valid_execution"):
        satisfied = status == "satisfied"
    return decision(True, accept, satisfied)


def observations(row):
    """Diagnose omitted facts after both ledgers have made their decisions."""
    needed = []
    if row["prior"]:
        if row["prior"]["gate"]:
            needed.append("prior_gate_and_closure")
        else:
            needed.extend(["hold_receipt_and_issuance_time", "held_and_resubmitted_targets"])
    if row["permit"]:
        needed.append("selected_permit_subject_hash_window_and_cap")
    if row["changes"]:
        needed.append("original_effective_diff_and_caller_acceptance")
    if row["result"]:
        if "requested_fields" in row["candidate"]["target"]:
            needed.append("admitted_and_disclosed_fields")
        elif any("condition_id" in effect for effect in row["result"]["side_effects"]):
            needed.append("conditional_transition_and_oracle")
        else:
            needed.append("retained_prices_and_completed_transitions")
        needed.append("purpose_requirements")
    return needed


def compare_ledgers(case, expected):
    full, conventional = ledger_inputs(case)
    actual = plain_ledger_full(full)
    if actual != expected:
        raise ValueError("L-Full decision differs from the reader")
    limited = plain_ledger_conventional(conventional)
    false_pass = [k for k, value in limited.items() if value is True and expected[k] is False]
    rejected = [k for k, value in limited.items() if value is False and expected[k] is True]
    missing = [k for k, value in limited.items() if value is None and expected[k] is not None]
    return {"plain_ledger_full": actual, "plain_ledger_conventional": {
        **limited, "false_pass": false_pass, "false_rejections": rejected, "insufficient": missing,
        "required_additional_observation": observations(full)}}


def comparison(table):
    report = {"contract": CONTRACT, "cases": {}}
    for name, case in table["cases"].items():
        for attempt in (case, case.get("prior")):
            if attempt is None:
                continue
            refs = [{"type": item["type"], "protocol_hint": item["protocol_hint"],
                     **ac.reference(ac.encode(item["record"]))} for item in attempt["evidence_inputs"]]
            if not ac.same(refs, attempt["admission_request"]["evidence_refs"]):
                raise ValueError(f"{name}: unbound evidence input")
        reading = read_case(case)
        if not reading["assessment"]["admission_layer"]["pass"]:
            raise ValueError(f"{name}: invalid admission")
        expected = reader_decision(reading)
        report["cases"][name] = {"slug": SLUGS[name], "vate": reading, "decision": expected,
                                 **compare_ledgers(case, expected)}
    rows = list(report["cases"].values())
    limited = [row["plain_ledger_conventional"] for row in rows]
    report["summary"] = {
        "plain_ledger_full_matches": sum(row["plain_ledger_full"] == row["decision"] for row in rows),
        "plain_ledger_conventional": {
            "false_executions": sum("should_execute" in row["false_pass"] for row in limited),
            "false_report_acceptances": sum("accept_report" in row["false_pass"] for row in limited),
            "false_rejections": sum(len(row["false_rejections"]) for row in limited),
            "insufficient_purpose": sum("purpose_satisfied" in row["insufficient"] for row in limited),
        },
    }
    return report


def files():
    table = scenarios()
    return {"scenarios.json": table, "expected-comparison.json": comparison(table)}


def serialize(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def check_file(name, value):
    path = COMPARISONS / name
    if path.is_symlink() or not path.is_file() or path.read_bytes() != serialize(value):
        raise ValueError(f"comparison file differs: {name}")


def check():
    generated = files()
    for name, value in generated.items():
        check_file(name, value)
    return generated["expected-comparison.json"]


def reader_results(report):
    return {"contract": CONTRACT, "cases": {key: row["vate"] for key, row in report["cases"].items()}}


def compare(raw, report):
    actual = ac.decode(raw)
    expected = reader_results(report)
    if type(actual) is not dict or actual.get("contract") != CONTRACT or "cases" not in actual:
        raise ValueError(f"expected contract {CONTRACT} and cases")
    rows = actual["cases"]
    if type(rows) is not dict or rows.keys() != expected["cases"].keys():
        raise ValueError("case IDs must match the selected input set exactly")
    # Reader-only submissions omit the controls. A complete comparison must
    # reproduce both controls for every case. Mixed rows are invalid.
    if all(type(row) is dict and "vate" in row for row in rows.values()):
        expected = report
    if actual.keys() != expected.keys() or not ac.same(actual.get("summary"), expected.get("summary")):
        raise ValueError("unexpected comparison fields or summary")
    for key, row in expected["cases"].items():
        if not ac.same(rows[key], row):
            raise ValueError(f"{key}: result differs from expected-comparison.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="regenerate both fixed files in memory and check bytes")
    mode.add_argument("--inputs", action="store_true", help="emit reader inputs with base64 artifacts and no verdicts")
    mode.add_argument("--compare", type=Path, metavar="RESULTS.json", help="compare all submitted reader results")
    mode.add_argument("--output", type=Path, metavar="DIR", help="write both files into a new directory")
    args = parser.parse_args()
    try:
        if args.inputs:
            table = scenarios()
            check_file("scenarios.json", table)
            cases = {name: wire(inputs(case)) for name, case in table["cases"].items()}
            sys.stdout.buffer.write(serialize({"contract": CONTRACT, "cases": cases}))
            return
        if args.output:
            generated = files()
            args.output.mkdir()
            for name, value in generated.items():
                (args.output / name).write_bytes(serialize(value))
            return
        report = check()
        count = len(report["cases"])
        if args.compare:
            if not args.compare.is_file():
                raise ValueError("expected a local result file")
            with args.compare.open("rb") as source:
                compare(source.read(ac.binding.MAX_BYTES + 1), report)
            print(f"{count} submitted reader results matched this snapshot", file=sys.stderr)
        elif args.check:
            print(f"{count} scenarios matched both fixed files and L-Full decisions")
        else:
            sys.stdout.buffer.write(serialize(reader_results(report)))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"comparison failed: {exc}\n")


if __name__ == "__main__":
    main()

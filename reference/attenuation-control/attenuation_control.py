"""Offline AL2 admission, caller, reported-effect and purpose checks."""

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime
from decimal import Decimal
import importlib.util
from math import isfinite
from pathlib import Path
import re
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[2]


def _load_runner():
    path = ROOT / "scripts/vate_conformance.py"
    spec = importlib.util.spec_from_file_location("_attenuation_al2", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("AL2 runner unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The runner loads this checkout's binding reader and core by source path.
al2 = _load_runner()
binding = al2.request_binding_support().binding
CANONICALIZATION = binding.CANONICALIZATION
Invalid = binding.Invalid
decode, encode = binding.decode, binding.encode
digest, object_hash, reference = binding.digest, binding.object_hash, binding.reference
amount, money = binding.amount, binding.money
exact, need, text = binding.exact, binding.need, binding.text

CONTRACT = "vate-attenuation-control-v1"
PREIMAGE_PROFILE = "vate-attenuation-control-operation-v1"
ASSESSMENT = "vate-attenuation-control-assessment-v1"
ALLOW = "unattenuated_allow"
NARROW = "envelope_narrowing"
PARTIAL = "partial_scope_projection"
HOLD = "substantive_term_hold"
DENY = "denied"
MODES = {NARROW: "narrow", PARTIAL: "deny_if_not_accepted", HOLD: "require_new_permit"}
DISCLOSE = "information.disclose"
ENVELOPE = {"max_amount", "tool_allowlist", "target_resource", "expires_at"}
FRESH = ("fresh_permit_required", "require_new_permit")
TIME_TERMS = ("deadline", "expires_at")
REASON_CODE = re.compile(r"[A-Z][A-Z0-9_]*")
INCOMPLETE_OUTCOMES = ("failed", "cancelled")
RAW = "POST_EXEC_UNVERIFIED_RAW_EFFECT"
UNFULFILLED = "POST_EXEC_EFFECTIVE_TERM_UNFULFILLED"
EXCEEDED = "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED"
same = al2.json_value_equal
_MISSING = object()


def _check_reason(code):
    need(type(code) is str and REASON_CODE.fullmatch(code) is not None, "SCHEMA_INVALID")


def _instant(value) -> datetime:
    parsed = al2.try_parse_time(value)
    need(parsed is not None, "INVALID_TIMESTAMP")
    return parsed


def _names(items, *, minimum=0, maximum=None):
    need(type(items) is list and minimum <= len(items)
         and (maximum is None or len(items) <= maximum), "SCHEMA_INVALID")
    for item in items:
        text(item)
    need(len(set(items)) == len(items), "SCHEMA_INVALID")
    return set(items)


def _term(value):
    if isinstance(value, dict):
        money(value)
    elif type(value) is int:
        need(abs(value) <= binding.MAX_SAFE_INTEGER, "UNSAFE_JSON_INTEGER")
    elif type(value) is not bool:
        text(value)


def _named_term(key, value):
    _term(value)
    if key == "quantity":
        need(type(value) is int and value >= 0, "SCHEMA_INVALID")
    elif key in TIME_TERMS:
        _instant(value)


def _pointer(key):
    return "/target/requested_terms/" + key.replace("~", "~0").replace("/", "~1")


def _covers(scope: str, resource: str) -> bool:
    return (scope == resource or scope == "*" or
            (scope.endswith("/*") and "*" not in scope[:-1] and resource.startswith(scope[:-1])))


def validate_operation(operation: dict) -> None:
    exact(operation, {"preimage_profile", "operation_id", "action", "target", "constraints"})
    need(operation["preimage_profile"] == PREIMAGE_PROFILE
         and operation["action"] in (DISCLOSE, "commerce.order", "reservation.modify"), "SCHEMA_INVALID")
    text(operation["operation_id"])
    target, constraints = operation["target"], operation["constraints"]
    disclosure = operation["action"] == DISCLOSE
    exact(target, {"resource", "audience", "requested_fields" if disclosure else "requested_terms"})
    text(target["resource"])
    text(target["audience"])
    need("*" not in target["resource"], "SCHEMA_INVALID")
    if disclosure:
        _names(target["requested_fields"], minimum=1, maximum=64)
    else:
        terms = target["requested_terms"]
        need(type(terms) is dict and 1 <= len(terms) <= 32, "SCHEMA_INVALID")
        for key, value in terms.items():
            text(key)
            need(not al2.safe_attenuation_path_failures(_pointer(key)), "INVALID_TERM_NAME")
            _named_term(key, value)
    exact(constraints, {"tool_allowlist"}, ENVELOPE | {"approval"})
    _names(constraints["tool_allowlist"], minimum=1)
    if "target_resource" in constraints:
        text(constraints["target_resource"])
        need(_covers(constraints["target_resource"], target["resource"]), "TARGET_OUTSIDE_SCOPE")
    if "expires_at" in constraints:
        _instant(constraints["expires_at"])
    if "approval" in constraints:
        approval = constraints["approval"]
        exact(approval, {"mode"}, {"policy_ref"})
        for value in approval.values():
            text(value)
    if "max_amount" in constraints:
        money(constraints["max_amount"])
        terms = target.get("requested_terms", {})
        need("amount" not in terms or type(terms["amount"]) is dict, "SCHEMA_INVALID")


def _money_terms(operation):
    terms = operation["target"].get("requested_terms", {})
    return {key: value for key, value in terms.items() if isinstance(value, dict)}


def _totals(values):
    totals = {}
    for price in values:
        currency = price["currency"]
        totals[currency] = al2.add_decimal_amounts_exact(totals.get(currency, Decimal(0)), amount(price["value"]))
    return totals


def _within_cap(operation):
    cap = operation["constraints"].get("max_amount")
    if cap is None:
        return True
    totals = _totals(_money_terms(operation).values())
    return all(currency == cap["currency"] and total <= amount(cap["value"])
               for currency, total in totals.items())


def _validate_inputs(request, original):
    validate_operation(original)
    binding.validate_admission(request, original)
    # A true boolean must never stand in for the integer 1 in a term.
    need(same(request["target"], original["target"]), "ADMISSION_REQUEST_MISMATCH")
    need(not al2.evaluate_evidence_vocabulary_checks(request, None), "SCHEMA_INVALID")
    expiry = original["constraints"].get("expires_at", request["expires_at"])
    need(_instant(request["issued_at"]) <= _instant(expiry) <= _instant(request["expires_at"]),
         "INVALID_REQUEST_WINDOW")


def action_binding(operation):
    return {"type": "profile_defined_digest", "preimage_profile": PREIMAGE_PROFILE,
            "canonicalization": CANONICALIZATION, "digest": digest(encode(operation))}


def _effective_constraints(operation, kind):
    result = dict(operation["constraints"])
    if kind in (PARTIAL, HOLD):
        target = operation["target"]
        if "requested_fields" in target:
            result["admitted_fields"] = target["requested_fields"]
        else:
            result["admitted_terms"] = target["requested_terms"]
    return result


def _smaller_money(old, new):
    money(new)
    return new["currency"] == old["currency"] and amount(new["value"]) < amount(old["value"])


def _narrow_constraint(constraints, key, old, new):
    need(key in ENVELOPE and key in constraints, "CONSTRAINT_NOT_NARROWED")
    current = constraints[key]
    need(same(current, old), "ATTENUATION_FROM_MISMATCH")
    if key == "max_amount":
        smaller = _smaller_money(current, new)
    elif key == "tool_allowlist":
        smaller = _names(new, minimum=1) < set(current)
    elif key == "target_resource":
        text(new)
        smaller = current != new and _covers(current, new)
    else:
        smaller = _instant(new) < _instant(current)
    need(smaller, "CONSTRAINT_NOT_NARROWED")
    constraints[key] = deepcopy(new)


def _replace_term(key, old, new):
    _term(new)
    need(type(old) is type(new) and not same(old, new), "CONSTRAINT_NOT_NARROWED")
    if type(old) is int:
        need(0 <= new < old, "CONSTRAINT_NOT_NARROWED")
    elif type(old) is dict:
        need(_smaller_money(old, new), "CONSTRAINT_NOT_NARROWED")
    elif key in TIME_TERMS:
        need(_instant(new) < _instant(old), "CONSTRAINT_NOT_NARROWED")


def _apply_changes(original, changes, fresh):
    """Replay a closed set of edits. A hold takes precedence over any omissions."""
    need(type(changes) is list and 1 <= len(changes) <= 68, "CONSTRAINT_NOT_NARROWED")
    result = deepcopy(original)
    target, constraints = result["target"], result["constraints"]
    seen = set()
    kind = NARROW
    for change in changes:
        exact(change, {"path", "op", "from", "reason_code"}, {"to", "reason_visibility", "reason_withheld"})
        path, op, old = change["path"], change["op"], change["from"]
        need(not al2.safe_attenuation_path_failures(path), "UNSUPPORTED_TRANSFORMATION")
        need(op in ("replace", "remove") and ("to" in change) == (op == "replace"),
             "CONSTRAINT_NOT_NARROWED")
        new = change.get("to")
        _check_reason(change["reason_code"])
        visibility = change.get("reason_visibility", "disclosed")
        need(visibility in ("disclosed", "withheld", "opaque")
             and change.get("reason_withheld", False) is (visibility != "disclosed"), "SCHEMA_INVALID")
        slot = path.removesuffix("/value") if path == "/constraints/max_amount/value" else path
        need(slot not in seen, "CONSTRAINT_NOT_NARROWED")
        seen.add(slot)
        if path.startswith("/constraints/") and op == "replace":
            key = slot.removeprefix("/constraints/")
            if path != slot:
                need("max_amount" in constraints, "CONSTRAINT_NOT_NARROWED")
                currency = constraints["max_amount"]["currency"]
                old, new = ({"currency": currency, "value": value} for value in (old, new))
            _narrow_constraint(constraints, key, old, new)
        elif path == "/target/requested_fields" and op == "replace":
            need(same(target.get("requested_fields"), old) and type(old) is list, "ATTENUATION_FROM_MISMATCH")
            need(_names(new, minimum=1, maximum=64) < set(old), "CONSTRAINT_NOT_NARROWED")
            # A subsequent indexed removal must leave the receipt's "to" intact.
            target["requested_fields"] = list(new)
            kind = PARTIAL
        elif path.startswith("/target/requested_fields/") and op == "remove":
            fields = target.get("requested_fields", [])
            index = path.removeprefix("/target/requested_fields/")
            need(index in map(str, range(len(fields))) and fields[int(index)] == old,
                 "ATTENUATION_FROM_MISMATCH")
            fields.pop(int(index))
            kind = PARTIAL
        elif path.startswith("/target/requested_terms/") and path.count("/") == 3:
            terms = target.get("requested_terms", {})
            key = al2.decode_json_pointer_segment(path.split("/")[-1])
            need(key in terms and same(terms[key], old), "ATTENUATION_FROM_MISMATCH")
            if op == "remove":
                del terms[key]
                kind = PARTIAL
            else:
                _replace_term(key, old, new)
                terms[key] = deepcopy(new)
                fresh = True
        else:
            raise Invalid("UNSUPPORTED_TRANSFORMATION")
    validate_operation(result)
    return result, HOLD if fresh else kind


def _policy_changes(original, policy):
    target = original["target"]
    fields = "requested_fields" in target
    scope = "allowed_fields" if fields else "supported_terms"
    exact(policy, {"policy_id", "policy_version", "policy_ref", scope},
          {"constraints", "withheld", "opaque", "require_new_permit", "term_replacements"})
    for key in ("policy_id", "policy_version", "policy_ref"):
        text(policy[key])
    permitted = _names(policy[scope])
    withheld, opaque = (_names(policy.get(k, [])) for k in ("withheld", "opaque"))
    need(not (withheld & opaque), "SCHEMA_INVALID")
    replacements = policy.get("term_replacements", {})
    need(type(replacements) is dict and replacements.keys() <= permitted
         and not (fields and replacements), "INVALID_REPLACEMENT")
    requested = target["requested_fields" if fields else "requested_terms"]
    for key, value in replacements.items():
        if key not in requested:
            _named_term(key, value)
    overrides = policy.get("constraints", {})
    exact(overrides, set(), ENVELOPE)
    need(type(policy.get("require_new_permit", False)) is bool, "SCHEMA_INVALID")
    changes = []
    for key, new in sorted(overrides.items()):
        need(key in original["constraints"], "CONSTRAINT_NOT_NARROWED")
        old = original["constraints"][key]
        if not same(old, new):
            changes.append({"op": "replace", "path": "/constraints/" + key, "from": old,
                            "to": new, "reason_code": "POLICY_" + key.upper() + "_NARROWED"})

    # Replay the envelope even when no item survives. An empty target is never an operation.
    if not permitted.intersection(requested):
        return changes, False

    def omit(key, path, value):
        change = {"op": "remove", "path": path, "from": value,
                  "reason_code": "FIELD_NOT_DISCLOSABLE" if fields else "TERM_NOT_APPLIED"}
        if key in withheld or key in opaque:
            change.update(reason_visibility="withheld" if key in withheld else "opaque",
                          reason_withheld=True, reason_code="REASON_BASIS_WITHHELD")
        changes.append(change)

    if fields:
        for index in reversed(range(len(requested))):
            if requested[index] not in permitted:
                omit(requested[index], f"/target/requested_fields/{index}", requested[index])
    else:
        for key, value in sorted(requested.items()):
            if key not in permitted:
                omit(key, _pointer(key), value)
            elif key in replacements:
                changes.append({"op": "replace", "path": _pointer(key), "from": value,
                                "to": replacements[key], "reason_code": "TERM_REVISION_PROPOSED"})
    return changes, True


def _requires_permit(original):
    return original["constraints"].get("approval", {}).get("mode") in FRESH


def issue_admission(admission_request_bytes: bytes, original_bytes: bytes, *, receiver_policy: dict,
                    issued_at: str, receipt_id: str, verifier_id: str) -> tuple[bytes, bytes | None]:
    """Apply an explicit receiver policy and return the receipt and optional candidate bytes."""
    request, original = decode(admission_request_bytes), decode(original_bytes)
    _validate_inputs(request, original)
    policy = decode(encode(receiver_policy))
    changes, has_scope = _policy_changes(original, policy)
    fresh = policy.get("require_new_permit", False) or _requires_permit(original)
    candidate, kind = _apply_changes(original, changes, fresh) if changes else (original, ALLOW)
    if "expires_at" in policy.get("constraints", {}):
        need(_instant(issued_at) <= _instant(candidate["constraints"]["expires_at"]), "INVALID_RECEIPT_WINDOW")
    if not has_scope or (fresh and not changes) or not _within_cap(original) or not _within_cap(candidate):
        effective, kind, outcome, codes = None, DENY, "deny", ["POLICY_DENIED"]
    elif changes:
        effective = candidate
        outcome = "attenuate"
        codes = list(dict.fromkeys(c["reason_code"] for c in changes))
    else:
        effective, outcome, codes = original, "allow", ["POLICY_MATCH"]
    for code in codes:
        _check_reason(code)
    expiry = request["expires_at"]
    if effective:
        expiry = effective["constraints"].get("expires_at", expiry)
    need(_instant(request["issued_at"]) <= _instant(issued_at) <= _instant(expiry),
         "INVALID_RECEIPT_WINDOW")
    text(receipt_id)
    text(verifier_id)
    control = {"contract": CONTRACT, "preimage_profile": PREIMAGE_PROFILE,
               "canonicalization": CANONICALIZATION, "control_kind": kind,
               "admission_request_ref": reference(admission_request_bytes),
               "original_ref": reference(original_bytes)}
    summary = {k: request[k] for k in ("request_id", "transaction_id", "action", "input_hash", "constraints")}
    receipt = {
        "version": request["version"], "profile": request["profile"], "receipt_type": "admission",
        "receipt_id": receipt_id, "issued_at": issued_at, "expires_at": expiry,
        "verifier": {"id": verifier_id}, "request": summary,
        "subject": {k: request[k] for k in ("principal", "actor", "runtime")},
        "policy": {k: policy[k] for k in ("policy_id", "policy_version", "policy_ref")},
        "evidence": [{**ref, "verification": {"result": "unknown", "checked_at": issued_at,
                                              "method": "reference-match-only"}}
                     for ref in request["evidence_refs"]],
        "decision": {"outcome": outcome, "reason_codes": codes}, "attenuation_control": control,
        "proof": {"format": "none"},
    }
    effective_bytes = None
    if effective is not None:
        effective_bytes = original_bytes if kind == ALLOW else encode(effective)
        control["effective_ref"] = reference(effective_bytes)
        summary["action_binding"] = action_binding(effective)
    if outcome == "attenuate":
        receipt["attenuation"] = {
            "mode": MODES[kind], "original_request_hash": object_hash(original),
            "effective_request_hash": object_hash(effective), "changes": changes,
            "effective_constraints": _effective_constraints(effective, kind),
            "require_new_permit": kind == HOLD,
        }
    return encode(receipt), effective_bytes


def _check_context(receipt, request):
    need(not al2.receipt_projection_failures(receipt, "receipt", admission=True), "SCHEMA_INVALID")
    outcome = binding._receipt_context(receipt, request)
    codes = receipt["decision"]["reason_codes"]
    need(not al2.reason_code_order_failures(codes, outcome, label="decision"), "SCHEMA_INVALID")
    for code in codes:
        _check_reason(code)
    summary = receipt["request"]
    for name in ("a2a_context_id", "a2a_task_id"):
        if name in summary:
            text(summary[name])
    for name in ("target", "audience"):
        if name in summary:
            need(same(summary[name], request[name]), "RECEIPT_REQUEST_MISMATCH")
    if "policy_snapshot" in receipt["policy"]:
        snapshot = receipt["policy"]["policy_snapshot"]
        need(type(snapshot) is dict and binding.core.is_digest_descriptor(snapshot.get("digest")),
             "SCHEMA_INVALID")
        text(snapshot.get("uri"))
        text(snapshot.get("media_type"))
    binding._receipt_evidence_references(receipt, request)
    need(not al2.evaluate_evidence_vocabulary_checks(request, receipt), "RECEIPT_EVIDENCE_MISMATCH")
    for item in receipt["evidence"]:
        verification = item.get("verification")
        need(type(verification) is dict and verification.get("result") in
             ("verified", "failed", "unknown", "stale", "unavailable"), "SCHEMA_INVALID")
        _instant(verification.get("checked_at"))
        text(verification.get("method"))
        for name in ("status_result", "failure_reason"):
            if name in verification:
                text(verification[name])
    return outcome


class _Admission(NamedTuple):
    receipt: dict
    request: dict
    original: dict
    kind: str
    effective: dict | None


def _admission(receipt, artifacts, expected):
    need(expected is not None, "EXPECTED_ADMISSION_REQUEST_NOT_SUPPLIED")
    binding.validate_reference(expected)
    need(type(receipt) is dict and isinstance(artifacts, Mapping), "SCHEMA_INVALID")
    control = receipt.get("attenuation_control")
    exact(control, {"contract", "canonicalization", "preimage_profile", "control_kind",
                    "admission_request_ref", "original_ref"}, {"effective_ref"})
    need(control["contract"] == CONTRACT and control["canonicalization"] == CANONICALIZATION
         and control["preimage_profile"] == PREIMAGE_PROFILE, "UNSUPPORTED_BINDING_PROFILE")
    need(same(control["admission_request_ref"], expected), "ADMISSION_REFERENCE_MISMATCH")
    # Mapping.__contains__ may itself consume a read. Fetch each URI once,
    # including when an allow points both operation refs at the same bytes.
    resolved = {}

    def resolve(ref):
        binding.validate_reference(ref)
        uri = ref["uri"]
        if uri not in resolved:
            raw = artifacts.get(uri, _MISSING)
            if raw is _MISSING:
                raise binding.Unavailable("ARTIFACT_NOT_SUPPLIED")
            resolved[uri] = binding.resolve(ref, {uri: raw})
        return resolved[uri]

    request = resolve(expected)
    original = resolve(control["original_ref"])
    _validate_inputs(request, original)
    outcome = _check_context(receipt, request)
    summary = receipt["request"]
    if outcome == "deny":
        need("effective_ref" not in control and "action_binding" not in summary, "DENIED_EFFECTIVE_REQUEST")
        need(control["control_kind"] == DENY, "CONTROL_KIND_MISMATCH")
        return _Admission(receipt, request, original, DENY, None)
    need("effective_ref" in control, "EFFECTIVE_REFERENCE_NOT_SUPPLIED")
    effective = resolve(control["effective_ref"])
    validate_operation(effective)
    if outcome == "allow":
        need(same(original, effective), "ALLOW_REQUEST_CHANGED")
        kind = ALLOW
    else:
        att = receipt["attenuation"]
        exact(att, {"original_request_hash", "effective_request_hash", "changes",
                    "effective_constraints", "require_new_permit", "mode"})
        rebuilt, kind = _apply_changes(original, att["changes"], att["require_new_permit"])
        need(same(rebuilt, effective), "EFFECTIVE_RECONSTRUCTION_MISMATCH")
        need(att["mode"] == MODES[kind] and att["require_new_permit"] is (kind == HOLD),
             "CONTROL_KIND_MISMATCH")
        need(att["original_request_hash"] == object_hash(original), "ORIGINAL_HASH_MISMATCH")
        need(att["effective_request_hash"] == object_hash(effective), "EFFECTIVE_HASH_MISMATCH")
        need(same(att["effective_constraints"], _effective_constraints(effective, kind)),
             "EFFECTIVE_CONSTRAINTS_MISMATCH")
    need(control["control_kind"] == kind, "CONTROL_KIND_MISMATCH")
    need(not _requires_permit(original) or kind == HOLD, "FRESH_PERMIT_REQUIRED")
    need(_within_cap(original) and _within_cap(effective), "PAYLOAD_EXCEEDS_CONSTRAINTS")
    need(same(summary.get("action_binding"), action_binding(effective)), "ACTION_BINDING_MISMATCH")
    expiry = effective["constraints"].get("expires_at", request["expires_at"])
    need(_instant(receipt["expires_at"]) <= _instant(expiry), "RECEIPT_WINDOW_EXCEEDS_REQUEST")
    return _Admission(receipt, request, original, kind, effective)


def _layer(status="not_checked", passed=None, reasons=(), **fields):
    return {"status": status, "pass": passed, "reason_codes": list(reasons), **fields}


def _option_numbers(value, depth=0):
    # Parsed JS options cannot distinguish 1.0 from 1. Neither a flag nor
    # a name accepts numbers. Keep the strict token rules for wire inputs.
    need(depth <= binding.MAX_DEPTH, "JSON_DEPTH_EXCEEDED")
    if type(value) is float:
        # A large JSON integer can already be infinite in a JS option.
        need(isfinite(value), "UNSAFE_JSON_INTEGER")
        need(value.is_integer(), "UNSUPPORTED_JSON_VALUE")
        value = int(value)
    if type(value) is int:
        need(abs(value) <= binding.MAX_SAFE_INTEGER, "UNSAFE_JSON_INTEGER")
    if type(value) is list:
        return [_option_numbers(item, depth + 1) for item in value]
    if type(value) is dict:
        need(all(isinstance(key, str) for key in value), "SCHEMA_INVALID")
        return {key: _option_numbers(value[key], depth + 1) for key in sorted(value)}
    return value


def _caller(kind, effective, policy, changes):
    policy = decode(encode(_option_numbers(policy)))
    flags = ("allow_envelope_narrowing", "accept_partial")
    exact(policy, set(), {*flags, "required_fields", "required_terms"})
    need(policy and all(type(policy.get(flag, False)) is bool for flag in flags), "INVALID_CALLER_POLICY")
    required_fields = _names(policy.get("required_fields", []), maximum=64)
    required_terms = _names(policy.get("required_terms", []), maximum=32)
    if kind == DENY:
        return _layer("blocked_by_denial", False, ["ADMISSION_DENIED"], caller_should_execute=False)
    if kind == HOLD:
        return _layer("hold_for_fresh_permit", False, ["FRESH_PERMIT_REQUIRED"], caller_should_execute=False)
    target = effective["target"]
    reasons = []
    if required_fields - set(target.get("requested_fields", [])):
        reasons.append("CALLER_REQUIRED_FIELD_OMITTED")
    if required_terms - set(target.get("requested_terms", {})):
        reasons.append("CALLER_REQUIRED_TERM_OMITTED")
    narrowed = any(c["path"].startswith("/constraints/") for c in changes)
    if narrowed and not policy.get("allow_envelope_narrowing"):
        reasons.append("CALLER_ENVELOPE_NARROWING_DISALLOWED")
    if kind == PARTIAL and not policy.get("accept_partial"):
        reasons.append("CALLER_PARTIAL_SCOPE_DISALLOWED")
    status = {ALLOW: "proceed", NARROW: "proceed_with_narrowed_envelope",
              PARTIAL: "accept_partial_and_proceed"}[kind]
    return _layer("decline_attenuation" if reasons else status, not reasons, reasons,
                  caller_should_execute=not reasons)


def _linked_result(receipt, post, effective):
    need(type(post) is dict and not al2.receipt_projection_failures(post, "post", admission=False),
         "POST_EXEC_SCHEMA_INVALID")
    link, execution, result = post["admission"], post["execution"], post["result"]
    need(link["receipt_id"] == receipt["receipt_id"], "POST_EXEC_ADMISSION_RECEIPT_ID_MISMATCH")
    need(link["decision"] == receipt["decision"]["outcome"], "POST_EXEC_ADMISSION_DECISION_MISMATCH")
    need(al2.digest_descriptors_match(link["digest"], digest(encode(receipt))),
         "POST_EXEC_ADMISSION_DIGEST_MISMATCH")
    need(execution["transaction_id"] == receipt["request"]["transaction_id"], "POST_EXEC_TRANSACTION_MISMATCH")
    need(execution["runtime"] == receipt["subject"]["runtime"], "POST_EXEC_RUNTIME_MISMATCH")
    need(execution["effective_request_hash"] == object_hash(effective),
         "POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH")
    if "action_binding" in execution:
        need(same(execution["action_binding"], action_binding(effective)), "POST_EXEC_ACTION_BINDING_MISMATCH")
    for key in ("a2a_context_id", "a2a_task_id"):
        if key in execution:
            text(execution[key])
    need(al2.admission_time_window_valid(receipt, post)[0], "POST_EXEC_ADMISSION_EXPIRED")
    need("error" not in result or type(result["error"]) is dict, "POST_EXEC_SCHEMA_INVALID")
    violations = result.get("policy_violations")
    need(type(violations) is list and all(type(code) is str and re.fullmatch(r"[a-z][a-z0-9_]*", code)
                                          for code in violations), "POST_EXEC_SCHEMA_INVALID")
    need(not violations, "POST_EXEC_POLICY_VIOLATION")
    for effect in result["side_effects"]:
        if "amount" in effect:
            money(effect["amount"])
    need(al2.linkage_constraint_input_error(receipt, post) is None, "POST_EXEC_SCHEMA_INVALID")
    # AL2 aggregates every amount in one currency using context-independent Decimal addition.
    need(not al2.post_execution_linkage_failures(receipt, post), EXCEEDED)
    return result


def _term_value(key, value, *, expected=None, completed=True):
    """Normalize only for effect comparison. The original bytes remain bound."""
    if value is None:
        return None
    try:
        if key == "quantity":
            need(type(value) is int and value >= 0, RAW)
        if key in TIME_TERMS:
            return _instant(value)
        if type(expected) in (int, Decimal):
            need(type(value) in (int, Decimal), RAW)
        elif expected is not None:
            need(type(value) is type(expected), RAW)
        if type(value) is Decimal:
            need(value.is_finite(), RAW)
            return value
        _term(value)
        if isinstance(value, dict):
            if not completed:
                need(value["currency"] == expected["currency"], RAW)
            return value["currency"], amount(value["value"])
        return value
    except Invalid as exc:
        raise Invalid(RAW) from exc


def _realized(key, change, term, completed, conditions):
    def checked(value):
        return _term_value(key, value, expected=term, completed=completed)

    need(type(change) is dict and "before" in change, RAW)
    before = change["before"]
    if set(change) == {"before", "after"}:
        after = change["after"]
    else:
        need(set(change) == {"before", "after_if_met", "after_if_unmet", "condition_id", "oracle"}, RAW)
        condition, oracle = change["condition_id"], change["oracle"]
        need(type(condition) is str and condition and type(oracle) is dict
             and set(oracle) == {"condition_id", "met"} and oracle["condition_id"] == condition
             and type(oracle["met"]) is bool, RAW)
        met = oracle["met"]
        need(conditions.setdefault(condition, met) is met, RAW)
        after = change["after_if_met" if met else "after_if_unmet"]
        checked(change["after_if_unmet" if met else "after_if_met"])
    need(before is None or after is None or type(before) is type(after), RAW)
    return checked(before), checked(after)


def _check_charges(prices, charges, outcome, seen):
    # Failure can leave charges, but cannot enlarge the admitted amount.
    if outcome in INCOMPLETE_OUTCOMES:
        limits = _totals(prices.values())
        need(all(value <= limits.get(currency, 0) for currency, value in charges.items()), EXCEEDED)
        return
    # Success covers every term. A partial report owes only the completed terms.
    expected = _totals(value for key, value in prices.items() if key in seen)
    need(all(charges.get(c, 0) == expected.get(c, 0) for c in charges.keys() | expected.keys()), UNFULFILLED)


def _effects(result, effective):
    target = effective["target"]
    outcome = result["outcome"]
    completed = outcome not in INCOMPLETE_OUTCOMES
    seen = set()
    effects = result["side_effects"]
    charges = _totals(row["amount"] for row in effects if "amount" in row)
    if "requested_fields" in target:
        if "max_amount" not in effective["constraints"]:
            need(not any(charges.values()), EXCEEDED)
        fields = set(target["requested_fields"])
        for effect in effects:
            need(effect.get("effect_type") == "field_disclosure" and "disclosed_fields" in effect
                 and effect.keys() <= {"effect_type", "disclosed_fields", "amount"}, RAW)
            seen.update(_names(effect["disclosed_fields"]))
            need(seen <= fields, "POST_EXEC_DISCLOSURE_EXCEEDS_ADMITTED_SCOPE")
        if outcome == "success":
            need(seen == fields, "POST_EXEC_ADMITTED_FIELDS_INCOMPLETE")
    else:
        terms = target["requested_terms"]
        prices = _money_terms(effective)
        if not prices:
            need(not any(charges.values()), EXCEEDED)
        conditions = {}
        for effect in effects:
            changes = effect.get("transitions")
            need(effect.get("effect_type") == "state_transition" and type(changes) is dict and changes
                 and effect.keys() <= {"effect_type", "transitions", "amount"}, RAW)
            for key, change in changes.items():
                need(key in terms and key not in seen, "POST_EXEC_UNADMITTED_OR_DUPLICATE_TERM")
                before, after = _realized(key, change, terms[key], completed, conditions)
                if completed:
                    need(after is not None, UNFULFILLED)
                    need(after == _term_value(key, terms[key]) and before != after, UNFULFILLED)
                seen.add(key)
        if outcome == "success":
            need(seen == terms.keys(), UNFULFILLED)
        if prices:
            _check_charges(prices, charges, outcome, seen)
    return sorted(seen) if completed else []


def _execution(receipt, effective, gate, caller, post_bytes):
    reasons = []
    if not gate:
        reasons.append("POST_EXEC_ADMISSION_NOT_EXECUTABLE")
    if caller["caller_should_execute"] is False:
        reasons.append("POST_EXEC_CALLER_ACCEPTANCE_VIOLATED")
    if reasons:
        return _layer("checked", False, reasons, verified_effects=[])
    try:
        post = decode(post_bytes)
        result = _linked_result(receipt, post, effective)
        verified = _effects(result, effective)
        return _layer("checked", True, verified_effects=verified, outcome=result["outcome"])
    except Invalid as exc:
        # The byte reader rejects unsupported numbers before transition validation.
        reason = RAW if exc.cause in ("UNSUPPORTED_JSON_NUMBER", "UNSAFE_JSON_INTEGER") else exc.cause
        return _layer("checked", False, [reason], verified_effects=[])


def _purpose(requirements, effective, execution):
    requirements = decode(encode(_option_numbers(requirements)))
    exact(requirements, set(), {"needed_fields", "needed_terms"})
    fields = _names(requirements.get("needed_fields", []), maximum=64)
    terms = _names(requirements.get("needed_terms", []), maximum=32)
    need(fields or terms, "INVALID_PURPOSE_REQUIREMENTS")
    verified = set() if execution.get("outcome") in INCOMPLETE_OUTCOMES else set(execution["verified_effects"])
    if effective and effective["action"] == DISCLOSE:
        fields -= verified
    else:
        terms -= verified
    missing = sorted(fields | terms)
    if execution["status"] == "not_checked":
        status = "not_executed"
    elif missing:
        status = "unmet_despite_valid_execution"
    else:
        status = "satisfied"
    return _layer("checked", status == "satisfied", purpose_status=status, missing_for_purpose=missing)


def assess_attenuation_control(receipt_bytes: bytes, artifacts: Mapping[str, bytes], *,
                               expected_admission_request_ref: dict | None = None,
                               caller_policy: dict | None = None,
                               post_execution_receipt: bytes | None = None,
                               purpose_requirements: dict | None = None) -> dict:
    """Assess an independently selected request. No network access or dispatch."""
    report, _ = _assess(receipt_bytes, artifacts, expected_admission_request_ref=expected_admission_request_ref,
                        caller_policy=caller_policy, post_execution_receipt=post_execution_receipt,
                        purpose_requirements=purpose_requirements)
    return report


def _assess(receipt_bytes, artifacts, *, expected_admission_request_ref, caller_policy=None,
            post_execution_receipt=None, purpose_requirements=None):
    """Retain the validated inputs privately for subsequent permit checks."""
    summary = {"human_summary_authoritative": False, "outcome": None, "control_kind": None,
               "admitted_items": [], "narrowed_or_omitted": [], "gate_status": "not_checked",
               "verified_effects": []}
    report = {
        "contract": ASSESSMENT,
        "caller_acceptance_layer": _layer(caller_should_execute=None),
        "execution_effect_layer": _layer(verified_effects=[]),
        "purpose_layer": _layer(purpose_status="not_checked", missing_for_purpose=[]),
        "deterministic_summary": summary,
    }
    try:
        receipt = decode(receipt_bytes)
        checked = _admission(receipt, artifacts, expected_admission_request_ref)
    except Invalid as exc:
        report["admission_layer"] = _layer("checked", False, [exc.cause], verifier_gate_open=False,
                                           outcome=None, control_kind=None)
        return report, None

    kind, effective = checked.kind, checked.effective
    gate = al2.actual_should_execute(receipt)
    outcome = receipt["decision"]["outcome"]
    changes = receipt.get("attenuation", {}).get("changes", [])
    report["admission_layer"] = _layer("checked", True, verifier_gate_open=gate,
                                       outcome=outcome, control_kind=kind)
    if caller_policy is not None:
        try:
            report["caller_acceptance_layer"] = _caller(kind, effective, caller_policy, changes)
        except Invalid as exc:
            report["caller_acceptance_layer"] = _layer("invalid_policy", False, [exc.cause],
                                                        caller_should_execute=False)
    if post_execution_receipt is not None:
        report["execution_effect_layer"] = _execution(receipt, effective, gate, report["caller_acceptance_layer"],
                                                       post_execution_receipt)
    execution = report["execution_effect_layer"]
    if execution["pass"] is False:
        report["purpose_layer"] = _layer(reasons=["EXECUTION_UNVERIFIED"], purpose_status="not_checked",
                                         missing_for_purpose=[])
    elif purpose_requirements is not None:
        try:
            report["purpose_layer"] = _purpose(purpose_requirements, effective, execution)
        except Invalid as exc:
            report["purpose_layer"] = _layer("invalid_requirements", False, [exc.cause],
                                             purpose_status="not_checked", missing_for_purpose=[])
    target = effective["target"] if effective else {}
    summary.update(outcome=outcome, control_kind=kind, gate_status="open" if gate else "closed",
                   admitted_items=sorted(target.get("requested_fields", target.get("requested_terms", {}))),
                   narrowed_or_omitted=[{"path": c["path"], "reason_code": c["reason_code"],
                                         "reason_visibility": c.get("reason_visibility", "disclosed")}
                                        for c in changes],
                   verified_effects=list(execution["verified_effects"]))
    return report, checked

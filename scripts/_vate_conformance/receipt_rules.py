"""Receipt shape, identity, attenuation, linkage and side-effect rules."""

from __future__ import annotations

import re
from decimal import Decimal
from typing import Any, Iterator

from .json_codec import (
    add_decimal_amounts_exact, decimal_amount_failures, digest_descriptor,
    digest_descriptor_failures, digest_descriptors_match, get_path, is_profile_hash,
    profile_hash_failures, try_parse_time,
)
from .contracts import (
    ALLOWED_PROTOCOL_HINTS_BY_TYPE, ATTENUATION_MODES, CANONICAL_EVIDENCE_TYPES,
    CANONICAL_POLICY_VIOLATION_TOKENS, CANONICAL_PROTOCOL_HINTS, LINKAGE_REASON_CODES_BY_KIND,
    POLICY_VIOLATION_REASON_CODES, PROFILE, TERMINAL_REASON_CODES, is_string_enum,
)

__all__ = (
    "actual_decision", "actual_reason_codes", "primary_reason_code", "decode_json_pointer_segment",
    "safe_attenuation_path_failures", "attenuation_validation_failures",
    "iter_attenuation_validation_failures", "attenuation_failure_reason", "expected_should_execute",
    "admission_decision_error", "admission_execution_blocker", "actual_should_execute",
    "append_unique", "linkage_hash_paths", "linkage_relation", "LINKAGE_PATHS", "linkage_paths",
    "linkage_check_contract_failures", "post_execution_policy_violation_token_failures",
    "admitted_effective_request_hash", "admitted_effective_constraints",
    "post_execution_linkage_failures", "post_execution_side_effect_failures",
    "iter_post_execution_side_effect_failures", "admission_executable_for_post_execution",
    "linkage_constraint_input_error", "admission_window_observation", "admission_time_window_valid",
    "expected_linkage_violation", "expected_outcome", "observed_outcome",
    "evaluate_evidence_vocabulary_checks", "iter_evaluate_evidence_vocabulary_checks",
    "validate_evidence_vocab_object", "admission_receipt_semantic_projection",
    "post_execution_receipt_semantic_projection", "non_empty_string_field_failures",
    "generated_proof_shape_failures", "generated_decision_shape_failures",
    "iter_generated_decision_shape_failures", "generated_admission_receipt_shape_failures",
    "iter_generated_admission_receipt_shape_failures",
    "generated_post_execution_receipt_shape_failures", "generated_receipt_identity_failures",
    "admission_link_relation_state", "generated_link_relation_failures",
    "receipt_projection_failures", "admission_expectation_failures",
)


def actual_decision(admission_receipt: dict[str, Any] | None) -> str:
    if admission_receipt is None:
        return "missing"
    decision = admission_receipt.get("decision")
    if not isinstance(decision, dict):
        return "missing"
    outcome = decision.get("outcome")
    return outcome if isinstance(outcome, str) else "missing"


def actual_reason_codes(admission_receipt: dict[str, Any] | None) -> list[str]:
    if admission_receipt is None:
        return []
    decision = admission_receipt.get("decision")
    if not isinstance(decision, dict):
        return []
    codes = decision.get("reason_codes")
    if not isinstance(codes, list):
        return []
    return [code for code in codes if isinstance(code, str)]


def primary_reason_code(reason_codes: list[str]) -> str | None:
    for code in reason_codes:
        if not isinstance(code, str):
            continue
        if code not in TERMINAL_REASON_CODES:
            return code
    return None


def decode_json_pointer_segment(segment: str) -> str | None:
    decoded = ""
    index = 0
    while index < len(segment):
        char = segment[index]
        if char != "~":
            decoded += char
            index += 1
            continue
        if index + 1 >= len(segment):
            return None
        escape = segment[index + 1]
        if escape == "0":
            decoded += "~"
        elif escape == "1":
            decoded += "/"
        else:
            return None
        index += 2
    return decoded


def safe_attenuation_path_failures(path: Any) -> list[str]:
    if not isinstance(path, str) or not path:
        return ["change path must be a non-empty JSON Pointer string"]
    if any(ord(char) < 32 for char in path):
        return ["change path must not contain control characters"]
    if not path.startswith("/"):
        return ["change path must start with '/'"]

    decoded_segments: list[str] = []
    for raw_segment in path.split("/")[1:]:
        if raw_segment == "":
            return ["change path must not contain empty segments"]
        decoded = decode_json_pointer_segment(raw_segment)
        if decoded is None:
            return ["change path contains an invalid JSON Pointer escape"]
        if decoded in {".", "..", "__proto__", "prototype", "constructor"}:
            return [f"change path contains unsafe segment {decoded!r}"]
        decoded_segments.append(decoded)

    allowed_roots = {"approval", "constraints", "runtime", "target", "tools"}
    if not decoded_segments or decoded_segments[0] not in allowed_roots:
        return ["change path is outside the AL2 attenuation boundary"]
    return []


def attenuation_validation_failures(attenuation: Any, *, decision_reason_codes: list[str] | None=None) -> list[str]:
    """Preserve the existing list API; bounded readers use the iterator."""
    return list(iter_attenuation_validation_failures(attenuation, decision_reason_codes=decision_reason_codes))


def iter_attenuation_validation_failures(
    attenuation: Any,
    *,
    decision_reason_codes: list[str] | None = None,
) -> Iterator[str]:
    if not isinstance(attenuation, dict):
        yield from ["attenuation must be an object"]
        return

    mode = attenuation.get("mode")
    if mode not in ATTENUATION_MODES:
        yield ("mode must be a supported attenuation mode")

    original_hash = attenuation.get("original_request_hash")
    effective_hash = attenuation.get("effective_request_hash")
    yield from (profile_hash_failures(original_hash, label="original_request_hash"))
    yield from (profile_hash_failures(effective_hash, label="effective_request_hash"))
    if is_profile_hash(original_hash) and original_hash == effective_hash:
        yield ("effective_request_hash must differ from original_request_hash")

    require_new_permit = attenuation.get("require_new_permit")
    if not isinstance(require_new_permit, bool):
        yield ("require_new_permit must be a boolean")
    if mode == "require_new_permit" and require_new_permit is not True:
        yield ("mode require_new_permit requires require_new_permit true")

    changes = attenuation.get("changes")
    if not isinstance(changes, list) or not changes:
        yield ("changes must be a non-empty array")
    else:
        for index, change in enumerate(changes):
            if not isinstance(change, dict):
                yield (f"changes[{index}] must be an object")
                continue
            operation = change.get("op")
            if not isinstance(operation, str) or operation not in {"add", "remove", "replace"}:
                yield (f"changes[{index}].op must be add, remove, or replace")
            for failure in safe_attenuation_path_failures(change.get("path")):
                yield (f"changes[{index}].path: {failure}")
            reason_code = change.get("reason_code")
            if not isinstance(reason_code, str) or not reason_code:
                yield (f"changes[{index}].reason_code must be a non-empty string")
            elif decision_reason_codes is not None and reason_code not in decision_reason_codes:
                yield (f"changes[{index}].reason_code must appear in decision.reason_codes")

    effective_constraints = attenuation.get("effective_constraints")
    if not isinstance(effective_constraints, dict) or not effective_constraints:
        yield ("effective_constraints must be a non-empty object")
    else:
        if "max_amount_usd" in effective_constraints:
            yield ("effective_constraints.max_amount_usd is a legacy input alias; use max_amount")
        if "resource" in effective_constraints:
            yield ("effective_constraints.resource is a legacy input alias; use target_resource")

        max_amount = effective_constraints.get("max_amount")
        if "max_amount" in effective_constraints:
            if not isinstance(max_amount, dict):
                yield ("effective_constraints.max_amount must be an object")
            else:
                currency = max_amount.get("currency")
                if (
                    not isinstance(currency, str)
                    or len(currency) != 3
                    or not all("A" <= char <= "Z" for char in currency)
                ):
                    yield ("effective_constraints.max_amount.currency must be a 3-letter uppercase code")
                yield from (
                    decimal_amount_failures(
                        max_amount.get("value"),
                        label="effective_constraints.max_amount.value",
                    )
                )

        tool_allowlist = effective_constraints.get("tool_allowlist")
        if "tool_allowlist" in effective_constraints and (
            not isinstance(tool_allowlist, list)
            or not all(isinstance(tool, str) and tool for tool in tool_allowlist)
        ):
            yield ("effective_constraints.tool_allowlist must be an array of non-empty strings")

        target_resource = effective_constraints.get("target_resource")
        if "target_resource" in effective_constraints and (not isinstance(target_resource, str) or not target_resource):
            yield ("effective_constraints.target_resource must be a non-empty string")

        approval = effective_constraints.get("approval")
        if "approval" in effective_constraints:
            if not isinstance(approval, dict):
                yield ("effective_constraints.approval must be an object")
            else:
                approval_mode = approval.get("mode")
                if not isinstance(approval_mode, str) or not approval_mode:
                    yield ("effective_constraints.approval.mode must be a non-empty string")
                policy_ref = approval.get("policy_ref")
                if "policy_ref" in approval and (not isinstance(policy_ref, str) or not policy_ref):
                    yield ("effective_constraints.approval.policy_ref must be a non-empty string")

        expires_at = effective_constraints.get("expires_at")
        if "expires_at" in effective_constraints and try_parse_time(expires_at) is None:
            yield ("effective_constraints.expires_at must be an RFC3339 timestamp")

    return


def attenuation_failure_reason(failures: list[str]) -> str | None:
    if not failures:
        return None
    return "SCHEMA_INVALID"


def expected_should_execute(case: dict[str, Any]) -> bool:
    return bool(case.get("expected", {}).get("should_execute", False))


def admission_decision_error(admission_receipt: dict[str, Any] | None) -> str | None:
    """Separate unreadable decision inputs from a deliberate refusal."""
    if admission_receipt is None:
        return "admission receipt missing"
    outcome = actual_decision(admission_receipt)
    if outcome in ("allow", "deny"):
        if "attenuation" in admission_receipt:
            return "only attenuate may contain attenuation"
        return None
    if outcome != "attenuate":
        return "decision.outcome must be allow, deny or attenuate"
    attenuation = admission_receipt.get("attenuation")
    if not isinstance(attenuation, dict):
        return "attenuate requires an attenuation object"
    mode = attenuation.get("mode")
    if mode not in ATTENUATION_MODES:
        return "mode must be a supported attenuation mode"
    required = attenuation.get("require_new_permit")
    if not isinstance(required, bool):
        return "require_new_permit must be a boolean"
    return None


def admission_execution_blocker(admission_receipt: dict[str, Any] | None) -> str | None:
    """Explain a closed decision gate independently of other receipt checks."""
    error = admission_decision_error(admission_receipt)
    if error or admission_receipt is None:
        return error
    if actual_decision(admission_receipt) == "deny":
        return "admission decision must be allow or attenuate for post-execution linkage"
    attenuation = admission_receipt.get("attenuation", {})
    if attenuation.get("require_new_permit") or attenuation.get("mode") == "require_new_permit":
        return "post-execution receipt must not link to an admission requiring a new permit"
    return None


def actual_should_execute(admission_receipt: dict[str, Any] | None) -> bool:
    return admission_execution_blocker(admission_receipt) is None


def append_unique(items: list[str], item: str) -> None:
    if item not in items:
        items.append(item)


def linkage_hash_paths(admission: dict[str, Any]) -> tuple[str, str]:
    source = ("attenuation.effective_request_hash" if actual_decision(admission) == "attenuate"
              else "request.input_hash")
    return source, "execution.effective_request_hash"


def linkage_relation(
    kind: str, admission: dict[str, Any], post: dict[str, Any],
) -> tuple[bool, str | None]:
    """Return violation and, separately, why a comparison could not be made."""
    if kind == "admission_digest":
        block = post.get("admission")
        if not isinstance(block, dict) or "digest" not in block:
            return True, "admission.digest missing"
        digest = block["digest"]
        errors = digest_descriptor_failures(digest, "admission.digest")
        if errors:
            return True, ", ".join(errors)
        return not digest_descriptors_match(digest, digest_descriptor(admission)), None

    if kind == "effective_request_hash" and actual_decision(admission) not in ("allow", "attenuate"):
        return True, "no effective request hash for this admission decision"
    left, right = linkage_paths(kind, admission)
    values = []
    for receipt, path in ((admission, left), (post, right)):
        try:
            value = get_path(receipt, path)
        except (KeyError, TypeError, IndexError):
            return True, f"{path} missing"
        if kind == "effective_request_hash":
            if not is_profile_hash(value):
                return True, f"{path} invalid SHA-256 profile hash"
        elif not isinstance(value, str) or not value:
            return True, f"{path} expected a non-empty string"
        elif kind == "admission_decision":
            allowed = ("allow", "attenuate", "deny") if path == left else ("allow", "attenuate")
            if value not in allowed:
                return True, f"{path} invalid admission decision"
        values.append(value)
    return values[0] != values[1], None


LINKAGE_PATHS = {
    "transaction_id": ("request.transaction_id", "execution.transaction_id"),
    "runtime": ("subject.runtime", "execution.runtime"),
    "admission_receipt_id": ("receipt_id", "admission.receipt_id"),
    "admission_decision": ("decision.outcome", "admission.decision"),
}


def linkage_paths(kind: str, admission: dict[str, Any]) -> tuple[str, str]:
    return linkage_hash_paths(admission) if kind == "effective_request_hash" else LINKAGE_PATHS[kind]


def linkage_check_contract_failures(index: int, check: Any) -> list[str]:
    if not isinstance(check, dict):
        return [f"linkage[{index}]: expected object"]

    failures: list[str] = []
    kind = check.get("kind")
    if not isinstance(kind, str):
        return [f"linkage[{index}]: kind must be a string enum"]
    if kind in {"transaction_id", "runtime", "effective_request_hash", "path_match"}:
        required = ("admission_path", "post_execution_path", "expect_match")
    elif kind in {"admission_receipt_id", "admission_decision"}:
        required = ("expect_match",)
    elif kind == "admission_digest":
        required = ("post_execution_path", "expect_match")
    elif kind in {"admission_executable", "admission_time_window", "effective_constraints"}:
        required = ("expect_valid",)
    elif kind == "policy_violation":
        required = ("value", "expect_present")
    else:
        return [f"linkage[{index}] {kind!r}: unsupported linkage check kind"]

    for field in required:
        if field not in check:
            failures.append(f"linkage[{index}] {kind}: missing required field {field}")

    for field in ("admission_path", "post_execution_path", "value"):
        if field in required and field in check and (not isinstance(check.get(field), str) or not check.get(field)):
            failures.append(f"linkage[{index}] {kind}: {field} must be a non-empty string")

    for field in ("expect_match", "expect_valid", "expect_present"):
        if field in required and field in check and not isinstance(check.get(field), bool):
            failures.append(f"linkage[{index}] {kind}: {field} must be boolean")

    expected_reason_code = LINKAGE_REASON_CODES_BY_KIND.get(kind)
    if kind == "policy_violation":
        value = check.get("value")
        expected_reason_code = (
            POLICY_VIOLATION_REASON_CODES.get(value)
            if isinstance(value, str)
            else None
        )
        if expected_reason_code is None:
            failures.append(f"linkage[{index}] policy_violation: unknown policy violation token {value!r}")

    actual_reason_code = check.get("reason_code")
    if expected_reason_code is not None and actual_reason_code != expected_reason_code:
        failures.append(
            f"linkage[{index}] {kind}: expected reason_code {expected_reason_code} actual {actual_reason_code}"
        )
    return failures


def post_execution_policy_violation_token_failures(post_execution: dict[str, Any] | None) -> list[str]:
    if post_execution is None:
        return []
    result = post_execution.get("result")
    if not isinstance(result, dict):
        return ["post_execution.result: expected object"]
    violations = result.get("policy_violations")
    if not isinstance(violations, list):
        return ["post_execution.result.policy_violations: expected array"]
    failures: list[str] = []
    for index, token in enumerate(violations):
        if not isinstance(token, str) or token not in CANONICAL_POLICY_VIOLATION_TOKENS:
            failures.append(f"post_execution.result.policy_violations[{index}]: unknown token {token!r}")
    return failures


def admitted_effective_request_hash(admission_receipt: dict[str, Any]) -> Any:
    if actual_decision(admission_receipt) == "attenuate":
        attenuation = admission_receipt.get("attenuation")
        return attenuation.get("effective_request_hash") if isinstance(attenuation, dict) else None
    request = admission_receipt.get("request")
    return request.get("input_hash") if isinstance(request, dict) else None


def admitted_effective_constraints(admission_receipt: dict[str, Any]) -> dict[str, Any]:
    """Select the same decision-specific basis as the core; never fall back."""
    if not isinstance(admission_receipt, dict):
        raise ValueError("admission receipt must be an object")
    decision = admission_receipt.get("decision")
    request = admission_receipt.get("request")
    if not isinstance(decision, dict) or not isinstance(request, dict):
        raise ValueError("admission decision and request must be objects")
    if "constraints" in request and not isinstance(request["constraints"], dict):
        raise ValueError("request constraints must be an object when present")
    outcome = decision.get("outcome")
    if outcome == "attenuate":
        attenuation = admission_receipt.get("attenuation")
        if not isinstance(attenuation, dict):
            raise ValueError("attenuate requires an attenuation object")
        constraints = attenuation.get("effective_constraints")
        if not isinstance(constraints, dict) or not constraints:
            raise ValueError("attenuate requires nonempty effective constraints")
    elif outcome in ("allow", "deny"):
        if "attenuation" in admission_receipt:
            raise ValueError("only attenuate may contain attenuation")
        constraints = request.get("constraints", {})
    else:
        raise ValueError("unknown admission decision")
    return constraints


def post_execution_linkage_failures(
    admission_receipt: dict[str, Any] | None,
    post_execution_receipt: dict[str, Any] | None,
) -> list[str]:
    failures: list[str] = []
    if admission_receipt is None or post_execution_receipt is None:
        return ["admission or post-execution artifact missing"]

    admission_block = post_execution_receipt.get("admission", {})
    execution = post_execution_receipt.get("execution", {})
    if not isinstance(admission_block, dict) or not isinstance(execution, dict):
        return ["post-execution admission or execution block missing"]

    admission_decision = actual_decision(admission_receipt)
    if admission_decision == "deny":
        failures.append("post-execution receipt must not link to a denied admission")
    blocker = admission_execution_blocker(admission_receipt)
    if blocker is not None:
        failures.append(blocker)

    if admission_block.get("receipt_id") != admission_receipt.get("receipt_id"):
        failures.append("admission receipt_id mismatch")
    if admission_block.get("decision") != admission_decision:
        failures.append("admission decision mismatch")
    if not digest_descriptors_match(admission_block.get("digest"), digest_descriptor(admission_receipt)):
        failures.append("admission digest mismatch")

    raw_request = admission_receipt.get("request")
    raw_subject = admission_receipt.get("subject")
    request = raw_request if isinstance(raw_request, dict) else {}
    subject = raw_subject if isinstance(raw_subject, dict) else {}
    if execution.get("transaction_id") != request.get("transaction_id"):
        failures.append("transaction_id mismatch")
    if execution.get("runtime") != subject.get("runtime"):
        failures.append("runtime mismatch")
    expected_request_hash = admitted_effective_request_hash(admission_receipt)
    actual_request_hash = execution.get("effective_request_hash")
    if (
        not is_profile_hash(expected_request_hash)
        or not is_profile_hash(actual_request_hash)
        or actual_request_hash != expected_request_hash
    ):
        failures.append("effective_request_hash mismatch")

    started_at = try_parse_time(execution.get("started_at"))
    finished_at = try_parse_time(execution.get("finished_at"))
    admission_issued_at = try_parse_time(admission_receipt.get("issued_at"))
    admission_expires_at = try_parse_time(admission_receipt.get("expires_at"))
    if admission_issued_at is None or admission_expires_at is None:
        failures.append("admission timestamps must be valid")
    if started_at is None or finished_at is None:
        failures.append("execution timestamps must be valid")
    else:
        if finished_at < started_at:
            failures.append("execution finished before it started")
        if admission_issued_at is not None and started_at < admission_issued_at:
            failures.append("execution started before admission was issued")
        if admission_expires_at is not None and started_at > admission_expires_at:
            failures.append("execution started after admission expiry")
        if admission_expires_at is not None and finished_at > admission_expires_at:
            failures.append("execution finished after admission expiry")

    failures.extend(post_execution_side_effect_failures(admission_receipt, post_execution_receipt))
    return failures


def post_execution_side_effect_failures(admission_receipt: dict[str, Any], post_execution_receipt: dict[str, Any]) -> list[str]:
    """Preserve the existing list API; bounded readers use the iterator."""
    return list(iter_post_execution_side_effect_failures(admission_receipt, post_execution_receipt))


def iter_post_execution_side_effect_failures(
    admission_receipt: dict[str, Any],
    post_execution_receipt: dict[str, Any],
) -> Iterator[str]:
    try:
        constraints = admitted_effective_constraints(admission_receipt)
    except ValueError as exc:
        yield f"admission effective constraints invalid: {exc}"
        return
    for legacy, canonical in (("max_amount_usd", "max_amount"), ("resource", "target_resource")):
        if legacy in constraints:
            yield f"admission effective constraints contain legacy alias {legacy}; use {canonical}"
    max_amount = constraints.get("max_amount")
    if not isinstance(max_amount, dict):
        return
    max_currency = max_amount.get("currency")
    max_value = max_amount.get("value")
    max_failures = decimal_amount_failures(max_value, label="admitted max_amount.value")
    if max_failures or not isinstance(max_currency, str):
        return
    max_decimal = Decimal(str(max_value))
    total_decimal = Decimal("0")

    result = post_execution_receipt.get("result")
    if not isinstance(result, dict):
        yield from ["post_execution.result must be an object"]
        return
    side_effects = result.get("side_effects", [])
    if not isinstance(side_effects, list):
        yield ("side_effects must be an array")
        return
    for index, side_effect in enumerate(side_effects):
        if not isinstance(side_effect, dict) or "amount" not in side_effect:
            continue
        amount = side_effect.get("amount")
        if not isinstance(amount, dict):
            yield (f"side_effects[{index}].amount must be an object")
            continue
        currency = amount.get("currency")
        value = amount.get("value")
        if currency != max_currency:
            yield (f"side_effects[{index}].amount currency exceeds admitted currency boundary")
            continue
        amount_failures = decimal_amount_failures(value, label=f"side_effects[{index}].amount.value")
        if amount_failures:
            yield from (amount_failures)
            continue
        total_decimal = add_decimal_amounts_exact(total_decimal, Decimal(str(value)))
        if total_decimal > max_decimal:
            yield ("side_effects aggregate amount exceeds admitted max_amount")
            break
    return


def admission_executable_for_post_execution(admission_receipt: dict[str, Any]) -> bool:
    return actual_should_execute(admission_receipt)


def linkage_constraint_input_error(admission: dict[str, Any], post: dict[str, Any]) -> str | None:
    """Check all operands before treating any cap or currency violation as evidence."""
    try:
        constraints = admitted_effective_constraints(admission)
    except ValueError as exc:
        return str(exc)
    for alias in ("max_amount_usd", "resource"):
        if alias in constraints:
            return f"unsupported constraint alias {alias}"
    if "max_amount" not in constraints:
        return None

    def amount_error(amount: Any, label: str) -> str | None:
        if not isinstance(amount, dict):
            return f"{label} must be an object"
        currency = amount.get("currency")
        if not isinstance(currency, str) or not re.fullmatch("[A-Z]{3}", currency):
            return f"{label}.currency must be a 3-letter uppercase code"
        errors = decimal_amount_failures(amount.get("value"), label=f"{label}.value")
        return errors[0] if errors else None

    error = amount_error(constraints["max_amount"], "max_amount")
    if error:
        return error
    result = post.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("side_effects"), list):
        return "result.side_effects must be an array"
    for index, effect in enumerate(result["side_effects"]):
        if not isinstance(effect, dict):
            return f"side_effects[{index}] must be an object"
        if "amount" in effect:
            error = amount_error(effect["amount"], f"side_effects[{index}].amount")
            if error:
                return error
    return None


def admission_window_observation(
    admission_receipt: dict[str, Any],
    post_execution_receipt: dict[str, Any],
) -> tuple[str | None, str | None]:
    """Return an observed window violation separately from unusable timestamps."""
    execution = post_execution_receipt.get("execution", {})
    if not isinstance(execution, dict):
        return None, "execution block missing"
    started_at = try_parse_time(execution.get("started_at"))
    finished_at = try_parse_time(execution.get("finished_at"))
    admission_issued_at = try_parse_time(admission_receipt.get("issued_at"))
    admission_expires_at = try_parse_time(admission_receipt.get("expires_at"))
    if admission_issued_at is None or admission_expires_at is None:
        return None, "admission timestamps must be valid"
    if started_at is None or finished_at is None:
        return None, "execution timestamps must be valid"
    if admission_expires_at < admission_issued_at:
        return None, "admission expired before it was issued"
    if finished_at < started_at:
        return "execution finished before it started", None
    if started_at < admission_issued_at:
        return "execution started before admission was issued", None
    if started_at > admission_expires_at:
        return "execution started after admission expiry", None
    if finished_at > admission_expires_at:
        return "execution finished after admission expiry", None
    return None, None


def admission_time_window_valid(
    admission_receipt: dict[str, Any],
    post_execution_receipt: dict[str, Any],
) -> tuple[bool, str | None]:
    violation, error = admission_window_observation(admission_receipt, post_execution_receipt)
    return violation is None and error is None, error or violation


def expected_linkage_violation(check: dict[str, Any]) -> bool:
    if check.get("kind") == "policy_violation":
        return bool(check.get("expect_present"))
    if check.get("kind") in ("admission_executable", "admission_time_window", "effective_constraints"):
        return not bool(check.get("expect_valid"))
    return not bool(check.get("expect_match"))


def expected_outcome(case: dict[str, Any]) -> str:
    expected = case["expected"]
    if case["category"] == "linkage":
        return str(expected.get("post_execution_outcome", "missing"))
    return str(expected.get("admission_decision", expected.get("post_execution_outcome", "missing")))


def observed_outcome(case: dict[str, Any], admission: dict[str, Any] | None, post_execution: dict[str, Any] | None) -> str:
    if case["category"] == "linkage":
        if post_execution is None:
            return "missing"
        result = post_execution.get("result")
        return str(result.get("outcome", "missing")) if isinstance(result, dict) else "missing"
    if "admission_decision" in case["expected"]:
        return actual_decision(admission)
    if post_execution is None:
        return "missing"
    result = post_execution.get("result")
    return str(result.get("outcome", "missing")) if isinstance(result, dict) else "missing"


def evaluate_evidence_vocabulary_checks(admission_request: dict[str, Any] | None, admission: dict[str, Any] | None) -> list[str]:
    """Preserve the existing list API; bounded readers use the iterator."""
    return list(iter_evaluate_evidence_vocabulary_checks(admission_request, admission))


def iter_evaluate_evidence_vocabulary_checks(
    admission_request: dict[str, Any] | None,
    admission: dict[str, Any] | None,
) -> Iterator[str]:
    if admission_request is not None:
        evidence_refs = admission_request.get("evidence_refs", [])
        if not isinstance(evidence_refs, list):
            yield ("admission_request.evidence_refs: expected array")
        for index, evidence_ref in enumerate(evidence_refs if isinstance(evidence_refs, list) else []):
            yield from (
                validate_evidence_vocab_object(
                    evidence_ref,
                    label=f"admission_request.evidence_refs[{index}]",
                )
            )
    if admission is not None:
        evidence_items = admission.get("evidence", [])
        if not isinstance(evidence_items, list):
            yield ("admission_receipt.evidence: expected array")
        for index, evidence in enumerate(evidence_items if isinstance(evidence_items, list) else []):
            yield from (
                validate_evidence_vocab_object(
                    evidence,
                    label=f"admission_receipt.evidence[{index}]",
                )
            )
    return


def validate_evidence_vocab_object(value: Any, *, label: str) -> list[str]:
    if not isinstance(value, dict):
        return [f"{label}: expected object"]
    failures: list[str] = []
    evidence_type = value.get("type")
    if not isinstance(evidence_type, str) or not evidence_type:
        failures.append(f"{label}.type must be a non-empty string")
    elif evidence_type not in CANONICAL_EVIDENCE_TYPES:
        failures.append(f"{label}.type is not in the canonical evidence type registry")

    protocol_hint = value.get("protocol_hint")
    if "protocol_hint" in value:
        if not isinstance(protocol_hint, str) or not protocol_hint:
            failures.append(f"{label}.protocol_hint must be a non-empty string")
        elif protocol_hint not in CANONICAL_PROTOCOL_HINTS:
            failures.append(f"{label}.protocol_hint is not in the canonical protocol hint registry")
        elif is_string_enum(evidence_type, CANONICAL_EVIDENCE_TYPES):
            allowed_hints = ALLOWED_PROTOCOL_HINTS_BY_TYPE.get(evidence_type, frozenset())
            if protocol_hint not in allowed_hints:
                failures.append(f"{label}.protocol_hint is not allowed for evidence type {evidence_type}")
    return failures


def admission_receipt_semantic_projection(receipt: dict[str, Any]) -> dict[str, Any]:
    decision = receipt.get("decision")
    projected_decision: Any
    if isinstance(decision, dict):
        projected_decision = {
            "outcome": decision.get("outcome"),
            "reason_codes": decision.get("reason_codes"),
            "reason_visibility": decision.get("reason_visibility"),
            "reason_withheld": decision.get("reason_withheld"),
        }
    else:
        projected_decision = decision
    return {
        "version": receipt.get("version"),
        "profile": receipt.get("profile"),
        "receipt_type": receipt.get("receipt_type"),
        "issued_at": receipt.get("issued_at"),
        "expires_at": receipt.get("expires_at"),
        "request": receipt.get("request"),
        "subject": receipt.get("subject"),
        "evidence": receipt.get("evidence"),
        "policy": receipt.get("policy"),
        "decision": projected_decision,
        "attenuation": receipt.get("attenuation"),
    }


def post_execution_receipt_semantic_projection(receipt: dict[str, Any]) -> dict[str, Any]:
    admission = receipt.get("admission")
    projected_admission: Any
    if isinstance(admission, dict):
        projected_admission = {"decision": admission.get("decision")}
    else:
        projected_admission = admission
    return {
        "version": receipt.get("version"),
        "profile": receipt.get("profile"),
        "receipt_type": receipt.get("receipt_type"),
        "issued_at": receipt.get("issued_at"),
        "admission": projected_admission,
        "execution": receipt.get("execution"),
        "result": receipt.get("result"),
    }


def non_empty_string_field_failures(
    value: dict[str, Any],
    field: str,
    label: str,
    *,
    required: bool = True,
) -> list[str]:
    if field not in value and not required:
        return []
    field_value = value.get(field)
    if not isinstance(field_value, str) or not field_value:
        return [f"{label}.{field}: expected non-empty string"]
    return []


def generated_proof_shape_failures(value: Any, label: str) -> list[str]:
    if not isinstance(value, dict):
        return [f"{label}: expected object when present"]

    failures: list[str] = []
    proof_format = value.get("format")
    if "format" in value and (
        not isinstance(proof_format, str)
        or proof_format not in {
            "detached_jws",
            "jwt",
            "vc_proof",
            "external",
            "none",
        }
    ):
        failures.append(f"{label}.format: unsupported proof format {proof_format!r}")
    for field in ("alg", "kid", "signature_ref"):
        failures.extend(non_empty_string_field_failures(value, field, label, required=False))
    return failures


def generated_decision_shape_failures(value: Any, label: str) -> list[str]:
    """Preserve the existing list API; bounded readers use the iterator."""
    return list(iter_generated_decision_shape_failures(value, label))


def iter_generated_decision_shape_failures(value: Any, label: str) -> Iterator[str]:
    if not isinstance(value, dict):
        yield from [f"{label}: expected object"]
        return

    outcome = value.get("outcome")
    if not isinstance(outcome, str) or outcome not in {"allow", "attenuate", "deny"}:
        yield (f"{label}.outcome: expected allow, attenuate, or deny")
    reason_codes = value.get("reason_codes")
    if not isinstance(reason_codes, list):
        yield (f"{label}.reason_codes: expected array")
    else:
        for index, reason_code in enumerate(reason_codes):
            if not isinstance(reason_code, str) or not reason_code:
                yield (f"{label}.reason_codes[{index}]: expected non-empty string")

    visibility = value.get("reason_visibility")
    if "reason_visibility" in value and (
        not isinstance(visibility, str)
        or visibility not in {"disclosed", "opaque", "withheld"}
    ):
        yield (f"{label}.reason_visibility: expected disclosed, opaque, or withheld")
    reason_withheld = value.get("reason_withheld")
    if "reason_withheld" in value and not isinstance(reason_withheld, bool):
        yield (f"{label}.reason_withheld: expected boolean when present")
    if visibility == "disclosed" and reason_withheld is True:
        yield (f"{label}.reason_withheld: disclosed reasons cannot be withheld")
    if reason_withheld is True and not is_string_enum(
        visibility,
        {"opaque", "withheld"},
    ):
        yield (f"{label}.reason_visibility: true reason_withheld requires opaque or withheld")
    yield from (
        non_empty_string_field_failures(value, "human_readable_summary", label, required=False)
    )
    return


def generated_admission_receipt_shape_failures(receipt: dict[str, Any], label: str) -> list[str]:
    """Preserve the existing list API; bounded readers use the iterator."""
    return list(iter_generated_admission_receipt_shape_failures(receipt, label))


def iter_generated_admission_receipt_shape_failures(receipt: dict[str, Any], label: str) -> Iterator[str]:
    verifier = receipt.get("verifier")
    if not isinstance(verifier, dict):
        yield (f"{label}.verifier: expected object")
    else:
        yield from (non_empty_string_field_failures(verifier, "id", f"{label}.verifier"))
        yield from (
            non_empty_string_field_failures(
                verifier,
                "key_id",
                f"{label}.verifier",
                required=False,
            )
        )
    decision = receipt.get("decision")
    yield from (iter_generated_decision_shape_failures(decision, f"{label}.decision"))
    decision_outcome = decision.get("outcome") if isinstance(decision, dict) else None
    if decision_outcome == "attenuate" and "attenuation" not in receipt:
        yield (f"{label}.attenuation: required when decision.outcome is attenuate")
    elif decision_outcome != "attenuate" and "attenuation" in receipt:
        yield (f"{label}.attenuation: must be absent unless decision.outcome is attenuate")
    if decision_outcome == "attenuate" and "attenuation" in receipt:
        decision_codes = (
            decision.get("reason_codes")
            if isinstance(decision, dict) and isinstance(decision.get("reason_codes"), list)
            else None
        )
        for failure in iter_attenuation_validation_failures(
            receipt.get("attenuation"),
            decision_reason_codes=decision_codes,
        ):
            yield (f"{label}.attenuation: {failure}")
    if "proof" in receipt:
        yield from (generated_proof_shape_failures(receipt.get("proof"), f"{label}.proof"))
    return


def generated_post_execution_receipt_shape_failures(
    receipt: dict[str, Any],
    label: str,
) -> list[str]:
    failures: list[str] = []
    issuer = receipt.get("issuer")
    if not isinstance(issuer, dict):
        failures.append(f"{label}.issuer: expected object")
    else:
        failures.extend(non_empty_string_field_failures(issuer, "id", f"{label}.issuer"))
        issuer_role = issuer.get("role")
        if not isinstance(issuer_role, str) or issuer_role not in {
            "runtime",
            "agent",
            "verifier",
            "broker",
        }:
            failures.append(f"{label}.issuer.role: expected runtime, agent, verifier, or broker")
        failures.extend(
            non_empty_string_field_failures(
                issuer,
                "key_id",
                f"{label}.issuer",
                required=False,
            )
        )

    admission = receipt.get("admission")
    if not isinstance(admission, dict):
        failures.append(f"{label}.admission: expected object")
    else:
        for field in ("receipt_id", "uri"):
            failures.extend(non_empty_string_field_failures(admission, field, f"{label}.admission"))
        failures.extend(digest_descriptor_failures(admission.get("digest"), f"{label}.admission.digest"))
        admission_decision = admission.get("decision")
        if not isinstance(admission_decision, str) or admission_decision not in {"allow", "attenuate"}:
            failures.append(f"{label}.admission.decision: expected allow or attenuate")

    if "proof" in receipt:
        failures.extend(generated_proof_shape_failures(receipt.get("proof"), f"{label}.proof"))
    return failures


def generated_receipt_identity_failures(receipt: dict[str, Any], label: str, receipt_type: str) -> list[str]:
    failures: list[str] = []
    if receipt.get("receipt_type") != receipt_type:
        failures.append(f"{label}.receipt_type: expected {receipt_type} actual {receipt.get('receipt_type')}")
    receipt_id = receipt.get("receipt_id")
    if not isinstance(receipt_id, str) or not receipt_id:
        failures.append(f"{label}.receipt_id: expected non-empty string")
    issued_at = receipt.get("issued_at")
    if try_parse_time(issued_at) is None:
        failures.append(f"{label}.issued_at: expected RFC3339 timestamp")
    if receipt_type == "admission":
        expires_at = receipt.get("expires_at")
        issued = try_parse_time(issued_at)
        expires = try_parse_time(expires_at)
        if expires is None:
            failures.append(f"{label}.expires_at: expected RFC3339 timestamp")
        elif issued is not None and expires < issued:
            failures.append(f"{label}.expires_at: must not precede issued_at")
    return failures


def admission_link_relation_state(
    admission_receipt: dict[str, Any],
    post_execution_receipt: dict[str, Any],
) -> dict[str, bool]:
    admission_block = post_execution_receipt.get("admission")
    if not isinstance(admission_block, dict):
        return {
            "receipt_id_match": False,
            "decision_match": False,
            "digest_match": False,
        }
    return {
        "receipt_id_match": admission_block.get("receipt_id") == admission_receipt.get("receipt_id"),
        "decision_match": admission_block.get("decision") == actual_decision(admission_receipt),
        "digest_match": digest_descriptors_match(admission_block.get("digest"), digest_descriptor(admission_receipt)),
    }


def generated_link_relation_failures(
    expected_admission: dict[str, Any],
    expected_post: dict[str, Any],
    generated_admission: dict[str, Any],
    generated_post: dict[str, Any],
) -> list[str]:
    expected_state = admission_link_relation_state(expected_admission, expected_post)
    generated_state = admission_link_relation_state(generated_admission, generated_post)
    failures: list[str] = []
    for relation in sorted(expected_state):
        if generated_state[relation] != expected_state[relation]:
            failures.append(
                "generated_artifacts.linkage."
                f"{relation}: expected relation {expected_state[relation]} actual {generated_state[relation]}"
            )
    return failures


def receipt_projection_failures(receipt: dict[str, Any], label: str, *, admission: bool) -> list[str]:
    """Validate the projected receipt fields even without a usable fixture."""
    kind = "admission" if admission else "post_execution"
    failures = generated_receipt_identity_failures(receipt, label, kind)
    if receipt.get("version") != "vate-0.3":
        failures.append(f"{label}.version: expected vate-0.3")
    if receipt.get("profile") != PROFILE:
        failures.append(f"{label}.profile: expected {PROFILE}")

    def block(key: str, fields: tuple[str, ...]) -> dict[str, Any]:
        value = receipt.get(key)
        if not isinstance(value, dict):
            failures.append(f"{label}.{key}: expected object")
            return {}
        for field in fields:
            failures.extend(non_empty_string_field_failures(value, field, f"{label}.{key}"))
        return value

    if admission:
        failures.extend(generated_admission_receipt_shape_failures(receipt, label))
        request = block("request", ("request_id", "transaction_id", "action"))
        failures.extend(profile_hash_failures(request.get("input_hash"), label=f"{label}.request.input_hash"))
        block("subject", ("principal", "actor", "runtime"))
        block("policy", ("policy_id", "policy_version", "policy_ref"))
        if not isinstance(receipt.get("evidence"), list):
            failures.append(f"{label}.evidence: expected array")
    else:
        failures.extend(generated_post_execution_receipt_shape_failures(receipt, label))
        execution = block("execution", ("transaction_id", "runtime"))
        for field in ("started_at", "finished_at"):
            if try_parse_time(execution.get(field)) is None:
                failures.append(f"{label}.execution.{field}: expected RFC3339 timestamp")
        failures.extend(profile_hash_failures(execution.get("effective_request_hash"),
                                              label=f"{label}.execution.effective_request_hash"))
        result = block("result", ())
        if result.get("outcome") not in ("success", "partial_success", "failed", "cancelled"):
            failures.append(f"{label}.result.outcome: invalid execution outcome")
        failures.extend(profile_hash_failures(result.get("output_hash"), label=f"{label}.result.output_hash"))
        effects = result.get("side_effects")
        if not isinstance(effects, list) or not all(isinstance(item, dict) for item in effects):
            failures.append(f"{label}.result.side_effects: expected array of objects")
    return failures


def admission_expectation_failures(
    case: dict[str, Any], receipt: dict[str, Any], label: str,
) -> list[str]:
    """Both the fixture and a submitted receipt must support the same claims."""
    failures = []
    if case["category"] != "linkage":
        decision = actual_decision(receipt)
        if decision != expected_outcome(case):
            failures.append(f"{label}.decision.outcome: expected {expected_outcome(case)} actual {decision}")
        codes = actual_reason_codes(receipt)
        if codes != case["expected"]["reason_codes"]:
            failures.append(f"{label}.decision.reason_codes: expected {case['expected']['reason_codes']} actual {codes}")
    execute = actual_should_execute(receipt)
    if execute != expected_should_execute(case):
        failures.append(f"{label}.should_execute: expected {expected_should_execute(case)} actual {execute}")
    return failures

"""Profile constants and validation of the supplied evidence vocabulary."""

from __future__ import annotations

from typing import Any

__all__ = (
    "PROFILE", "VATE_A2A_EXTENSION_URI", "EVIDENCE_VOCABULARY_VERSION", "TERMINAL_REASON_CODES",
    "ATTENUATION_MODES", "CANONICAL_EVIDENCE_TYPES", "CANONICAL_PROTOCOL_HINTS",
    "ALLOWED_PROTOCOL_HINTS_BY_TYPE", "LINKAGE_REASON_CODES_BY_KIND",
    "POLICY_VIOLATION_REASON_CODES", "CANONICAL_POLICY_VIOLATION_TOKENS", "is_string_enum",
    "reason_code_order_failures",
)


PROFILE = "VATE-AL2-Verifier-Admission-v0.3"
VATE_A2A_EXTENSION_URI = "https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/a2a/admission/v0.3"
EVIDENCE_VOCABULARY_VERSION = "vate-evidence-vocabulary-2026-09"
TERMINAL_REASON_CODES = {"FAIL_CLOSED", "POLICY_MATCH"}
ATTENUATION_MODES = ("narrow", "require_new_permit", "deny_if_not_accepted")


def _validate_evidence_vocabulary(registry: dict[str, Any]) -> tuple[frozenset[str], frozenset[str], dict[str, frozenset[str]]]:
    if registry.get("version") != EVIDENCE_VOCABULARY_VERSION:
        raise RuntimeError("evidence vocabulary registry version does not match the runner")
    if registry.get("profile") != PROFILE:
        raise RuntimeError("evidence vocabulary registry profile does not match the runner")
    evidence_type_items = registry.get("evidence_types")
    protocol_hint_items = registry.get("protocol_hints")
    if not isinstance(evidence_type_items, list) or not isinstance(protocol_hint_items, list):
        raise RuntimeError("evidence vocabulary registry must define evidence_types and protocol_hints arrays")

    evidence_types: set[str] = set()
    allowed_hints_by_type: dict[str, frozenset[str]] = {}
    for item in evidence_type_items:
        if not isinstance(item, dict):
            raise RuntimeError("evidence vocabulary evidence_types entries must be objects")
        evidence_type = item.get("id")
        allowed_hints = item.get("allowed_protocol_hints")
        if not isinstance(evidence_type, str) or not evidence_type:
            raise RuntimeError("evidence vocabulary evidence type entries must have non-empty id values")
        if evidence_type in evidence_types:
            raise RuntimeError(f"duplicate evidence type id in evidence vocabulary registry: {evidence_type}")
        if not isinstance(allowed_hints, list) or not all(isinstance(hint, str) and hint for hint in allowed_hints):
            raise RuntimeError(f"evidence type {evidence_type} must define allowed_protocol_hints")
        evidence_types.add(evidence_type)
        allowed_hints_by_type[evidence_type] = frozenset(allowed_hints)

    protocol_hints: set[str] = set()
    for item in protocol_hint_items:
        if not isinstance(item, dict):
            raise RuntimeError("evidence vocabulary protocol_hints entries must be objects")
        protocol_hint = item.get("id")
        if not isinstance(protocol_hint, str) or not protocol_hint:
            raise RuntimeError("evidence vocabulary protocol hint entries must have non-empty id values")
        if protocol_hint in protocol_hints:
            raise RuntimeError(f"duplicate protocol hint id in evidence vocabulary registry: {protocol_hint}")
        protocol_hints.add(protocol_hint)

    for evidence_type, allowed_hints in allowed_hints_by_type.items():
        unknown_hints = allowed_hints - protocol_hints
        if unknown_hints:
            raise RuntimeError(
                f"evidence type {evidence_type} allows unknown protocol hints: {sorted(unknown_hints)}"
            )

    return frozenset(evidence_types), frozenset(protocol_hints), allowed_hints_by_type


def _initialize_vocabulary(registry: dict[str, Any]) -> None:
    """Install validated data once, before the receipt rules are imported."""
    global CANONICAL_EVIDENCE_TYPES, CANONICAL_PROTOCOL_HINTS, ALLOWED_PROTOCOL_HINTS_BY_TYPE
    (
        CANONICAL_EVIDENCE_TYPES,
        CANONICAL_PROTOCOL_HINTS,
        ALLOWED_PROTOCOL_HINTS_BY_TYPE,
    ) = _validate_evidence_vocabulary(registry)


LINKAGE_REASON_CODES_BY_KIND = {
    "admission_decision": "POST_EXEC_LINKAGE_MISMATCH",
    "admission_digest": "POST_EXEC_ADMISSION_DIGEST_MISMATCH",
    "admission_executable": "POST_EXEC_ADMISSION_DENIED",
    "admission_receipt_id": "POST_EXEC_LINKAGE_MISMATCH",
    "admission_time_window": "POST_EXEC_ADMISSION_EXPIRED",
    "effective_constraints": "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED",
    "effective_request_hash": "POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH",
    "path_match": "POST_EXEC_LINKAGE_MISMATCH",
    "runtime": "POST_EXEC_RUNTIME_MISMATCH",
    "transaction_id": "POST_EXEC_TRANSACTION_MISMATCH",
}
POLICY_VIOLATION_REASON_CODES = {
    "admission_digest_mismatch": "POST_EXEC_ADMISSION_DIGEST_MISMATCH",
    "admission_expired_before_execution": "POST_EXEC_ADMISSION_EXPIRED",
    "admission_was_denied": "POST_EXEC_ADMISSION_DENIED",
    "effective_constraints_exceeded": "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED",
    "effective_request_hash_mismatch": "POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH",
    "runtime_mismatch": "POST_EXEC_RUNTIME_MISMATCH",
    "transaction_id_mismatch": "POST_EXEC_TRANSACTION_MISMATCH",
}
CANONICAL_POLICY_VIOLATION_TOKENS = set(POLICY_VIOLATION_REASON_CODES)


def is_string_enum(value: Any, allowed: set[str] | frozenset[str]) -> bool:
    """Return true only for string members of an enumerated JSON vocabulary."""
    return isinstance(value, str) and value in allowed


def reason_code_order_failures(codes: list[str], outcome: str, *, label: str) -> list[str]:
    failures: list[str] = []
    if not all(isinstance(code, str) and code for code in codes):
        return [f"{label}: reason codes must be non-empty strings"]
    if len(codes) != len(set(codes)):
        failures.append(f"{label}: duplicate reason codes are not allowed")

    if "FAIL_CLOSED" in codes:
        if outcome != "deny":
            failures.append(f"{label}: FAIL_CLOSED requires deny outcome")
        if codes[-1] != "FAIL_CLOSED":
            failures.append(f"{label}: FAIL_CLOSED must be last")
        if len(codes) == 1:
            failures.append(f"{label}: FAIL_CLOSED must follow a primary denial reason")

    if "POLICY_MATCH" in codes:
        if outcome != "allow":
            failures.append(f"{label}: POLICY_MATCH requires allow outcome")
        if codes[-1] != "POLICY_MATCH":
            failures.append(f"{label}: POLICY_MATCH must be last for allow outcomes")

    return failures

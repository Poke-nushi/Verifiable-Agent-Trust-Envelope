#!/usr/bin/env python3
"""Runnable VATE AL2 v0.3 conformance corpus checker.

This runner intentionally uses only the Python standard library.
It validates the machine-readable behavior that matters for early interop:
decision outcomes, reason codes, attenuation shape, digest-bound references,
trust-bundle lookups, and post-execution linkage.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import copy
import errno
import hashlib
import importlib.util
import json
import math
import os
import re
import shlex
import shutil
import stat
import sys
import tempfile
import unicodedata
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from decimal import Context, Decimal, Inexact, InvalidOperation, MAX_EMAX, MIN_EMIN, ROUND_HALF_EVEN
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterator, NamedTuple

_inputs_spec = importlib.util.spec_from_file_location("vate_inputs", Path(__file__).with_name("vate_inputs.py"))
if _inputs_spec is None or _inputs_spec.loader is None:
    raise RuntimeError("runner input acquisition module unavailable")
sources = importlib.util.module_from_spec(_inputs_spec)
sys.modules[_inputs_spec.name] = sources
_inputs_spec.loader.exec_module(sources)

ROOT = Path(__file__).resolve().parents[1]
PROFILE = "VATE-AL2-Verifier-Admission-v0.3"
VATE_A2A_EXTENSION_URI = "https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/a2a/admission/v0.3"
CONFORMANCE_REPORT_VERSION = "vate-conformance-report-2026-09"
IMPLEMENTATION_REPORT_VERSION = "vate-implementation-report-2026-09"
BUNDLE_VERIFICATION_VERSION = "vate-report-bundle-verification-2026-09"
CORPUS_INDEX_VERSION = "vate-conformance-corpus-2026-09"
CORPUS_INDEX_FILENAME = "corpus.json"
SUT_RESULTS_VERSION = "vate-sut-results-2026-09"
EVIDENCE_VOCABULARY_VERSION = "vate-evidence-vocabulary-2026-09"
STATUS_CONTEXT_VERSION = "vate-status-context-2026-09"
SUT_ARTIFACT_MODE_CORPUS = "corpus-fixture-validation"
SUT_ARTIFACT_MODE_GENERATED = "generated-receipts"
SUT_ARTIFACT_MODES = {
    SUT_ARTIFACT_MODE_CORPUS,
    SUT_ARTIFACT_MODE_GENERATED,
}
JOSE_NAMED_CHECKS = ("jose.protected_header", "jose.detached_payload_digest", "jose.signing_input")
GENERATED_ARTIFACT_NAMES = {
    "admission_receipt",
    "post_execution_receipt",
}
MAX_GENERATED_ARTIFACT_BYTES = 8 * 1024 * 1024
# Leave stack space for the standard JSON encoder and receipt comparisons.
MAX_JSON_DEPTH = 800
# Allow only the containers added by the writer. Select the limit by the
# expected file role, never by an input's own version field.
REPORT_WRAPPER_DEPTH = {
    CONFORMANCE_REPORT_VERSION: 1,  # sut_results.implementation
    CORPUS_INDEX_VERSION: 2,  # cases[].artifacts
    BUNDLE_VERIFICATION_VERSION: 5,  # checks[].actual can quote an index identity
}
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
PROFILE_HASH_RE = re.compile(r"^sha-256:[0-9a-f]{64}$")
CANONICAL_MONEY_VALUE_RE = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]+)?$")
RFC3339_TIMESTAMP_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt]"
    r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
    r"(?:\.[0-9]{1,6})?"
    r"(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$"
)
EVIDENCE_VOCABULARY_PATH = ROOT / "registries" / "evidence-vocabulary.v0.3.json"
TERMINAL_REASON_CODES = {"FAIL_CLOSED", "POLICY_MATCH"}
ATTENUATION_MODES = ("narrow", "require_new_permit", "deny_if_not_accepted")
PAIRING_REQUIRED_FIELDS = (
    "pair_id",
    "role",
    "paired_case_id",
    "mutation_axis",
    "stable_fields",
    "mutated_fields",
)
PAIRING_ROLES = {"positive", "negative"}
PAIRING_FORBIDDEN_STABLE_FIELDS = frozenset(
    {
        "request_id",
        "transaction_id",
        "input_hash",
        "correlation.mcp_session_id",
        "correlation.mcp_request_id",
        "evidence_refs.uri",
        "evidence_refs.digest",
        "receipt_id",
        "proof.signature_ref",
    }
)


def reject_non_finite_json_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number {value} is not allowed")


def parse_finite_json_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError(f"non-finite JSON number {value} is not allowed")
    # Keep the existing fixture serialization basis, but never compare a
    # rounded input token as if it were the submitted numeric value. Ordinary
    # decimals such as 0.1 and equivalent exponent/trailing-zero forms remain
    # supported. Decimal construction and equality do not use context precision.
    try:
        exact = Decimal(value, context=Context(traps=[InvalidOperation]))
    except InvalidOperation:
        raise ValueError("JSON number exceeds the supported decimal range") from None
    if exact != Decimal(str(parsed)):
        raise ValueError(f"JSON number {value} loses decimal precision; use a decimal string where supported")
    return parsed


class JsonDepthError(ValueError):
    """The reference runner cannot process this document at a portable depth."""


def strict_json_loads(value: str | bytes | bytearray, *, limit: int = MAX_JSON_DEPTH) -> Any:
    if not isinstance(value, str):
        value = value.decode(json.detect_encoding(value), "surrogatepass")
    if value.count("{") + value.count("[") > limit:
        # Check before decoding. CPython versions have different parser
        # recursion limits. Leave JSON syntax and number validation to loads.
        quoted = False
        depth = 0
        for token in re.finditer(r'\\.|["{}\[\]]', value):
            char = token.group()
            if char == '"':
                quoted = not quoted
            elif not quoted and len(char) == 1:
                depth += 1 if char in "[{" else -1
                if depth > limit:
                    raise JsonDepthError(f"JSON nesting exceeds {limit} levels")
    try:
        return json.loads(
            value,
            parse_constant=reject_non_finite_json_constant,
            parse_float=parse_finite_json_float,
        )
    except RecursionError as exc:
        raise JsonDepthError("JSON nesting exceeds the available parser stack") from exc


def load_evidence_vocabulary() -> tuple[frozenset[str], frozenset[str], dict[str, frozenset[str]]]:
    registry = strict_json_loads(EVIDENCE_VOCABULARY_PATH.read_text(encoding="utf-8"))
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


(
    CANONICAL_EVIDENCE_TYPES,
    CANONICAL_PROTOCOL_HINTS,
    ALLOWED_PROTOCOL_HINTS_BY_TYPE,
) = load_evidence_vocabulary()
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


def read_json(path: Path, *, report_version: str | None = None) -> Any:
    limit = MAX_JSON_DEPTH + REPORT_WRAPPER_DEPTH.get(report_version, 0)
    return strict_json_loads(sources.read(path).decode("utf-8"), limit=limit)


def case_check_collection_failures(case: dict[str, Any]) -> list[str]:
    """Validate every case-level collection that the runner iterates."""
    failures: list[str] = []

    if "pairing" in case:
        pairing = case.get("pairing")
        if not isinstance(pairing, dict):
            failures.append("pairing: expected object")
        else:
            allowed_pairing_fields = {
                "pair_id",
                "role",
                "paired_case_id",
                "mutation_axis",
                "stable_fields",
                "mutated_fields",
            }
            unexpected_pairing_fields = sorted(
                set(pairing) - allowed_pairing_fields
            )
            if unexpected_pairing_fields:
                failures.append(
                    f"pairing: unsupported fields {unexpected_pairing_fields}"
                )
            for field in (
                "pair_id",
                "role",
                "paired_case_id",
                "mutation_axis",
            ):
                value = pairing.get(field)
                if not isinstance(value, str) or not value:
                    failures.append(
                        f"pairing.{field}: expected non-empty string"
                    )
            if not is_string_enum(pairing.get("role"), PAIRING_ROLES):
                failures.append(
                    f"pairing.role: expected one of {sorted(PAIRING_ROLES)}"
                )
            for field in ("stable_fields", "mutated_fields"):
                value = pairing.get(field)
                if not isinstance(value, list) or not value:
                    failures.append(
                        f"pairing.{field}: expected non-empty array"
                    )
                    continue
                for index, item in enumerate(value):
                    if not isinstance(item, str) or not item:
                        failures.append(
                            f"pairing.{field}[{index}]: expected non-empty string"
                        )
                string_items = [
                    item for item in value if isinstance(item, str)
                ]
                if len(string_items) != len(set(string_items)):
                    failures.append(
                        f"pairing.{field}: duplicate values are not allowed"
                    )

    validation_focus = case.get("validation_focus")
    if "validation_focus" in case:
        if not isinstance(validation_focus, list):
            failures.append("validation_focus: expected array")
        else:
            for index, item in enumerate(validation_focus):
                if not isinstance(item, str) or not item:
                    failures.append(
                        f"validation_focus[{index}]: expected non-empty string"
                    )

    collection_fields = (
        "integrity_checks",
        "trust_checks",
        "jose_checks",
        "policy_snapshot_checks",
        "artifact_reference_checks",
        "linkage_checks",
        "attenuation_checks",
        "al2_context_checks",
    )
    collections: dict[str, list[Any]] = {}
    for field in collection_fields:
        if field not in case:
            collections[field] = []
            continue
        value = case.get(field)
        if not isinstance(value, list):
            failures.append(f"{field}: expected array")
            collections[field] = []
            continue
        collections[field] = value
        for index, item in enumerate(value):
            if not isinstance(item, dict):
                failures.append(f"{field}[{index}]: expected object")

    def require_string(item: dict[str, Any], label: str, field: str) -> None:
        value = item.get(field)
        if not isinstance(value, str) or not value:
            failures.append(f"{label}.{field}: expected non-empty string")

    def optional_string(item: dict[str, Any], label: str, field: str) -> None:
        if field in item:
            require_string(item, label, field)

    def require_bool(item: dict[str, Any], label: str, field: str) -> None:
        if not isinstance(item.get(field), bool):
            failures.append(f"{label}.{field}: expected boolean")

    def optional_bool(item: dict[str, Any], label: str, field: str) -> None:
        if field in item:
            require_bool(item, label, field)

    for index, item in enumerate(collections["integrity_checks"]):
        if not isinstance(item, dict):
            continue
        label = f"integrity_checks[{index}]"
        require_string(item, label, "artifact")
        digest = item.get("expected_digest")
        if not isinstance(digest, dict):
            failures.append(f"{label}.expected_digest: expected object")
        else:
            unexpected_digest_fields = sorted(
                set(digest) - {"alg", "value"}
            )
            if unexpected_digest_fields:
                failures.append(
                    f"{label}.expected_digest: unsupported fields "
                    f"{unexpected_digest_fields}"
                )
            if digest.get("alg") != "sha-256":
                failures.append(f"{label}.expected_digest.alg: expected sha-256")
            digest_value = digest.get("value")
            if not isinstance(digest_value, str) or SHA256_HEX_RE.fullmatch(digest_value) is None:
                failures.append(
                    f"{label}.expected_digest.value: expected lowercase SHA-256 hex"
                )
        optional_bool(item, label, "expect_match")

    for index, item in enumerate(collections["trust_checks"]):
        if not isinstance(item, dict):
            continue
        label = f"trust_checks[{index}]"
        for field in ("trust_bundle", "issuer_id", "kid", "evidence_type"):
            require_string(item, label, field)
        require_bool(item, label, "expect_trusted")
        for field in ("alg", "expected_failure_reason"):
            optional_string(item, label, field)
        if "checked_at" in item and try_parse_time(item.get("checked_at")) is None:
            failures.append(f"{label}.checked_at: expected supported RFC3339 timestamp")

    for index, item in enumerate(collections["jose_checks"]):
        if not isinstance(item, dict):
            continue
        label = f"jose_checks[{index}]"
        for field in ("proof_package", "detached_payload", "trust_bundle"):
            require_string(item, label, field)
        require_bool(item, label, "expect_valid")
        for field in ("expected_typ", "expected_failure_reason"):
            optional_string(item, label, field)
        if "checked_at" in item and try_parse_time(item.get("checked_at")) is None:
            failures.append(f"{label}.checked_at: expected supported RFC3339 timestamp")

    def reference_path_failures(
        item: dict[str, Any],
        *,
        label: str,
        allowed_artifacts: set[str],
        required: bool,
    ) -> None:
        if "reference_paths" not in item:
            if required:
                failures.append(f"{label}.reference_paths: required")
            return
        reference_paths = item.get("reference_paths")
        if not isinstance(reference_paths, list):
            failures.append(f"{label}.reference_paths: expected array")
            return
        for reference_index, reference in enumerate(reference_paths):
            reference_label = f"{label}.reference_paths[{reference_index}]"
            if not isinstance(reference, dict):
                failures.append(f"{reference_label}: expected object")
                continue
            artifact = reference.get("artifact")
            if not is_string_enum(artifact, allowed_artifacts):
                failures.append(
                    f"{reference_label}.artifact: expected one of {sorted(allowed_artifacts)}"
                )
            require_string(reference, reference_label, "path")

    for index, item in enumerate(collections["policy_snapshot_checks"]):
        if not isinstance(item, dict):
            continue
        label = f"policy_snapshot_checks[{index}]"
        require_string(item, label, "artifact")
        optional_bool(item, label, "expect_match")
        reference_path_failures(
            item,
            label=label,
            allowed_artifacts={"admission_receipt", "a2a_metadata"},
            required=False,
        )
        if "compare_fields" in item:
            compare_fields = item.get("compare_fields")
            if not isinstance(compare_fields, list):
                failures.append(f"{label}.compare_fields: expected array")
            else:
                for field_index, field in enumerate(compare_fields):
                    if not isinstance(field, str) or not field:
                        failures.append(
                            f"{label}.compare_fields[{field_index}]: expected non-empty string"
                        )

    for index, item in enumerate(collections["artifact_reference_checks"]):
        if not isinstance(item, dict):
            continue
        label = f"artifact_reference_checks[{index}]"
        require_string(item, label, "artifact")
        optional_bool(item, label, "expect_match")
        reference_path_failures(
            item,
            label=label,
            allowed_artifacts={
                "admission_request",
                "admission_receipt",
                "post_execution_receipt",
                "a2a_metadata",
            },
            required=True,
        )

    for index, item in enumerate(collections["linkage_checks"]):
        for failure in linkage_check_contract_failures(index, item):
            failures.append(f"linkage_checks: {failure}")

    for index, item in enumerate(collections["attenuation_checks"]):
        if not isinstance(item, dict):
            continue
        label = f"attenuation_checks[{index}]"
        require_string(item, label, "artifact")
        require_bool(item, label, "expect_valid")
        for field in ("source_path", "expected_failure_reason"):
            optional_string(item, label, field)

    for index, item in enumerate(collections["al2_context_checks"]):
        if not isinstance(item, dict):
            continue
        label = f"al2_context_checks[{index}]"
        kind = item.get("kind")
        if not is_string_enum(
            kind,
            {"freshness", "binding", "replay", "status"},
        ):
            failures.append(
                f"{label}.kind: expected freshness, binding, replay, or status"
            )
        require_string(item, label, "artifact")
        if kind == "freshness":
            require_bool(item, label, "expect_fresh")
        elif kind == "binding":
            require_bool(item, label, "expect_match")
        elif kind == "replay":
            require_bool(item, label, "expect_replayed")
        elif kind == "status":
            expect_status = item.get("expect_status")
            expect_required = item.get("expect_required")
            if not is_string_enum(
                expect_status,
                {"active", "revoked", "unavailable"},
            ):
                failures.append(
                    f"{label}.expect_status: expected active, revoked, or unavailable"
                )
            require_bool(item, label, "expect_required")
            expected_failure_reason = item.get("expected_failure_reason")
            if expect_status == "revoked":
                if expected_failure_reason != "STATUS_REVOKED":
                    failures.append(
                        f"{label}.expected_failure_reason: expected STATUS_REVOKED"
                    )
            elif expect_status == "unavailable" and expect_required is True:
                if expected_failure_reason != "STATUS_UNAVAILABLE":
                    failures.append(
                        f"{label}.expected_failure_reason: expected STATUS_UNAVAILABLE"
                    )
            elif is_string_enum(expect_status, {"active", "unavailable"}) and (
                expect_status == "active" or expect_required is False
            ):
                if "expected_failure_reason" in item:
                    failures.append(
                        f"{label}.expected_failure_reason: must be absent for "
                        f"{expect_status} status with expect_required={expect_required}"
                    )
        if "max_age_seconds" in item:
            max_age_seconds = item.get("max_age_seconds")
            if (
                isinstance(max_age_seconds, bool)
                or not isinstance(max_age_seconds, int)
                or max_age_seconds < 0
            ):
                failures.append(
                    f"{label}.max_age_seconds: expected non-negative integer"
                )
        optional_string(item, label, "expected_failure_reason")
    return failures


def request_binding_selector_failures(case: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    if "request_binding" in case:
        binding = case["request_binding"]
        if (not isinstance(binding, dict) or set(binding) != {"required_contract"}
                or not isinstance(binding.get("required_contract"), str) or not binding["required_contract"]):
            failures.append("request_binding: expected a nonempty required_contract")
        for field in ("admission_request", "admission_receipt", "request_binding_manifest"):
            value = case_artifacts(case).get(field)
            if not isinstance(value, str) or not value:
                failures.append(f"request_binding requires artifacts.{field}")
            elif not usable_path_text(value):
                failures.append(f"artifacts.{field}: invalid local path")
    return failures


def case_envelope_failures(case: dict[str, Any]) -> list[str]:
    """Dependency-free checks for the case shape required before evaluation."""
    failures: list[str] = []
    required_fields = (
        "version",
        "profile",
        "case_id",
        "title",
        "category",
        "purpose",
        "artifacts",
        "expected",
    )
    for field in required_fields:
        if field not in case:
            failures.append(f"{field}: required")

    if case.get("version") != "vate-conformance-0.3":
        failures.append(
            "version: expected vate-conformance-0.3 "
            f"actual {case.get('version')}"
        )
    if case.get("profile") != PROFILE:
        failures.append(f"profile: expected {PROFILE} actual {case.get('profile')}")
    for field in ("case_id", "title", "purpose"):
        value = case.get(field)
        if not isinstance(value, str) or not value:
            failures.append(f"{field}: expected non-empty string")

    category = case.get("category")
    if not is_string_enum(category, {"positive", "negative", "linkage"}):
        failures.append(
            "category: expected one of ['linkage', 'negative', 'positive'] "
            f"actual {category}"
        )
    artifacts = case.get("artifacts")
    if not isinstance(artifacts, dict):
        failures.append("artifacts: expected object")
    else:
        for field in (
            "a2a_metadata",
            "admission_request",
            "admission_receipt",
            "policy_snapshot",
            "post_execution_receipt",
            "base_artifact",
        ):
            if field in artifacts and (
                not isinstance(artifacts.get(field), str)
                or not artifacts.get(field)
            ):
                failures.append(
                    f"artifacts.{field}: expected non-empty file-reference string"
                )
        if "mutation" in artifacts and not isinstance(
            artifacts.get("mutation"), dict
        ):
            failures.append("artifacts.mutation: expected object")

    expected = case.get("expected")
    if not isinstance(expected, dict):
        failures.append("expected: expected object")
        return failures
    should_execute = expected.get("should_execute")
    if not isinstance(should_execute, bool):
        failures.append("expected.should_execute: expected boolean")

    reason_codes = expected.get("reason_codes")
    if not isinstance(reason_codes, list):
        failures.append("expected.reason_codes: expected array")
    else:
        for index, reason_code in enumerate(reason_codes):
            if not isinstance(reason_code, str) or not reason_code:
                failures.append(
                    f"expected.reason_codes[{index}]: expected non-empty string"
                )

    checks = expected.get("checks")
    if not isinstance(checks, list):
        failures.append("expected.checks: expected array")
    else:
        for index, check in enumerate(checks):
            label = f"expected.checks[{index}]"
            if not isinstance(check, dict):
                failures.append(f"{label}: expected object")
                continue
            name = check.get("name")
            if not isinstance(name, str) or not name:
                failures.append(f"{label}.name: expected non-empty string")
            expected_value = check.get("expected")
            if not is_string_enum(
                expected_value,
                {"pass", "fail", "present", "absent"},
            ):
                failures.append(
                    f"{label}.expected: expected pass, fail, present, or absent"
                )

    if is_string_enum(category, {"positive", "negative"}):
        decision = expected.get("admission_decision")
        if not is_string_enum(decision, {"allow", "attenuate", "deny"}):
            failures.append(
                "expected.admission_decision: expected allow, attenuate, or deny"
            )
    elif category == "linkage":
        outcome = expected.get("post_execution_outcome")
        if not is_string_enum(
            outcome,
            {"success", "partial_success", "failed", "cancelled"},
        ):
            failures.append(
                "expected.post_execution_outcome: expected success, partial_success, "
                "failed, or cancelled"
            )
    failures.extend(request_binding_selector_failures(case))
    failures.extend(case_check_collection_failures(case))
    return failures


def fixture_check_name(case: dict[str, Any], fallback: str = "") -> str:
    category = "linkage" if case.get("category") == "linkage" else "fixture"
    case_id = case.get("case_id")
    key = case_id if isinstance(case_id, str) and case_id else fallback
    return f"corpus.{category}.{key}"


def load_corpus_case_records(
    corpus_root: Path,
    *,
    invalid_fixtures: dict[str, list[str]] | None = None,
    retain_case_metadata: bool = False,
    rejected_input_failures: list[str] | None = None,
    declared_cases: list[dict[str, Any]] | None = None,
    source_digests: dict[str, str] | None = None,
) -> tuple[list[tuple[Path, dict[str, Any]]], list[str]]:
    """Load corpus cases without allowing one bad case to escape as a traceback."""
    records: list[tuple[Path, dict[str, Any]]] = []
    failures: list[str] = []
    directory = corpus_root / "cases"
    try:
        # glob can silently omit entries when directory access fails.
        paths = sorted(p for p in directory.iterdir() if p.match("*.json"))
    except OSError as exc:
        return [], [f"corpus cases could not be listed: {display_path(directory)} ({type(exc).__name__})"]
    for case_path in paths:
        label = display_path(case_path)
        try:
            if not stat.S_ISREG(sources.info(case_path).st_mode):
                failures.append(f"corpus case {label}: expected regular file")
                continue
            raw = sources.read(case_path)
            if source_digests is not None:
                source_digests[label] = hashlib.sha256(raw).hexdigest()
            case = strict_json_loads(raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            failures.append(
                f"corpus case {label}: invalid strict JSON input "
                f"({type(exc).__name__}: {exc})"
            )
            continue
        if not isinstance(case, dict):
            failures.append(
                f"corpus case {label}: expected object, actual {type(case).__name__}"
            )
            continue
        if declared_cases is not None:
            # A rejected case still owns the paths it declares.
            declared_cases.append(case)
        envelope_failures = case_envelope_failures(case)
        if envelope_failures:
            if rejected_input_failures is not None:
                rejected_input_failures.extend(
                    f"corpus case {label}: {error}"
                    for error in sut_input_contract_failures(case, authoritative_only=True)
                )
            if invalid_fixtures is not None:
                invalid_fixtures.setdefault(fixture_check_name(case, label), []).extend(envelope_failures)
            failures.extend(
                f"corpus case {label}: {failure}"
                for failure in envelope_failures
            )
            # Keep the case identity and artifact selectors for a saved
            # bundle only if the rest of the envelope independently parses.
            if retain_case_metadata and "linkage_checks" in case:
                metadata = case.copy()
                del metadata["linkage_checks"]
                if not case_envelope_failures(metadata) and not sut_input_contract_failures(metadata):
                    records.append((case_path, metadata))
            continue
        records.append((case_path, case))
    return records, failures


def write_json(path: Path, data: dict[str, Any]) -> None:
    payload = json.dumps(data, allow_nan=False, indent=2, sort_keys=True) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as stream:
        stream.write(payload)


def pairing_string_array_failures(case_id: str, pairing: dict[str, Any], field: str) -> list[str]:
    value = pairing.get(field)
    if not isinstance(value, list):
        return [f"{case_id}.pairing.{field}: expected non-empty string array"]
    failures: list[str] = []
    if not value:
        failures.append(f"{case_id}.pairing.{field}: expected at least one field")
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item:
            failures.append(f"{case_id}.pairing.{field}[{index}]: expected non-empty string")
    string_items = [item for item in value if isinstance(item, str)]
    if len(set(string_items)) != len(string_items):
        failures.append(f"{case_id}.pairing.{field}: duplicate field names are not allowed")
    return failures


def corpus_pairing_failures(corpus_root: Path) -> list[str]:
    records, failures = load_corpus_case_records(corpus_root)
    return failures + loaded_pairing_failures(records)


def loaded_pairing_failures(case_records: list[tuple[Path, dict[str, Any]]]) -> list[str]:
    cases_by_id: dict[str, dict[str, Any]] = {}
    pairing_case_ids: list[str] = []
    pair_members: dict[str, set[str]] = {}
    failures: list[str] = []

    for case_path, case in case_records:
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or not case_id:
            failures.append(f"{display_path(case_path)}: missing string case_id")
            continue
        if case_id in cases_by_id:
            failures.append(f"case_id {case_id}: duplicate case id")
            continue
        cases_by_id[case_id] = case

    for case_id in sorted(cases_by_id):
        case = cases_by_id[case_id]
        pairing = case.get("pairing")
        if pairing is None:
            continue
        pairing_case_ids.append(case_id)
        if not isinstance(pairing, dict):
            failures.append(f"{case_id}.pairing: expected object")
            continue
        for field in PAIRING_REQUIRED_FIELDS:
            if field not in pairing:
                failures.append(f"{case_id}.pairing.{field}: required")
        for field in ("pair_id", "role", "paired_case_id", "mutation_axis"):
            value = pairing.get(field)
            if not isinstance(value, str) or not value:
                failures.append(f"{case_id}.pairing.{field}: expected non-empty string")
        role = pairing.get("role")
        if isinstance(role, str) and role not in PAIRING_ROLES:
            failures.append(f"{case_id}.pairing.role: expected one of {sorted(PAIRING_ROLES)}")
        category = case.get("category")
        if not is_string_enum(category, PAIRING_ROLES):
            failures.append(f"{case_id}.pairing.category: expected positive or negative case category")
        elif isinstance(role, str) and role in PAIRING_ROLES and role != category:
            failures.append(f"{case_id}.pairing.role: expected {category} to match case category")

        failures.extend(pairing_string_array_failures(case_id, pairing, "stable_fields"))
        failures.extend(pairing_string_array_failures(case_id, pairing, "mutated_fields"))
        stable_fields = pairing.get("stable_fields")
        mutated_fields = pairing.get("mutated_fields")
        if isinstance(stable_fields, list) and isinstance(mutated_fields, list):
            stable_set = {item for item in stable_fields if isinstance(item, str)}
            mutated_set = {item for item in mutated_fields if isinstance(item, str)}
            overlap = sorted(stable_set & mutated_set)
            if overlap:
                failures.append(f"{case_id}.pairing: stable_fields and mutated_fields overlap: {overlap}")
            forbidden_stable_fields = sorted(stable_set & PAIRING_FORBIDDEN_STABLE_FIELDS)
            if forbidden_stable_fields:
                failures.append(
                    f"{case_id}.pairing.stable_fields: fixture identity fields are not stable semantics: "
                    f"{forbidden_stable_fields}"
                )

        pair_id = pairing.get("pair_id")
        if isinstance(pair_id, str) and pair_id:
            pair_members.setdefault(pair_id, set()).add(case_id)

    for case_id in sorted(pairing_case_ids):
        pairing = cases_by_id[case_id].get("pairing")
        if not isinstance(pairing, dict):
            continue
        paired_case_id = pairing.get("paired_case_id")
        if not isinstance(paired_case_id, str) or not paired_case_id:
            continue
        if paired_case_id == case_id:
            failures.append(f"{case_id}.pairing.paired_case_id: must not point to itself")
            continue
        paired_case = cases_by_id.get(paired_case_id)
        if paired_case is None:
            failures.append(f"{case_id}.pairing.paired_case_id: unknown case_id {paired_case_id}")
            continue
        paired_pairing = paired_case.get("pairing")
        if not isinstance(paired_pairing, dict):
            failures.append(f"{case_id}.pairing.paired_case_id: paired case {paired_case_id} has no pairing object")
            continue
        if paired_pairing.get("paired_case_id") != case_id:
            failures.append(f"{case_id}.pairing: paired case {paired_case_id} does not point back")
        role = pairing.get("role")
        paired_role = paired_pairing.get("role")
        if (
            isinstance(role, str)
            and role in PAIRING_ROLES
            and isinstance(paired_role, str)
            and paired_role in PAIRING_ROLES
            and role == paired_role
        ):
            failures.append(f"{case_id}.pairing.role: paired case {paired_case_id} must use the opposite role")
        for field in ("pair_id", "mutation_axis", "stable_fields", "mutated_fields"):
            if paired_pairing.get(field) != pairing.get(field):
                failures.append(f"{case_id}.pairing.{field}: does not match paired case {paired_case_id}")

    for pair_id, members in sorted(pair_members.items()):
        if len(members) != 2:
            failures.append(f"pairing {pair_id}: expected exactly 2 cases, found {len(members)}")

    return failures


def iso_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_time(value: str) -> datetime:
    if RFC3339_TIMESTAMP_RE.fullmatch(value) is None:
        raise ValueError("timestamp must use the supported RFC3339 date-time form")
    normalized = value
    if normalized[10] == "t":
        normalized = normalized[:10] + "T" + normalized[11:]
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    # Python 3.10 accepts only 3 or 6 fractional digits. Pad the parser input
    # without changing the instant or the receipt's original timestamp text.
    normalized = re.sub(r"\.([0-9]{1,6})", lambda part: "." + part.group(1).ljust(6, "0"), normalized)
    return datetime.fromisoformat(normalized)


def try_parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = parse_time(value)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def b64url_encode_bytes(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def b64url_decode_text(value: Any) -> bytes | None:
    if not isinstance(value, str) or not value:
        return None
    if len(value) % 4 == 1:
        return None
    if any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for char in value):
        return None
    padding = "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(value + padding)
    except (binascii.Error, ValueError):
        return None


def sha256_value(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def digest_descriptor(value: Any) -> dict[str, str]:
    return {"alg": "sha-256", "value": sha256_value(value)}


def is_profile_hash(value: Any) -> bool:
    return isinstance(value, str) and PROFILE_HASH_RE.fullmatch(value) is not None


def profile_hash_failures(value: Any, *, label: str) -> list[str]:
    if is_profile_hash(value):
        return []
    return [f"{label} must be sha-256 followed by a lowercase 64-character hex digest"]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(sources.read(path)).hexdigest()


def display_path(path: Path, *, preserve_leaf: bool = False) -> str:
    # The submission's parent determines where its relative members live,
    # even if the file itself is a symlink into another directory.
    # Resolve external names too. A cyclic input still needs a label on
    # Python versions where resolve() raises instead of returning the path.
    try:
        resolved = sources.resolve(path.parent) / path.name if preserve_leaf else sources.resolve(path)
    except (OSError, RuntimeError, ValueError):
        return path.as_posix()
    try:
        return resolved.relative_to(ROOT).as_posix()
    except ValueError:
        return resolved.as_posix()


def case_artifacts(case: dict[str, Any]) -> dict[str, Any]:
    artifacts = case.get("artifacts")
    return artifacts if isinstance(artifacts, dict) else {}


def artifact_selector(case: dict[str, Any], key_or_path: str) -> str:
    artifacts = case_artifacts(case)
    rel = artifacts.get(key_or_path, key_or_path)
    if not isinstance(rel, str) or not rel:
        raise TypeError("artifact path must be a non-empty string")
    return rel


def resolve_artifact_path(case: dict[str, Any], key_or_path: str) -> Path:
    path = Path(artifact_selector(case, key_or_path))
    if path.is_absolute():
        return path
    return ROOT / path


class _ArtifactSelection(NamedTuple):
    field: str
    selector: str | None
    path: Path


class _SourceFailure(NamedTuple):
    message: str
    read_error: bool = False
    policy_rejected: bool = False


def _known_source_failure(failed: dict[Path, _SourceFailure], path: Path) -> _SourceFailure | None:
    failure = failed.get(path)
    if failure is not None:
        return failure
    # The manifest and the case may use different names for the same file.
    # Matching bytes alone do not establish file identity.
    for other, problem in failed.items():
        try:
            if sources.same_file(path, other):
                return problem
        except (OSError, ValueError):
            # Do not simplify "../" through a missing or linked directory.
            continue
    return None


def _remember_source_failure(failed: dict[Path, _SourceFailure], path: Path,
                             failure: _SourceFailure, *aliases: Path) -> _SourceFailure:
    """Keep the first read failure when another collector encounters that file."""
    for name in (path, *aliases):
        previous = _known_source_failure(failed, name)
        if previous is not None:
            failure = previous
            break
    for name in (path, *aliases):
        failed.setdefault(name, failure)
    return failure


# Only a synchronous reference run collects these failures. Keeping the scope
# here covers every selected source without reopening inputs or changing the
# comparison readers' return values. _run_corpus always restores its token.
_RUN_READ_ERRORS: ContextVar[list[str] | None] = ContextVar("run_read_errors", default=None)


def _record_run_read_failure(case: dict[str, Any], label: str, failure: _SourceFailure) -> None:
    errors = _RUN_READ_ERRORS.get()
    if errors is not None and failure.read_error:
        errors.append(f"{case['case_id']}.{label}: {failure.message}")


def _source_error_kind(exc: Exception) -> str:
    kind = type(exc).__name__
    if isinstance(exc, OSError) and exc.errno is not None:
        kind += ": " + errno.errorcode.get(exc.errno, f"errno {exc.errno}")
    return kind


def _source_io_failure(exc: OSError, operation: str) -> _SourceFailure:
    # Keep the artifact diagnostic stable whether a missing file was first
    # noticed during manifest construction or by the case reader.
    if isinstance(exc, (FileNotFoundError, NotADirectoryError)):
        return _SourceFailure("artifact missing", read_error=True)
    return _SourceFailure(f"cannot {operation} ({_source_error_kind(exc)})", read_error=True)


def _read_case_source(
    case: dict[str, Any], key_or_path: str,
) -> tuple[dict[str, Any] | None, bytes | None, _SourceFailure | None]:
    """Return the parsed object and the exact bytes from the same read."""
    if not isinstance(key_or_path, str) or not key_or_path:
        return None, None, _SourceFailure("artifact reference must be a non-empty string")
    try:
        path = resolve_artifact_path(case, key_or_path)
    except (TypeError, ValueError):
        return None, None, _SourceFailure("artifact reference is invalid")
    if not usable_path_text(str(path)):
        return None, None, _SourceFailure("artifact reference is invalid")
    try:
        if not stat.S_ISREG(sources.info(path).st_mode):
            return None, None, _SourceFailure("artifact must be a regular file")
        raw = sources.read(path)
        artifact = strict_json_loads(raw.decode("utf-8"))
    except JsonDepthError as exc:
        return None, None, _SourceFailure(str(exc))
    except OSError as exc:
        failure = _source_io_failure(exc, "read artifact")
        _record_run_read_failure(case, key_or_path, failure)
        return None, None, failure
    except ValueError:
        return None, None, _SourceFailure("artifact is not readable strict JSON")
    if not isinstance(artifact, dict):
        return None, None, _SourceFailure("artifact must be a JSON object")
    return artifact, raw, None


def read_case_artifact(
    case: dict[str, Any], key_or_path: str,
) -> tuple[dict[str, Any] | None, str | None]:
    review = _CASE_REVIEW.get()
    if review and case_artifacts(review.case) is case_artifacts(case):
        artifact, _, failure = review.read_source(key_or_path)
    else:
        artifact, _, failure = _read_case_source(case, key_or_path)
    return artifact, failure.message if failure else None


def case_artifact_sha256(case: dict[str, Any], key_or_path: str) -> str | None:
    _, raw, _ = _read_case_source(case, key_or_path)
    return hashlib.sha256(raw).hexdigest() if raw is not None else None


def load_artifact(case: dict[str, Any], key: str) -> dict[str, Any] | None:
    rel = case_artifacts(case).get(key)
    if not isinstance(rel, str) or not rel:
        return None
    artifact, _ = read_case_artifact(case, key)
    return artifact


def check_referenced_paths(
    case: dict[str, Any], *, for_output: bool = False,
    selections: list[_ArtifactSelection] | None = None,
) -> tuple[list[Path], list[str]]:
    """Collect the file selectors consumed by case checks.

    Do not recursively collect arbitrary ``artifact``, ``path`` or ``uri``
    strings: most such fields select JSON values or describe external evidence.
    Case aliases and direct paths use the evaluator's one-step resolver.
    """
    paths: list[Path] = []
    failures: list[str] = []

    def add_reference(key_or_path: Any, label: str) -> None:
        if not isinstance(key_or_path, str) or not key_or_path:
            failures.append(f"{label}: expected non-empty artifact reference")
            return
        try:
            path = resolve_artifact_path(case, key_or_path)
        except (TypeError, ValueError):
            failures.append(f"{label}: artifact path is invalid")
            return
        if not usable_path_text(str(path)):
            failures.append(f"corpus manifest artifact path could not be resolved: {label} (invalid local path)")
            return
        if for_output and not case_file_name(case_artifacts(case).get(key_or_path, key_or_path)):
            failures.append(f"{label}: expected a file name")
        paths.append(path)
        if selections is not None:
            selections.append(_ArtifactSelection(label, artifact_selector(case, key_or_path), path))

    check_reference_fields = {
        "integrity_checks": ("artifact",),
        "trust_checks": ("trust_bundle",),
        "jose_checks": ("proof_package", "detached_payload", "trust_bundle"),
        "policy_snapshot_checks": ("artifact",),
        "artifact_reference_checks": ("artifact",),
        "attenuation_checks": ("artifact",),
        "al2_context_checks": ("artifact",),
    }
    def checks(name: str) -> list[Any]:
        items = case.get(name)
        return items if isinstance(items, list) else []

    for collection, fields in check_reference_fields.items():
        for index, check in enumerate(checks(collection)):
            for field in fields:
                add_reference(
                    check.get(field) if isinstance(check, dict) else None,
                    f"{collection}[{index}].{field}",
                )
    for index, check in enumerate(checks("linkage_checks")):
        # Other linkage kinds use the already loaded receipt objects; their
        # optional annotation fields are not file selectors.
        if isinstance(check, dict) and check.get("kind") == "admission_digest":
            add_reference(
                check.get("artifact", "admission_receipt"),
                f"linkage_checks[{index}].artifact",
            )

    # Policy snapshot preflight reads these named source slots (including the
    # default) with read_case_artifact. Artifact-reference checks instead use
    # the registered receipt/request/metadata objects already collected above.
    for index, check in enumerate(checks("policy_snapshot_checks")):
        if not isinstance(check, dict):
            continue
        references = check.get(
            "reference_paths", [{"artifact": "admission_receipt"}]
        )
        if not isinstance(references, list):
            continue
        for reference_index, reference in enumerate(references):
            add_reference(
                reference.get("artifact") if isinstance(reference, dict) else None,
                f"policy_snapshot_checks[{index}].reference_paths[{reference_index}].artifact",
            )

    return paths, failures


def referenced_paths(
    case: dict[str, Any], *, include_binding_members: bool = True, review: _CaseReview | None = None,
    selections: list[_ArtifactSelection] | None = None,
) -> tuple[list[Path], list[str]]:
    """Hash declared files as well as direct paths selected by checks."""
    paths: list[Path] = []
    failures: list[str] = []
    for key, value in case_artifacts(case).items():
        if isinstance(value, str):
            if not key:
                failures.append(f"artifacts.{key}: expected non-empty artifact reference")
            elif not value:
                failures.append(f"artifacts.{key}: artifact path is invalid")
            elif not usable_path_text(value):
                failures.append(f"corpus manifest artifact path could not be resolved: artifacts.{key} (invalid local path)")
            else:
                path = resolve_artifact_path(case, key)
                paths.append(path)
                if selections is not None:
                    selections.append(_ArtifactSelection(f"artifacts.{key}", value, path))
    selected, errors = check_referenced_paths(case, selections=selections)
    paths.extend(selected)
    failures.extend(errors)
    if include_binding_members and "request_binding" in case:
        member_paths, member_failures = request_binding_referenced_paths(case, review=review)
        paths.extend(member_paths)
        failures.extend(member_failures)
        if selections is not None:
            # Members use the binding manifest's own bounded relative-path
            # contract, not the checkout origin of a case source selector.
            selections.extend(_ArtifactSelection("request_binding_manifest member", None, path)
                              for path in member_paths)
    return paths, failures


def request_binding_referenced_paths(
    case: dict[str, Any], *, review: _CaseReview | None = None,
) -> tuple[list[Path], list[str]]:
    """Include local preimages read through the selected binding manifest."""
    paths: list[Path] = []
    failures: list[str] = []
    manifest_reference = case_artifacts(case).get("request_binding_manifest")
    if not isinstance(manifest_reference, str) or not manifest_reference:
        return [], ["request_binding_manifest: requires artifacts.request_binding_manifest"]
    if not usable_path_text(manifest_reference):
        return [], ["artifacts.request_binding_manifest: invalid local path"]
    try:
        manifest_path = resolve_artifact_path(case, "request_binding_manifest")
        adapter = request_binding_support()
        read = review.read_fixture if review else lambda path: sources.strict_read(path, adapter)
        for entry in adapter.manifest_entries(manifest_path, read=read):
            # Match load_manifest: resolve the member beside the path used to
            # open the manifest, before corpus_manifest normalizes/deduplicates.
            member_path = manifest_path.parent / entry["path"]
            if review is not None:
                review.members.add(member_path)
            # Preserve the adapter's bounded regular-file / no-symlink read.
            # Digest correspondence remains an evaluation check; the manifest
            # must bind changed bytes even when that check fails.
            try:
                read(member_path)
            except (OSError, ValueError) as exc:
                reason = binding_io_reason(exc) if isinstance(exc, OSError) else str(exc)
                failures.append(f"request_binding_manifest: unreadable member {entry['path']} ({reason})")
            else:
                paths.append(member_path)
    except (OSError, ValueError, TypeError) as exc:
        reason = binding_io_reason(exc) if isinstance(exc, OSError) else str(exc)
        failures.append(f"request_binding_manifest: invalid local artifact manifest ({reason})")
    return paths, failures


def policy_snapshot_reference_contract_failures(
    case: dict[str, Any],
) -> list[str]:
    failures: list[str] = []
    for check_index, check in enumerate(case.get("policy_snapshot_checks", [])):
        if not isinstance(check, dict):
            continue
        reference_paths = check.get(
            "reference_paths",
            [
                {
                    "artifact": "admission_receipt",
                    "path": "policy.policy_snapshot",
                }
            ],
        )
        if not isinstance(reference_paths, list):
            continue
        for reference_index, reference in enumerate(reference_paths):
            if not isinstance(reference, dict):
                continue
            label = (
                f"policy_snapshot_checks[{check_index}]"
                f".reference_paths[{reference_index}]"
            )
            source_name = reference.get("artifact")
            source, source_failure = read_case_artifact(case, source_name)
            if source_failure:
                failures.append(
                    f"{label}: {source_name}: {source_failure}"
                )
                continue
            reference_path = reference.get("path")
            if not isinstance(reference_path, str) or not reference_path:
                failures.append(f"{label}.path: expected non-empty string")
                continue
            try:
                snapshot_ref = get_path(source, reference_path)
            except (KeyError, IndexError, TypeError, ValueError):
                failures.append(f"{label}: reference path missing")
                continue
            if not isinstance(snapshot_ref, dict):
                failures.append(
                    f"{label}: reference path must resolve to an object"
                )
    return failures


def corpus_json_files(root: Path) -> tuple[set[Path], set[str]]:
    """List the same names for hashing and output protection, including dangling links."""
    files: set[Path] = set()
    failures: set[str] = set()
    pending = [root]
    while pending:
        directory = pending.pop()
        try:
            # Path.rglob can silently skip a directory on a read error.
            with os.scandir(directory) as entries:
                for entry in entries:
                    path = directory / entry.name
                    if path.match("*.json"):
                        files.add(path)
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(path)
        except OSError as exc:
            failures.add(
                f"corpus directory could not be listed: {display_path(directory)} ({type(exc).__name__})"
            )
    return files, failures


class _CaseReview:
    """Record one case's reads separately from its verdict.

    Ordinary cases and purchases share failed corpus reads. Only a
    purchase selects inputs for the independent binding assessment.

    An I/O error belongs to the selected file. A refusal to follow a final
    link belongs only to the strict reader. JSON content errors are findings
    of the reader that parsed the bytes, not failures to obtain the bytes.
    """

    def __init__(self, case: dict[str, Any], failed: dict[Path, _SourceFailure]):
        self.case = case
        self.paths = {name: resolve_artifact_path(case, name)
                      for name, value in case_artifacts(case).items() if usable_path_text(value)}
        self.members: set[Path] = set()
        self.failed = failed
        self.refused: dict[Path, _SourceFailure] = {}
        self.invalid: dict[str, _SourceFailure] = {}
        self.observed: dict[str, Path] = {}
        self.roles = {"admission_request"} if "request_binding" in case else set()
        self.inputs: set[str] = set()
        self.reference = False

        # Selection precedes evaluation. Replay a failed submission read
        # only when the ordered evaluator actually needs that file.
        self.manifest_error: str | None = None
        self.receipt_path_errors: list[str] = []
        self.submitted_io: dict[Path, OSError] = {}
        self.submitted_errors: list[str] = []

    def unavailable(self, path: Path, *, strict: bool = False) -> _SourceFailure | None:
        if strict and path in self.refused:
            return self.refused[path]
        failure = _known_source_failure(self.failed, path)
        if strict and failure and sources.is_link(path):
            # An earlier reader may have followed a dangling link. Restoring
            # its target would still leave this strict input unusable.
            failure = _SourceFailure(request_binding_support().LINK_REFUSAL, read_error=True, policy_rejected=True)
            self.refused[path] = failure
        return failure

    def read_source(self, name: str) -> tuple[dict[str, Any] | None, bytes | None, _SourceFailure | None]:
        if not isinstance(name, str) or not name:
            return _read_case_source(self.case, name)
        try:
            path = resolve_artifact_path(self.case, name)
        except (TypeError, ValueError):
            path = None
        if path is not None:
            failure = self.unavailable(path)
            if failure:
                _record_run_read_failure(self.case, name, failure)
                return None, None, failure
        obj, raw, failure = _read_case_source(self.case, name)
        if not failure and path is not None and _RUN_READ_ERRORS.get() is not None:
            self.observed[name] = path
        if failure:
            if failure.read_error and path is not None:
                failure = _remember_source_failure(self.failed, path, failure)
            else:
                self.invalid[name] = failure
        return obj, raw, failure

    def read_fixture(self, path: Path) -> bytes:
        failure = self.unavailable(path, strict=True)
        if failure:
            raise request_binding_support().UnavailableFixture(path, failure.message, failure.policy_rejected)
        try:
            return sources.strict_read(path, request_binding_support())
        except OSError as exc:
            # A descriptor or stream error need not include its filename.
            if not exc.filename:
                exc.filename = str(path)
            refused = isinstance(exc, request_binding_support().FinalSymlinkError)
            failure = _SourceFailure(binding_io_reason(exc), read_error=True, policy_rejected=refused)
            if refused:
                self.refused.setdefault(path, failure)
            else:
                _remember_source_failure(self.failed, path, failure)
            raise

    def remember_submission_error(self, path: Path, exc: OSError) -> None:
        # Errors from fstat or stream.read need not carry a filename.
        if not exc.filename:
            exc.filename = str(path)
        self.submitted_io.setdefault(path, sources.copy_exception(exc))

    def read_submitted(self, path: Path) -> bytes:
        if path in self.submitted_io:
            raise sources.copy_exception(self.submitted_io[path])
        try:
            return sources.strict_read(path, request_binding_support())
        except OSError as exc:
            self.remember_submission_error(path, exc)
            raise

    def select_reference(self) -> None:
        self.reference = True
        self.roles.update(("admission_receipt", "request_binding_manifest"))

    def problems(self) -> list[_SourceFailure]:
        """Attribute failures to the roles this purchase actually uses."""
        failures = {name: self.invalid[name] for name in self.inputs if name in self.invalid}
        for name, path in self.selected_paths().items():
            strict = name in self.roles or self.reference
            failure = self.unavailable(path, strict=strict)
            if failure:
                failures[name] = failure
        return [problem._replace(message=f"{name}: {problem.message}")
                for name, problem in sorted(failures.items())]

    def selected_paths(self) -> dict[str, Path]:
        selected = {name: self.paths[name] for name in self.roles | self.inputs if name in self.paths}
        if self.reference:
            for member in self.members:
                selected[f"request_binding_manifest member {member.name}"] = member
        return selected

    def changes(self, changed: set[str]) -> list[str]:
        if not changed:
            return []
        return sorted(name for name, path in self.selected_paths().items() if display_path(path) in changed)


# Nested fixture checks use the ordinary artifact reader. Observe their
# reads for this case only, including references under a different name.
_CASE_REVIEW: ContextVar[_CaseReview | None] = ContextVar("case_review", default=None)


@contextmanager
def _observe_case_reads(review: _CaseReview | None) -> Iterator[None]:
    token = _CASE_REVIEW.set(review)
    try:
        yield
    finally:
        _CASE_REVIEW.reset(token)


class _CorpusSnapshot:
    """Keep one set of case definitions and its manifest for this invocation."""

    def __init__(self, root: Path, *, verifying: bool = False):
        # Resolve the display name once, but retain the caller's path for I/O.
        # Non-strict resolution can erase a missing/non-directory component
        # before ../; it must not turn an unreadable route into a valid corpus.
        # Case artifact selectors retain their separate origin/link checks.
        self.root = root
        self.name = root.name
        root_failures = []
        try:
            self.name = sources.resolve(root).name
        except (OSError, RuntimeError, ValueError) as exc:
            root_failures.append(
                f"corpus root could not be resolved: {root.as_posix()} ({_source_error_kind(exc)})")
        self.invalid: dict[str, list[str]] = {}
        self.declarations: list[dict[str, Any]] = []
        self.rejected_inputs: list[str] = []
        self.case_digests: dict[str, str] = {}
        self.records, self.load_failures = load_corpus_case_records(
            root, invalid_fixtures=self.invalid, retain_case_metadata=verifying,
            declared_cases=self.declarations, rejected_input_failures=self.rejected_inputs,
            source_digests=self.case_digests,
        )
        self.load_failures[:0] = root_failures
        # Corpus I/O failures follow the file for this invocation. Selection,
        # strict-reader refusals and submitted inputs belong to each purchase.
        self.read_failures: dict[Path, _SourceFailure] = {}
        self.bindings = {key: _CaseReview(case, self.read_failures)
                         for key, case in independent_binding_cases(self.declarations).items()}
        self.selection_failures: list[str] = []
        self.manifest, self.digest, self.manifest_failures = _build_corpus_manifest(self)

    def review_for(self, case: dict[str, Any]) -> _CaseReview:
        # Only unambiguous purchases can own submitted rows. Other cases
        # still contribute observations about the same physical inputs.
        key = case.get("case_id")
        return ((self.bindings.get(key) if isinstance(key, str) else None)
                or _CaseReview(case, self.read_failures))

    def input_failures(self) -> list[str]:
        return self.rejected_inputs + loaded_sut_input_failures(self.records)


def corpus_manifest(
    corpus_root: Path,
) -> tuple[list[dict[str, str]], dict[str, str], list[str]]:
    snapshot = _CorpusSnapshot(corpus_root)
    return snapshot.manifest, snapshot.digest, snapshot.manifest_failures


def _select_binding_members(acquired: sources.Sources, path: Path) -> None:
    """Select safe local names, including siblings after an invalid entry.

    Selection grants no validity: the adapter independently checks the exact
    envelope, ordered entries and digests when it consumes these bytes.
    """
    adapter = request_binding_support()
    acquired.select(path)
    try:
        raw = sources.strict_read(path, adapter)
        value = strict_json_loads(raw.decode("utf-8"))
    except (OSError, ValueError, TypeError):
        return
    entries = value.get("artifacts") if isinstance(value, dict) else None
    if not isinstance(entries, list):
        return
    for entry in entries:
        name = entry.get("path") if isinstance(entry, dict) else None
        if not isinstance(name, str) or not adapter.FILE_RE.fullmatch(name):
            continue
        member = path.parent / name
        acquired.select(member)
        try:
            sources.strict_read(member, adapter)
        except (OSError, ValueError):
            pass


def _select_submission(acquired: sources.Sources, path: Path, *, verifying: bool) -> None:
    acquired.select(path, contents=True)
    acquired.select(path.parent)
    try:
        value = read_json(path)
    except (OSError, ValueError):
        return
    rows = value.get("results") if isinstance(value, dict) else None
    if not isinstance(rows, list):
        return
    purchases = independent_binding_cases(acquired.snapshot.declarations)
    cases = {case["case_id"]: case for _, case in acquired.snapshot.records}
    default, _ = default_sut_artifact_mode(value)
    for row in rows:
        if not isinstance(row, dict):
            continue
        key = row.get("case_id")
        purchase = isinstance(key, str) and key in purchases
        mode, _ = effective_artifact_mode(row, default)
        inspect_generated = verifying or mode == SUT_ARTIFACT_MODE_GENERATED
        case = cases.get(key) if isinstance(key, str) else None
        selected_names = (generated_receipt_names(case) if case is not None
                          else GENERATED_ARTIFACT_NAMES)
        generated = row.get("generated_artifacts")
        refs = ({name: ref for name, ref in generated.items() if name in selected_names}
                if inspect_generated and isinstance(generated, dict) else {})
        if purchase and "request_binding_artifacts" in row:
            refs["request_binding_artifacts"] = row["request_binding_artifacts"]
        strict_admission = generated_admission_needs_binding_reader(case, row, declared_purchase=purchase)
        if strict_admission and refs:
            request_binding_support()
        for name, ref in refs.items():
            if not isinstance(ref, dict):
                continue
            strict = (name == "request_binding_artifacts"
                      or name == "admission_receipt" and strict_admission)
            # Use exactly the reader's path policy. Resolving a strict
            # reference permissively first would read a rejected link target.
            selected, _ = resolve_sut_generated_artifact_path(
                ref, path, str(name), reject_symlinks=strict or case is None, require_file=False)
            if selected is None:
                continue
            acquired.select(selected)
            if strict:
                try:
                    sources.strict_read(selected, request_binding_support())
                except (OSError, ValueError):
                    pass
            else:
                acquired.select(selected, contents=True, limit=MAX_GENERATED_ARTIFACT_BYTES)
            if name == "request_binding_artifacts":
                _select_binding_members(acquired, selected)


@contextmanager
def prepared_inputs(
    corpus_root: Path, sut_results_path: Path | None = None, *,
    reports: tuple[Path, ...] = (), verifying: bool = False,
) -> Iterator[_CorpusSnapshot]:
    """Acquire one input graph, then prohibit new filesystem observations."""
    with sources.invocation() as acquired:
        snapshot = _CorpusSnapshot(corpus_root, verifying=verifying)
        acquired.snapshot = snapshot
        if any("request_binding" in case for case in snapshot.declarations):
            request_binding_support()
        for path in snapshot.read_failures:
            acquired.select(path)
        for path in (corpus_root, corpus_root / "cases",
                     corpus_root / "conformance-case.schema.json",
                     corpus_root / CORPUS_INDEX_FILENAME, *reports):
            acquired.select(path, contents=path in reports or path.name == CORPUS_INDEX_FILENAME)
        for path, _ in snapshot.records:
            acquired.select(path)
        for case in snapshot.declarations:
            # referenced_paths is the common selector for index/run/compare/
            # verify. In particular, mutation objects never name files.
            paths, _ = referenced_paths(case, review=snapshot.review_for(case))
            for path in paths:
                acquired.select(path, contents=True)
            for name, value in case_artifacts(case).items():
                if usable_path_text(value):
                    acquired.select(resolve_artifact_path(case, name))
            if "request_binding" in case:
                for name in ("admission_request", "admission_receipt", "request_binding_manifest"):
                    value = case_artifacts(case).get(name)
                    if usable_path_text(value):
                        path = resolve_artifact_path(case, name)
                        acquired.select(path)
                        if name == "request_binding_manifest":
                            _select_binding_members(acquired, path)
                        else:
                            try:
                                sources.strict_read(path, request_binding_support())
                            except (OSError, ValueError):
                                pass
        if sut_results_path is not None:
            _select_submission(acquired, sut_results_path, verifying=verifying)
        with acquired.judge():
            yield snapshot


def make_corpus_index(corpus_root: Path) -> dict[str, Any]:
    with prepared_inputs(corpus_root) as snapshot:
        return _make_corpus_index(snapshot)


def verify_report_bundle(
    corpus_root: Path, conformance_report_path: Path, implementation_report_path: Path,
    sut_results_path: Path | None,
) -> dict[str, Any]:
    with prepared_inputs(corpus_root, sut_results_path, verifying=True,
                         reports=(conformance_report_path, implementation_report_path)) as snapshot:
        report = _verify_report_bundle(snapshot, conformance_report_path,
                                      implementation_report_path, sut_results_path)
        acquired = sources.ACTIVE.get()
        acquired.incomplete |= bool(snapshot.invalid or snapshot.load_failures
                                    or snapshot.manifest_failures or snapshot.input_failures())
        acquired.incomplete |= any(not check["pass"] and check["name"].endswith((".read", ".json"))
                                   for check in report["checks"])
        return report


def _other_linked_definition(raw: bytes, digest: str, linked: dict[str, str]) -> str | None:
    """Recognize another possible definition without following any of its references."""
    try:
        value = strict_json_loads(raw.decode("utf-8"))
    except ValueError:
        return None
    if isinstance(value, dict):
        key = value.get("case_id")
        if (isinstance(key, str) and key in linked and linked[key] != digest
                and not case_envelope_failures(value)):
            return key
    return None


def _artifact_selection_failures(
    selected: list[tuple[str, _ArtifactSelection]],
) -> tuple[dict[str, list[str]], set[str]]:
    """Bind each case selector to one manifest coordinate.

    Invocation paths may locate the checkout or corpus through aliases. They
    cannot authorize links written into a case's absolute or relative source
    selector: the manifest records the files, not that mutable mapping.
    Internal files use checkout-relative selectors without leaving ROOT;
    external files use absolute selectors. The manifest uses the same two
    origins. Neither installation spelling nor other listed files may change
    which manifest row a case selects. Binding members retain their separate
    manifest-relative contract.
    """
    def label(path: Path) -> str:
        # Preserve the selector spelling: resolving it would hide the link.
        try:
            return path.relative_to(ROOT).as_posix()
        except ValueError:
            return path.as_posix()

    failures: dict[str, list[str]] = {}
    inspection_failures: set[str] = set()
    system_parents: set[Path] = set()
    # macOS exposes shared system directories through these root aliases,
    # including when only an external artifact lives there. They do not
    # choose a case-specific source. Keep the exact OS target requirement.
    if sys.platform == "darwin":
        for name in ("tmp", "var"):
            alias = Path("/") / name
            try:
                if (stat.S_ISLNK(sources.info(alias, follow=False).st_mode)
                        and sources.resolve(alias) == Path("/private") / name):
                    system_parents.add(alias)
            except (OSError, RuntimeError, ValueError):
                pass
    for case_id, selection in selected:
        path = selection.path
        selector = selection.selector
        if selector is not None:
            origin_failure = None
            if not Path(selector).is_absolute():
                depth = 0
                for part in Path(selector).parts:
                    depth += -1 if part == ".." else 1
                    if depth < 0:
                        origin_failure = (
                            "relative selector leaves checkout ROOT; use a ROOT-relative path "
                            "that stays inside the checkout, or the external file's real absolute path"
                        )
                        break
            else:
                # Use the same resolved coordinate as display_path/manifest.
                # A system alias such as /tmp may still locate an internal file.
                try:
                    sources.resolve(path).relative_to(ROOT)
                except (OSError, RuntimeError, ValueError):
                    pass  # Unreadable paths retain their acquisition diagnostics.
                else:
                    origin_failure = (
                        "absolute selector names a file inside checkout ROOT; "
                        f"use the ROOT-relative path {display_path(path)!r}"
                    )
            if origin_failure:
                failures.setdefault(case_id, []).append(
                    f"case artifact origin is invalid for case {case_id!r}: "
                    f"{selection.field}={selector!r}: {origin_failure}; rebuild the corpus index"
                )
        # Check links independently, including selectors with an origin error:
        # the new origin rule must not hide the linked-artifact diagnostic.
        for component in (path, *path.parents):
            try:
                if not stat.S_ISLNK(sources.info(component, follow=False).st_mode):
                    continue
                # Resolve the parent only: ordinary ../ may occur in a path, but
                # resolving this component would erase the link being checked.
                physical_name = sources.resolve(component.parent) / component.name
                if component != path and physical_name in system_parents:
                    continue
                message = (
                    f"case artifact uses a symbolic link for case {case_id!r}: "
                    f"{selection.field}: {label(path)} (link: {label(component)}); "
                    "select the intended regular file directly or replace the link, then rebuild the corpus index"
                )
            except (OSError, RuntimeError, ValueError) as exc:
                inspection_failures.add(
                    f"case artifact path could not be inspected for case {case_id!r}: "
                    f"{label(path)} ({type(exc).__name__})")
                # Acquisition failures retain the existing per-case run
                # diagnostics. They are not evidence of a forbidden selector.
                continue
            failures.setdefault(case_id, []).append(message)
            break
    return ({key: list(dict.fromkeys(messages)) for key, messages in failures.items()},
            inspection_failures)


def _build_corpus_manifest(
    snapshot: _CorpusSnapshot,
) -> tuple[list[dict[str, str]], dict[str, str], list[str]]:
    corpus_root = snapshot.root
    index = corpus_root / CORPUS_INDEX_FILENAME
    paths: set[Path] = set()
    selected_artifacts: list[tuple[str, _ArtifactSelection]] = []
    files, failures = corpus_json_files(corpus_root)
    unreadable = snapshot.read_failures
    # Never follow an index link when identifying the file to exclude.
    corpus_index_path = Path(os.path.realpath(corpus_root)) / CORPUS_INDEX_FILENAME
    index_info = None
    try:
        index_info = index.lstat()
        if stat.S_ISLNK(index_info.st_mode):
            failures.add(f"corpus index must not be a symbolic link: {display_path(index)}")
    except FileNotFoundError:
        pass
    except OSError as exc:
        failures.add(f"corpus index path could not be resolved: {exc}")

    def add_manifest_path(path: Path, *, case_input: bool = False) -> None:
        try:
            resolved = path.resolve()
        except (OSError, ValueError, RuntimeError) as exc:
            if isinstance(exc, OSError):
                _remember_source_failure(unreadable, path, _source_io_failure(exc, "resolve corpus file"))
            failures.add(
                "corpus manifest artifact path could not be resolved: "
                f"{path.as_posix()!r} ({_source_error_kind(exc)})"
            )
            return
        inspection_failure = None
        try:
            info = resolved.stat()
        except (OSError, ValueError) as exc:
            if isinstance(exc, OSError):
                inspection_failure = _remember_source_failure(
                    unreadable, path, _source_io_failure(exc, "inspect corpus file"), resolved)
            info = None
        # resolve() alone misses hard links and alternate spellings on
        # case-insensitive volumes. Retain the name check for a missing index.
        if resolved == corpus_index_path or (
            index_info is not None and info is not None and os.path.samestat(index_info, info)
        ):
            if case_input:
                failures.add(
                    "corpus index cannot be used as a case artifact: "
                    f"{display_path(resolved)} (self-referential digest)"
                )
            else:
                failures.add(
                    f"corpus file aliases the index: {display_path(path, preserve_leaf=True)} "
                    "(self-referential digest)"
                )
            return
        if info is None or not stat.S_ISREG(info.st_mode):
            reason = f" ({inspection_failure.message})" if inspection_failure else ""
            failures.add(
                "corpus manifest artifact is not a readable regular file: "
                f"{display_path(resolved)}{reason}"
            )
            return
        paths.add(resolved)

    for path in files:
        if path != index:
            add_manifest_path(path)
    failures.update(snapshot.load_failures)
    for _, case in snapshot.records:
        review = snapshot.review_for(case)
        selections: list[_ArtifactSelection] = []
        case_paths, reference_failures = referenced_paths(case, review=review, selections=selections)
        selected_artifacts.extend((case["case_id"], selection) for selection in selections)
        failures.update(reference_failures)
        with _observe_case_reads(review):
            failures.update(policy_snapshot_reference_contract_failures(case))
        for path in case_paths:
            add_manifest_path(path, case_input=True)

    # A resolved path under cases/ fixes the selection. For links elsewhere
    # the manifest hashes the targets, not the link. Switching between two
    # already listed definitions of one ID could otherwise change a grade
    # without changing the digest. Check only IDs selected through links.
    linked = {}
    for path, case in snapshot.records:
        if Path(os.path.realpath(path)) != corpus_index_path.parent / "cases" / path.name:
            selected = snapshot.case_digests.get(display_path(path))
            if selected is not None:
                linked[case["case_id"]] = selected

    manifest: list[dict[str, str]] = []
    for path in sorted(paths, key=display_path):
        try:
            if linked and display_path(path) not in snapshot.case_digests:
                raw = sources.read(path)
                digest = hashlib.sha256(raw).hexdigest()
                conflict = _other_linked_definition(raw, digest, linked)
                if conflict is not None:
                    failures.add(
                        f"ambiguous linked case {conflict!r}: another definition in the "
                        f"corpus manifest at {display_path(path)}"
                    )
            else:
                digest = sha256_file(path)
        except OSError as exc:
            _remember_source_failure(unreadable, path, _source_io_failure(exc, "hash corpus file"))
            failures.add(
                "corpus manifest artifact could not be hashed: "
                f"{display_path(path)} ({_source_error_kind(exc)})"
            )
            continue
        manifest.append({"path": display_path(path), "sha256": digest})
    selections, inspection_failures = _artifact_selection_failures(selected_artifacts)
    failures.update(inspection_failures)
    snapshot.selection_failures = sorted({error for errors in selections.values() for error in errors})
    failures.update(snapshot.selection_failures)
    for _, case in snapshot.records:
        if case["case_id"] in selections:
            snapshot.invalid.setdefault(fixture_check_name(case), []).extend(selections[case["case_id"]])
    # Reading cases/ can follow a directory link that the scan deliberately
    # skips. Every definition used must already be covered by the normal
    # manifest rules, with the same raw bytes we parsed.
    hashed = {item["path"]: item["sha256"] for item in manifest}
    for name, expected in snapshot.case_digests.items():
        if name not in hashed:
            failures.add(f"case definition missing from corpus manifest: {name}")
        elif hashed[name] != expected:
            failures.add(f"case definition changed while building corpus manifest: {name}")
    return manifest, digest_descriptor(manifest), sorted(failures)


def case_index_entry(case_path: Path, case: dict[str, Any] | None = None) -> dict[str, Any]:
    if case is None:
        case = read_json(case_path)
    expected = case.get("expected", {})
    expected_reason_codes = [str(code) for code in expected.get("reason_codes", [])]
    if case["category"] == "linkage":
        expected_outcome_value = str(expected.get("post_execution_outcome", "missing"))
    else:
        expected_outcome_value = str(
            expected.get("admission_decision", expected.get("post_execution_outcome", "missing"))
        )
    entry = {
        "case_id": case["case_id"],
        "path": display_path(case_path),
        "category": case["category"],
        "title": case.get("title", case["case_id"]),
        "expected_outcome": expected_outcome_value,
        "expected_should_execute": expected_should_execute(case),
        "expected_primary_reason_code": primary_reason_code(expected_reason_codes),
        "expected_reason_codes": expected_reason_codes,
        "validation_focus": case.get("validation_focus", []),
        "artifacts": case_artifacts(case),
    }
    if "pairing" in case:
        entry["pairing"] = case["pairing"]
    if "sut_inputs" in case:
        entry["sut_inputs"] = case["sut_inputs"]
    return entry


def category_counts(cases: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for case in cases:
        category = str(case["category"])
        counts[category] = counts.get(category, 0) + 1
    return dict(sorted(counts.items()))


def prepare_fixture_bases(snapshot: _CorpusSnapshot, *, comparing: bool = False) -> dict[str, _FixtureBasis]:
    """Only a checked pair and its resolved selectors may be used for grading."""
    bases = {}
    invalid = snapshot.invalid
    for _, case in snapshot.records:
        check_name = fixture_check_name(case)
        if check_name in invalid:
            continue
        contract_errors = sut_input_contract_failures(case)
        if contract_errors:
            invalid[check_name] = contract_errors
            continue
        review = snapshot.review_for(case)
        with _observe_case_reads(review):
            basis, errors = load_fixture_inputs(case, review=review)
            if case["category"] == "linkage":
                errors = _evaluate_fixture(basis, errors, review=review)["failures"]
            else:
                # A failed reference run can still be indexed and verified.
                # Gate only the inputs shared with the submitted comparison.
                admission, post = basis.admission, basis.post
                errors.extend(_observe_linkage(basis, warn=True)[1])
                if case.get("jose_checks") or case["expected"]["checks"]:
                    jose_results, input_errors = evaluate_jose_checks(case)
                    errors.extend(input_errors)
                    errors.extend(named_check_failures(
                        case, admission, post, load_artifact(case, "a2a_metadata"), jose_results))
                errors.extend(evaluate_al2_context_checks(case))
                errors.extend(reason_code_order_failures(
                    case["expected"]["reason_codes"], expected_outcome(case), label="expected_reason_codes"))
                if comparing and admission is not None:
                    errors.extend(admission_expectation_failures(case, admission, "admission_receipt"))
                if "request_binding" in case and admission is not None:
                    errors.extend(binding_comparison_failures(case, admission, review=review))
        if errors:
            invalid[check_name] = errors
        elif comparing:
            bases[case["case_id"]] = basis
    return bases


def fixture_diagnostics(invalid: dict[str, list[str]]) -> list[str]:
    return [f"{name}: {error}" for name, errors in invalid.items() for error in errors]


def _make_corpus_index(snapshot: _CorpusSnapshot) -> dict[str, Any]:
    corpus_root = snapshot.root
    cases_dir = corpus_root / "cases"
    if not sources.is_dir(cases_dir):
        raise RuntimeError(
            f"corpus cases directory is missing: {display_path(cases_dir)}"
        )
    case_records, invalid = snapshot.records, snapshot.invalid
    if snapshot.load_failures:
        case_load_failures = snapshot.load_failures + fixture_diagnostics(invalid)
        raise RuntimeError(
            "invalid corpus case input:\n- " + "\n- ".join(case_load_failures)
        )
    if not case_records:
        raise RuntimeError("no conformance case files found")
    pairing_failures = loaded_pairing_failures(case_records)
    if pairing_failures:
        raise RuntimeError("invalid corpus pairing metadata:\n- " + "\n- ".join(pairing_failures))
    input_contract_failures = snapshot.input_failures()
    if input_contract_failures:
        raise RuntimeError(
            "invalid corpus SUT input contract:\n- " + "\n- ".join(input_contract_failures)
        )
    cases = [case_index_entry(path, case) for path, case in case_records]
    manifest, digest = snapshot.manifest, snapshot.digest
    if snapshot.manifest_failures:
        raise RuntimeError("invalid corpus manifest:\n- " + "\n- ".join(snapshot.manifest_failures))
    prepare_fixture_bases(snapshot)
    if invalid:
        raise RuntimeError("invalid fixture basis:\n- " + "\n- ".join(fixture_diagnostics(invalid)))
    return {
        "version": CORPUS_INDEX_VERSION,
        "profile": PROFILE,
        "name": snapshot.name,
        "root": display_path(corpus_root),
        "case_schema": display_path(corpus_root / "conformance-case.schema.json"),
        "conformance_report_schema": "schemas/conformance-report.schema.json",
        "implementation_report_schema": "schemas/implementation-report.schema.json",
        "digest_basis": {
            "alg": "sha-256",
            "canonicalization": "JSON objects are sorted by key with insignificant whitespace removed before hashing.",
            "manifest_excludes": [
                display_path(corpus_root / CORPUS_INDEX_FILENAME)
            ],
        },
        "summary": {
            "case_count": len(cases),
            "category_counts": category_counts(cases),
            "artifact_count": len(manifest),
        },
        "digest": digest,
        "cases": cases,
        "manifest": manifest,
        "runner": {
            "command": "python3 scripts/vate_conformance.py run --corpus-root "
                       f"{shlex.quote(display_path(corpus_root))} --report /tmp/vate-conformance-report.json",
            "index_command": "python3 scripts/vate_conformance.py index --corpus-root "
                             f"{shlex.quote(display_path(corpus_root))} --out "
                             f"{shlex.quote(display_path(corpus_root / CORPUS_INDEX_FILENAME))}",
        },
        "limitations": [
            "This corpus index is an implementation aid, not a production endorsement statement.",
            "Passing the listed cases does not imply production readiness or endorsement.",
        ],
    }


def get_path(value: Any, dotted_path: str) -> Any:
    current = value
    for raw_part in dotted_path.split("."):
        part = raw_part
        if "[" in part and part.endswith("]"):
            name, index = part[:-1].split("[", 1)
            if name:
                current = current[name]
            current = current[int(index)]
            continue
        current = current[part]
    return current


def has_path(value: Any, dotted_path: str) -> bool:
    try:
        get_path(value, dotted_path)
        return True
    except (KeyError, IndexError, TypeError, ValueError):
        return False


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


def decimal_amount_failures(value: Any, *, label: str) -> list[str]:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return [f"{label} must be a string or number"]
    if isinstance(value, str) and not CANONICAL_MONEY_VALUE_RE.fullmatch(value):
        return [f"{label} must be a canonical non-negative decimal string"]
    try:
        amount = Decimal(str(value))
    except (InvalidOperation, ValueError):
        return [f"{label} must be a finite non-negative decimal"]
    if not amount.is_finite() or amount < 0:
        return [f"{label} must be a finite non-negative decimal"]
    return []


def add_decimal_amounts_exact(left: Decimal, right: Decimal) -> Decimal:
    """Add validated non-negative amounts without inheriting decimal settings."""
    # Retain the finest decimal place and every integer digit, plus a carry.
    # Explicit settings also isolate this operation from mutated DefaultContext.
    scale = min(left.as_tuple().exponent, right.as_tuple().exponent)
    precision = max(left.adjusted(), right.adjusted(), 0) - scale + 2
    context = Context(prec=precision, rounding=ROUND_HALF_EVEN,
                      Emin=MIN_EMIN, Emax=MAX_EMAX, capitals=1, clamp=0,
                      flags=[], traps=[InvalidOperation, Inexact])
    return context.add(left, right)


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


def checked_linkage_kind(
    case: dict[str, Any], check: dict[str, Any], admission: dict[str, Any], post: dict[str, Any],
) -> tuple[str, str | None]:
    """Resolve each fixture selector before evaluating any independently issued pair."""
    kind = check["kind"]
    if kind == "admission_digest":
        if check["post_execution_path"] != "admission.digest":
            path = check["post_execution_path"]
            problem = "wrong field" if has_path(post, path) else "field missing"
            return kind, f"post_execution_path {path}: {problem}, expected admission.digest"
        ref = check.get("artifact", "admission_receipt")
        if ref != "admission_receipt":
            selected, error = read_case_artifact(case, ref)
            if error:
                return kind, f"admission digest source: {error}"
            if canonical_bytes(selected) != canonical_bytes(admission):
                return kind, "artifact does not identify the case admission receipt"
    if kind in ("effective_request_hash", "transaction_id", "runtime", "path_match"):
        paths = check["admission_path"], check["post_execution_path"]
        if kind == "path_match":
            if actual_decision(admission) in ("allow", "attenuate") and paths == linkage_hash_paths(admission):
                return "effective_request_hash", None
            for relation in ("admission_receipt_id", "admission_decision"):
                if paths == LINKAGE_PATHS[relation]:
                    return relation, None
        else:
            expected = linkage_paths(kind, admission)
            if paths != expected:
                missing = [path for obj, path in zip((admission, post), paths) if not has_path(obj, path)]
                problem = f"field missing: {', '.join(missing)}" if missing else "wrong fields"
                return kind, f"{problem}, expected paths {expected[0]} and {expected[1]}"
    return kind, None


def explicit_digest_mismatch(
    case: dict[str, Any], admission: dict[str, Any], *, errors: list[str] | None = None,
) -> bool:
    """A second declaration may explain the mismatch even if the first is unavailable."""
    unavailable = []
    if any(check["kind"] == "policy_violation" and check["value"] == "admission_digest_mismatch"
           and check["expect_present"] for check in case.get("linkage_checks", [])):
        return True
    for check in case.get("artifact_reference_checks", []):
        if check.get("expect_match") is not False:
            continue
        if not any(ref["artifact"] == "post_execution_receipt" and ref["path"] == "admission.digest"
                   for ref in check.get("reference_paths", [])):
            continue
        source, error = read_case_artifact(case, check["artifact"])
        if error:
            unavailable.append(f"linkage: admission_digest source {check['artifact']}: {error}")
        elif canonical_bytes(source) == canonical_bytes(admission):
            return True
    if errors is not None:
        errors.extend(unavailable)
    return False


class _FixtureBasis:
    """The case's receipt roles and the meaning of each check, local to this invocation."""

    def __init__(self, case: dict[str, Any], admission: dict[str, Any] | None, post: dict[str, Any] | None):
        self.case = case
        self.admission = admission
        self.post = post
        self.selectors: list[tuple[str, list[str]]] = []
        if admission is None or post is None:
            return
        for index, check in enumerate(case.get("linkage_checks", [])):
            errors = linkage_check_contract_failures(index, check)
            if errors:
                self.selectors.append(("", errors))
                continue
            kind, problem = checked_linkage_kind(case, check, admission, post)
            if problem:
                errors.append(f"linkage[{index}] {check['kind']}: {problem}")
            self.selectors.append((kind, errors))


def observe_linkage(
    case: dict[str, Any],
    admission: dict[str, Any] | None,
    post: dict[str, Any] | None,
    *,
    warn: bool = False,
) -> tuple[list[str], list[str]]:
    return _observe_linkage(_FixtureBasis(case, admission, post), warn=warn)


def _observe_linkage(
    basis: _FixtureBasis,
    *,
    submitted: tuple[dict[str, Any], dict[str, Any]] | None = None,
    warn: bool = False,
) -> tuple[list[str], list[str]]:
    """Derive reasons and diagnostics together from one pair, in declaration order."""
    case = basis.case
    admission, post = submitted if submitted is not None else (basis.admission, basis.post)
    if admission is None or post is None:
        if case.get("category", "linkage") != "linkage" and not case.get("linkage_checks"):
            return [], []
        return ["POST_EXEC_LINKAGE_MISMATCH"], ["linkage: admission or post-execution artifact missing"]

    checks = case.get("linkage_checks", [])
    linkage_case = case.get("category", "linkage") == "linkage"
    if linkage_case and not checks and post_execution_linkage_failures(admission, post):
        return ["POST_EXEC_LINKAGE_MISMATCH"], ["linkage: full comparison failed"]

    reasons: list[str] = []
    failures: list[str] = []
    observed: dict[str, tuple[bool, str | None]] = {}
    window_violation = None
    for index, check in enumerate(checks):
        # Resolve selectors against the fixture once. Always compute the
        # relations themselves on the current pair, including reissued IDs.
        kind, errors = basis.selectors[index]
        if errors:
            failures.extend(errors)
            continue
        label = f"linkage[{index}] {check['kind']}"
        if kind == "admission_executable":
            violation, error = not actual_should_execute(admission), admission_decision_error(admission)
        elif kind == "admission_time_window":
            window_violation, error = admission_window_observation(admission, post)
            violation = window_violation is not None
        elif kind in LINKAGE_PATHS or kind in ("effective_request_hash", "admission_digest"):
            if kind not in observed:
                observed[kind] = linkage_relation(kind, admission, post)
            violation, error = observed[kind]
        else:
            violation, error = linkage_check_violation(case, check, admission, post)
        if violation and not error:
            append_unique(reasons, check["reason_code"])
        if error:
            failures.append(f"{label}: comparison unavailable: {error}")
        elif violation != expected_linkage_violation(check):
            failures.append(
                f"{label}: expected violation={expected_linkage_violation(check)} actual violation={violation}"
            )

    if failures:
        return reasons, failures

    # An admission case reports the admission's reasons, never synthetic
    # linkage success codes. A submitted pair still has to reproduce the
    # fixture's ID, decision and digest relations, even with no checks.
    if reasons or not linkage_case:
        # Never turn an accidental second mismatch into a grading rule.
        # The post of an executable purchase also identifies the order
        # that an independent issuer will be graded against.
        checked_order = False
        if submitted is None:
            required = ("admission_receipt_id", "admission_decision", "admission_digest")
            if "request_binding" in case and actual_should_execute(admission):
                required += ("effective_request_hash",)
                checked_order = "effective_request_hash" not in observed
            for kind in required:
                if kind in observed:
                    continue
                differs, error = linkage_relation(kind, admission, post)
                if error:
                    failures.append(f"linkage: {kind} comparison unavailable: {error}")
                elif differs:
                    # A post receipt can only claim allow or attenuate, even
                    # when the fixture tests execution after a denial.
                    if kind == "admission_decision" and actual_decision(admission) == "deny":
                        continue
                    if kind == "admission_digest":
                        errors = []
                        if explicit_digest_mismatch(case, admission, errors=errors):
                            continue
                        if errors:
                            failures.extend(errors)
                            continue
                    failures.append(f"linkage: undeclared {kind} mismatch in fixture")
        if warn and not failures:
            if checked_order:
                print(f"warning: {case['case_id']}: fixture directly compared and matched the omitted "
                      "effective_request_hash. Add it to linkage_checks with expect_match: true.", file=sys.stderr)
            if window_violation == "execution finished before it started":
                print(f"warning: {case['case_id']}: fixture {window_violation}. "
                      "That ordering alone does not establish expiry.", file=sys.stderr)
            tested = {check["reason_code"] for check in checks
                      if check["kind"] != "policy_violation" and expected_linkage_violation(check)}
            reported = [reason for reason in reasons if reason not in tested]
            if reported:
                print(f"warning: {case['case_id']}: fixture reports {', '.join(reported)} "
                      "through policy_violation only. Add a direct check to test the underlying violation.",
                      file=sys.stderr)
        return reasons, failures

    blocker = admission_execution_blocker(admission)
    if blocker:
        failures.append(f"linkage: {blocker}")
    omitted = []
    for kind in ("admission_receipt_id", "admission_decision", "admission_digest", "effective_request_hash"):
        if kind in observed:
            continue
        violation, error = linkage_relation(kind, admission, post)
        fields = ("admission receipt and admission.digest" if kind == "admission_digest"
                  else " and ".join(linkage_paths(kind, admission)))
        if error:
            failures.append(f"linkage: {kind} not specified, comparison unavailable: {error}")
        elif violation:
            failures.append(f"linkage: {kind} not specified, {fields} differ")
        elif kind in ("admission_digest", "effective_request_hash"):
            omitted.append(f"{kind} ({fields})")
    if failures:
        return [], failures
    if checks and warn and omitted:
        print(f"warning: {case['case_id']}: fixture ({actual_decision(admission)}) "
              "directly compared and matched omitted checks: "
              f"{', '.join(omitted)}. Add them to linkage_checks with expect_match: true.", file=sys.stderr)

    reasons = ["ADMISSION_RECEIPT_LINKED", "EFFECTIVE_REQUEST_HASH_MATCH"]
    result = post.get("result")
    if isinstance(result, dict) and result.get("policy_violations") == []:
        reasons.append("NO_POLICY_VIOLATIONS")
    return reasons, []


def actual_linkage_reason_codes(
    case: dict[str, Any],
    admission_receipt: dict[str, Any] | None,
    post_execution_receipt: dict[str, Any] | None,
) -> list[str]:
    """Derive fixture reasons from the selected receipt pair."""
    return observe_linkage(case, admission_receipt, post_execution_receipt)[0]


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


def linkage_check_violation(
    case: dict[str, Any],
    check: dict[str, Any],
    admission: dict[str, Any] | None,
    post_execution: dict[str, Any] | None,
    *,
    fixture_admission: dict[str, Any] | None = None,
) -> tuple[bool, str | None]:
    if not isinstance(check, dict):
        return True, "linkage check must be an object"
    if admission is None or post_execution is None:
        return True, "admission or post-execution artifact missing"

    kind = check.get("kind")
    if not isinstance(kind, str):
        return True, "linkage check kind must be a string enum"
    try:
        if kind in {"transaction_id", "runtime", "effective_request_hash", "path_match"}:
            left = get_path(admission, check["admission_path"])
            right = get_path(post_execution, check["post_execution_path"])
            return not json_semantic_equal(left, right), None
        if kind == "admission_digest":
            artifact_name = check.get("artifact", "admission_receipt")
            artifact, artifact_failure = read_case_artifact(case, artifact_name)
            if artifact_failure:
                return True, f"{artifact_name}: {artifact_failure}"
            if fixture_admission is not None and canonical_bytes(artifact) == canonical_bytes(fixture_admission):
                artifact = admission
            expected_digest = {"alg": "sha-256", "value": sha256_value(artifact)}
            actual_digest = get_path(post_execution, check.get("post_execution_path", "admission.digest"))
            return not digest_descriptors_match(actual_digest, expected_digest), None
        if kind == "admission_receipt_id":
            actual_receipt_id = get_path(post_execution, "admission.receipt_id")
            return actual_receipt_id != admission.get("receipt_id"), None
        if kind == "admission_decision":
            actual_admission_decision = get_path(post_execution, "admission.decision")
            return actual_admission_decision != actual_decision(admission), None
        if kind == "admission_executable":
            return not admission_executable_for_post_execution(admission), None
        if kind == "admission_time_window":
            violation, error = admission_window_observation(admission, post_execution)
            return bool(violation or error), error
        if kind == "effective_constraints":
            problem = linkage_constraint_input_error(admission, post_execution)
            if problem:
                return True, problem
            return bool(post_execution_side_effect_failures(admission, post_execution)), None
        if kind == "policy_violation":
            violations = post_execution.get("result", {}).get("policy_violations", [])
            if not isinstance(violations, list):
                return True, "policy_violations must be an array"
            expected_value = check.get("value")
            if not isinstance(expected_value, str) or not expected_value:
                return True, "policy_violation check requires value"
            return expected_value in violations, None
    except (AttributeError, KeyError, IndexError, TypeError, ValueError) as exc:
        return True, f"{kind} linkage check path missing: {exc}"
    return True, f"unsupported linkage check kind {kind}"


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


def bool_for_named_check(
    *,
    name: str,
    admission: dict[str, Any] | None,
    post_execution: dict[str, Any] | None,
    a2a_metadata: dict[str, Any] | None,
    jose_results: dict[str, bool] | None,
) -> bool:
    if name.startswith("jose."):
        return bool(jose_results and jose_results.get(name))
    if name == "decision.outcome":
        return admission is not None and actual_decision(admission) in {"allow", "attenuate"}
    if name == "evidence.verification.result":
        if admission is None:
            return False
        evidence = admission.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            return False
        verification_items: list[dict[str, Any]] = []
        for item in evidence:
            if not isinstance(item, dict):
                return False
            verification = item.get("verification")
            if not isinstance(verification, dict):
                return False
            verification_items.append(verification)
        return all(
            verification.get("result") == "verified"
            for verification in verification_items
        )
    if name == "evidence.verification.failure_reason":
        if admission is None:
            return False
        evidence = admission.get("evidence")
        if not isinstance(evidence, list):
            return False
        return any(
            isinstance(item, dict)
            and isinstance(item.get("verification"), dict)
            and "failure_reason" in item["verification"]
            for item in evidence
        )
    if name == "admission_receipt.evidence.verification.inferred_resource_authority":
        if admission is None:
            return False
        evidence = admission.get("evidence")
        if not isinstance(evidence, list):
            return False
        return any(
            isinstance(item, dict)
            and isinstance(item.get("verification"), dict)
            and "inferred_resource_authority" in item["verification"]
            for item in evidence
        )
    if name == "admission_receipt.evidence.verification.inferred_tool_authority":
        if admission is None:
            return False
        evidence = admission.get("evidence")
        if not isinstance(evidence, list):
            return False
        return any(
            isinstance(item, dict)
            and isinstance(item.get("verification"), dict)
            and "inferred_tool_authority" in item["verification"]
            for item in evidence
        )
    if name == "policy.policy_version":
        return admission is not None and has_path(admission, "policy.policy_version")
    if name == "post_execution_receipt":
        return post_execution is not None
    if name in {"request.audience", "target.audience"}:
        if admission is None:
            return False
        request = admission.get("request")
        if not isinstance(request, dict):
            return False
        audience = request.get("audience")
        target_audience = request.get("target_audience")
        return (
            isinstance(audience, str)
            and bool(audience)
            and isinstance(target_audience, str)
            and bool(target_audience)
            and audience == target_audience
        )
    if name == "result.policy_violations":
        if post_execution is None:
            return False
        result = post_execution.get("result")
        if not isinstance(result, dict):
            return False
        return result.get("policy_violations") == []

    artifact: dict[str, Any] | None
    dotted = name
    if name.startswith("a2a_metadata."):
        artifact = a2a_metadata
        dotted = name.removeprefix("a2a_metadata.")
    elif name.startswith("post_execution."):
        artifact = post_execution
        dotted = name.removeprefix("post_execution.")
    elif name.startswith("admission_receipt."):
        artifact = admission
        dotted = name.removeprefix("admission_receipt.")
    else:
        artifact = admission
    return artifact is not None and has_path(artifact, dotted)


def directly_dereferenced_artifact_failures(
    admission: dict[str, Any] | None,
    post_execution: dict[str, Any] | None,
) -> list[str]:
    """Validate only nested artifact nodes the dependency-free runner reads."""
    failures: list[str] = []
    if admission is not None:
        request = admission.get("request")
        if not isinstance(request, dict):
            failures.append("admission_receipt.request: expected object")
        evidence = admission.get("evidence")
        if not isinstance(evidence, list):
            failures.append("admission_receipt.evidence: expected array")
        else:
            for index, item in enumerate(evidence):
                label = f"admission_receipt.evidence[{index}]"
                if not isinstance(item, dict):
                    failures.append(f"{label}: expected object")
                    continue
                if not isinstance(item.get("verification"), dict):
                    failures.append(f"{label}.verification: expected object")
    if post_execution is not None and not isinstance(
        post_execution.get("result"), dict
    ):
        failures.append("post_execution_receipt.result: expected object")
    return failures


def evaluate_expected_check(
    *,
    name: str,
    expected: str,
    admission: dict[str, Any] | None,
    post_execution: dict[str, Any] | None,
    a2a_metadata: dict[str, Any] | None,
    jose_results: dict[str, bool] | None,
) -> bool:
    value = bool_for_named_check(
        name=name,
        admission=admission,
        post_execution=post_execution,
        a2a_metadata=a2a_metadata,
        jose_results=jose_results,
    )
    if expected == "pass":
        return value
    if expected == "fail":
        return not value
    if expected == "present":
        return value
    if expected == "absent":
        return not value
    return False


def named_check_failures(
    case: dict[str, Any], admission: dict[str, Any] | None, post: dict[str, Any] | None,
    metadata: dict[str, Any] | None, jose_results: dict[str, bool],
) -> list[str]:
    """Resolve the expected observations before accepting a submitter's pass flags."""
    failures = []
    for check in case["expected"]["checks"]:
        # A missing field can satisfy an absence check. An unreadable
        # document cannot establish whether the field is present.
        if check["name"] in JOSE_NAMED_CHECKS and check["name"] not in jose_results:
            failures.append(f"check {check['name']}: requires a readable jose_checks entry "
                            "with supported format and all operands for this check")
            continue
        if (check["name"].startswith("a2a_metadata.") and metadata is None
                and "a2a_metadata" in case_artifacts(case)):
            failures.append(f"check {check['name']}: cannot read a2a_metadata as a JSON object")
            continue
        if not evaluate_expected_check(
            name=check["name"], expected=check["expected"], admission=admission,
            post_execution=post, a2a_metadata=metadata, jose_results=jose_results,
        ):
            failures.append(f"check {check['name']}: expected {check['expected']}")
    return failures


def evaluate_integrity_checks(case: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    for check in case.get("integrity_checks", []):
        artifact_name = check["artifact"]
        artifact, artifact_failure = read_case_artifact(case, artifact_name)
        if artifact_failure:
            failures.append(f"integrity {artifact_name}: {artifact_failure}")
            continue
        actual = sha256_value(artifact)
        expected_digest = check["expected_digest"]["value"]
        expect_match = bool(check.get("expect_match", True))
        matched = actual == expected_digest
        if matched != expect_match:
            failures.append(
                f"integrity {check['artifact']}: expected match={expect_match} actual match={matched}"
            )
    return failures


def evaluate_trust_checks(case: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    for check in case.get("trust_checks", []):
        bundle_name = check["trust_bundle"]
        bundle, artifact_failure = read_case_artifact(case, bundle_name)
        if artifact_failure:
            failures.append(f"trust {bundle_name}: {artifact_failure}")
            continue
        trusted, failure_reason = evaluate_trust_check(bundle, check)
        expect_trusted = bool(check.get("expect_trusted", True))
        if trusted != expect_trusted:
            failures.append(
                f"trust {check['issuer_id']} {check['kid']}: expected trusted={expect_trusted} actual trusted={trusted}"
            )
        expected_failure = check.get("expected_failure_reason")
        if expected_failure and failure_reason != expected_failure:
            failures.append(
                f"trust {check['issuer_id']} {check['kid']}: expected failure={expected_failure} actual failure={failure_reason}"
            )
    return failures


def evaluate_trust_check(bundle: dict[str, Any], check: dict[str, Any]) -> tuple[bool, str | None]:
    issuers = bundle.get("issuers")
    if not isinstance(issuers, list) or not issuers:
        return False, "SCHEMA_INVALID"
    if not all(isinstance(issuer, dict) for issuer in issuers):
        return False, "SCHEMA_INVALID"

    issuer_matches = [
        issuer for issuer in issuers
        if issuer.get("issuer_id") == check["issuer_id"]
    ]
    if not issuer_matches:
        return False, "UNKNOWN_TRUST_ANCHOR"

    key_matches = [
        issuer for issuer in issuer_matches
        if issuer.get("kid") == check["kid"]
    ]
    if not key_matches:
        return False, "UNKNOWN_TRUST_ANCHOR"
    if len(key_matches) > 1:
        return False, "SCHEMA_INVALID"

    issuer = key_matches[0]
    status = issuer.get("status", "active")
    if is_string_enum(status, {"revoked", "disabled", "suspended"}):
        return False, "TRUST_ANCHOR_REVOKED"
    if status != "active":
        return False, "SCHEMA_INVALID"

    if "checked_at" in check:
        checked_at_value = check.get("checked_at")
        checked_at = try_parse_time(checked_at_value)
        if checked_at is None:
            return False, "SCHEMA_INVALID"
        if "not_before" in issuer:
            not_before = issuer.get("not_before")
            not_before_time = try_parse_time(not_before)
            if not_before_time is None:
                return False, "SCHEMA_INVALID"
            if checked_at < not_before_time:
                return False, "TRUST_ANCHOR_NOT_YET_VALID"
        if "not_after" in issuer:
            not_after = issuer.get("not_after")
            not_after_time = try_parse_time(not_after)
            if not_after_time is None:
                return False, "SCHEMA_INVALID"
            if checked_at > not_after_time:
                return False, "TRUST_ANCHOR_EXPIRED"

    if "alg" in check:
        alg = check.get("alg")
        if not isinstance(alg, str) or not alg:
            return False, "SCHEMA_INVALID"
        allowed_algs = issuer.get("allowed_algs")
        if allowed_algs is None:
            issuer_alg = issuer.get("alg")
            if not isinstance(issuer_alg, str) or not issuer_alg:
                return False, "SCHEMA_INVALID"
            allowed_algs = [issuer_alg]
        if (
            not isinstance(allowed_algs, list)
            or not allowed_algs
            or not all(isinstance(allowed_alg, str) and allowed_alg for allowed_alg in allowed_algs)
        ):
            return False, "SCHEMA_INVALID"
        if alg not in allowed_algs:
            return False, "ALG_NOT_ALLOWED"

    evidence_type = check.get("evidence_type")
    if not isinstance(evidence_type, str) or not evidence_type:
        return False, "SCHEMA_INVALID"
    if evidence_type not in CANONICAL_EVIDENCE_TYPES:
        return False, "SCHEMA_INVALID"

    allowed_evidence_types = issuer.get("allowed_evidence_types")
    if (
        not isinstance(allowed_evidence_types, list)
        or not allowed_evidence_types
        or not all(isinstance(evidence_type, str) and evidence_type for evidence_type in allowed_evidence_types)
    ):
        return False, "SCHEMA_INVALID"
    if evidence_type not in allowed_evidence_types:
        return False, "ISSUER_NOT_AUTHORIZED"

    return True, None


def evaluate_jose_checks(case: dict[str, Any]) -> tuple[dict[str, bool], list[str]]:
    """Always report unreadable inputs, including for intentional negative cases."""
    aggregate_results: dict[str, bool] | None = None
    failures: list[str] = []
    for check in case.get("jose_checks", []):
        loaded: dict[str, Any] = {}
        for field in ("proof_package", "detached_payload", "trust_bundle"):
            artifact_name = check[field]
            artifact, artifact_failure = read_case_artifact(case, artifact_name)
            if artifact_failure:
                failures.append(f"jose {artifact_name}: {artifact_failure}")
            else:
                loaded[field] = artifact
        if len(loaded) != 3:
            # No named result is available across all selected entries.
            aggregate_results = {}
            continue
        proof = loaded["proof_package"]
        detached_payload = loaded["detached_payload"]
        trust_bundle = loaded["trust_bundle"]
        valid, failure_reason, check_results = evaluate_jose_check(proof, detached_payload, trust_bundle, check)
        # Each named observation must be available for every selected entry.
        if aggregate_results is None:
            aggregate_results = check_results
        else:
            aggregate_results = {
                name: aggregate_results[name] and value
                for name, value in check_results.items() if name in aggregate_results
            }

        expect_valid = bool(check.get("expect_valid", True))
        if valid != expect_valid:
            failures.append(f"jose {check['proof_package']}: expected valid={expect_valid} actual valid={valid}")
        expected_failure = check.get("expected_failure_reason")
        if expected_failure and failure_reason != expected_failure:
            failures.append(
                f"jose {check['proof_package']}: expected failure={expected_failure} actual failure={failure_reason}"
            )
    return aggregate_results or {}, failures


def jose_fixture_digest_text(descriptor: Any) -> str | None:
    """The proof fixture permits nonempty text, including deliberately wrong values."""
    if isinstance(descriptor, dict) and descriptor.get("alg") == "sha-256":
        text = descriptor.get("value")
        if isinstance(text, str) and text:
            return text
    return None


def jose_byte_observations(proof: dict[str, Any], detached_payload: dict[str, Any]) -> dict[str, bool]:
    """Measure independent relationships. Omit a name when an operand is unavailable."""
    results = {}
    protected = proof.get("protected")
    header = proof.get("protected_b64u")
    payload = proof.get("detached_payload_b64u")
    payload_digest = jose_fixture_digest_text(proof.get("detached_payload_sha256"))
    signing_digest = jose_fixture_digest_text(proof.get("signing_input_sha256"))
    # A supplied string can differ from the canonical encoding even when
    # it cannot be decoded. Only the signing input requires ASCII bytes.
    header_available = isinstance(header, str) and bool(header)
    payload_available = isinstance(payload, str) and bool(payload)
    if isinstance(protected, dict) and header_available:
        # Exact canonical encoding also establishes the decoded header.
        results["jose.protected_header"] = header == b64url_encode_bytes(canonical_bytes(protected))
    if payload_available and payload_digest is not None:
        results["jose.detached_payload_digest"] = (
            payload == b64url_encode_bytes(canonical_bytes(detached_payload))
            and payload_digest == sha256_value(detached_payload)
        )
    if (header_available and payload_available and header.isascii() and payload.isascii()
            and signing_digest is not None):
        # Use the two supplied strings, even when their fixture checks disagree.
        signing_input = f"{header}.{payload}".encode("ascii")
        results["jose.signing_input"] = signing_digest == hashlib.sha256(signing_input).hexdigest()
    return results


def evaluate_jose_check(
    proof: dict[str, Any],
    detached_payload: dict[str, Any],
    trust_bundle: dict[str, Any],
    check: dict[str, Any],
) -> tuple[bool, str | None, dict[str, bool]]:
    if (proof.get("proof_type") != "detached_jws"
            or proof.get("payload_canonicalization") != "json-sorted-no-whitespace"):
        # No registered byte relationships for an unsupported format.
        return False, "SCHEMA_INVALID", {}
    check_results = jose_byte_observations(proof, detached_payload)
    # The overall verdict still reports the first failure in profile order.
    if not check_results.get("jose.protected_header"):
        return False, "SCHEMA_INVALID", check_results
    if "jose.detached_payload_digest" not in check_results:
        return False, "SCHEMA_INVALID", check_results
    if not check_results["jose.detached_payload_digest"]:
        return False, "DIGEST_MISMATCH", check_results
    if "jose.signing_input" not in check_results:
        return False, "SCHEMA_INVALID", check_results
    if not check_results["jose.signing_input"]:
        return False, "SIGNATURE_INVALID", check_results

    protected = proof["protected"]
    alg = protected.get("alg")
    kid = protected.get("kid")
    typ = protected.get("typ")
    if not isinstance(alg, str) or not alg or not isinstance(kid, str) or not kid or not isinstance(typ, str) or not typ:
        return False, "SCHEMA_INVALID", check_results
    if alg == "none":
        return False, "ALG_NOT_ALLOWED", check_results
    expected_typ = check.get("expected_typ")
    if expected_typ and typ != expected_typ:
        return False, "SCHEMA_INVALID", check_results

    if protected.get("crit", []):
        return False, "SCHEMA_INVALID", check_results

    if b64url_decode_text(proof.get("signature_b64u")) is None:
        return False, "SIGNATURE_INVALID", check_results

    evidence_type = proof.get("evidence_type")
    issuer = proof.get("issuer")
    if not isinstance(evidence_type, str) or not evidence_type or not isinstance(issuer, str) or not issuer:
        return False, "SCHEMA_INVALID", check_results
    if evidence_type not in CANONICAL_EVIDENCE_TYPES:
        return False, "SCHEMA_INVALID", check_results
    if evidence_type == "signed_agent_card":
        capabilities = detached_payload.get("capabilities")
        extensions = capabilities.get("extensions") if isinstance(capabilities, dict) else None
        if not isinstance(extensions, list) or not extensions:
            return False, "SCHEMA_INVALID", check_results
        vate_extension = next(
            (
                extension for extension in extensions
                if isinstance(extension, dict) and extension.get("uri") == VATE_A2A_EXTENSION_URI
            ),
            None,
        )
        if vate_extension is None:
            return False, "SCHEMA_INVALID", check_results
        params = vate_extension.get("params")
        if not isinstance(params, dict):
            return False, "SCHEMA_INVALID", check_results
        profiles = params.get("profiles")
        if not isinstance(profiles, list) or PROFILE not in profiles:
            return False, "SCHEMA_INVALID", check_results
        binding = params.get("signed_agent_card_binding")
        if not isinstance(binding, dict):
            return False, "SCHEMA_INVALID", check_results
        if binding.get("mode") != "digest_bound_reference" or binding.get("evidence_type") != "signed_agent_card":
            return False, "SCHEMA_INVALID", check_results
    elif detached_payload.get("evidence_type") != evidence_type or detached_payload.get("issuer") != issuer:
        return False, "SCHEMA_INVALID", check_results
    trust_check = {
        "issuer_id": issuer,
        "kid": kid,
        "alg": alg,
        "evidence_type": evidence_type,
    }
    if "checked_at" in check:
        trust_check["checked_at"] = check.get("checked_at")
    trusted, failure_reason = evaluate_trust_check(
        trust_bundle,
        trust_check,
    )
    if not trusted:
        return False, failure_reason, check_results

    return True, None, check_results


def evaluate_linkage_checks(
    case: dict[str, Any],
    admission: dict[str, Any] | None,
    post_execution: dict[str, Any] | None,
    *,
    warn: bool = False,
) -> list[str]:
    return observe_linkage(case, admission, post_execution, warn=warn)[1]


def evaluate_policy_snapshot_checks(
    case: dict[str, Any],
    admission: dict[str, Any] | None,
    a2a_metadata: dict[str, Any] | None,
) -> list[str]:
    failures: list[str] = []
    for check in case.get("policy_snapshot_checks", []):
        artifact_name = check["artifact"]
        artifact, artifact_failure = read_case_artifact(case, artifact_name)
        if artifact_failure:
            failures.append(f"policy_snapshot {artifact_name}: {artifact_failure}")
            continue
        artifact_digest = {
            "alg": "sha-256",
            "value": sha256_value(artifact),
        }
        expect_match = bool(check.get("expect_match", True))
        reference_paths = check.get(
            "reference_paths",
            [
                {
                    "artifact": "admission_receipt",
                    "path": "policy.policy_snapshot",
                }
            ],
        )

        references: list[tuple[str, dict[str, Any]]] = []
        for reference in reference_paths:
            artifact_name = reference["artifact"]
            if artifact_name == "admission_receipt":
                source = admission
            elif artifact_name == "a2a_metadata":
                source = a2a_metadata
            else:
                failures.append(f"policy_snapshot {artifact_name}: unsupported reference artifact")
                continue
            if source is None:
                failures.append(f"policy_snapshot {artifact_name}: artifact missing")
                continue
            try:
                snapshot_ref = get_path(source, reference["path"])
            except (KeyError, IndexError, TypeError, ValueError):
                failures.append(f"policy_snapshot {artifact_name}: reference path missing")
                continue
            if not isinstance(snapshot_ref, dict):
                failures.append(
                    f"policy_snapshot {artifact_name}: reference path must resolve to an object"
                )
                continue
            references.append((artifact_name, snapshot_ref))

            digest_matches = digest_descriptors_match(snapshot_ref.get("digest"), artifact_digest)
            if digest_matches != expect_match:
                failures.append(
                    f"policy_snapshot {artifact_name}: expected digest match={expect_match} actual match={digest_matches}"
                )

        if len(references) < 2:
            continue

        first_name, first_ref = references[0]
        for name, snapshot_ref in references[1:]:
            for field in check.get("compare_fields", ["uri", "media_type", "digest"]):
                matches = (digest_descriptors_match(first_ref.get(field), snapshot_ref.get(field))
                           if field == "digest" else
                           json_semantic_equal(first_ref.get(field), snapshot_ref.get(field)))
                if not matches:
                    failures.append(f"policy_snapshot {first_name}/{name}: field {field} mismatch")
    return failures


def evaluate_artifact_reference_checks(
    case: dict[str, Any],
    admission_request: dict[str, Any] | None,
    admission: dict[str, Any] | None,
    post_execution: dict[str, Any] | None,
    a2a_metadata: dict[str, Any] | None,
) -> list[str]:
    failures: list[str] = []
    sources = {
        "admission_request": admission_request,
        "admission_receipt": admission,
        "post_execution_receipt": post_execution,
        "a2a_metadata": a2a_metadata,
    }
    for check in case.get("artifact_reference_checks", []):
        artifact_name = check["artifact"]
        artifact, artifact_failure = read_case_artifact(case, artifact_name)
        if artifact_failure:
            failures.append(f"artifact_ref {artifact_name}: {artifact_failure}")
            continue
        artifact_digest = {
            "alg": "sha-256",
            "value": sha256_value(artifact),
        }
        expect_match = bool(check.get("expect_match", True))
        for reference in check.get("reference_paths", []):
            source_name = reference["artifact"]
            source = sources.get(source_name)
            if source is None:
                failures.append(f"artifact_ref {artifact_name}/{source_name}: artifact missing")
                continue
            try:
                reference_digest = get_path(source, reference["path"])
            except (KeyError, IndexError, TypeError, ValueError):
                failures.append(f"artifact_ref {artifact_name}/{source_name}: reference path missing")
                continue
            digest_matches = digest_descriptors_match(reference_digest, artifact_digest)
            if digest_matches != expect_match:
                failures.append(
                    f"artifact_ref {artifact_name}/{source_name}: "
                    f"expected digest match={expect_match} actual match={digest_matches}"
                )
    return failures


def evaluate_attenuation_checks(case: dict[str, Any], admission: dict[str, Any] | None) -> list[str]:
    failures: list[str] = []
    if admission is not None:
        if actual_decision(admission) == "attenuate":
            for failure in attenuation_validation_failures(
                admission.get("attenuation"),
                decision_reason_codes=actual_reason_codes(admission),
            ):
                failures.append(f"attenuation: {failure}")
        elif "attenuation" in admission:
            failures.append("attenuation: must be absent unless decision.outcome is attenuate")

    for check in case.get("attenuation_checks", []):
        artifact_name = check["artifact"]
        artifact, artifact_failure = read_case_artifact(case, artifact_name)
        if artifact_failure:
            failures.append(f"attenuation {artifact_name}: {artifact_failure}")
            continue
        source_path = check.get("source_path")
        if source_path:
            try:
                artifact = get_path(artifact, source_path)
            except (KeyError, IndexError, TypeError, ValueError):
                failures.append(f"attenuation {check['artifact']}: source path missing")
                continue

        validation_failures = attenuation_validation_failures(artifact)
        valid = not validation_failures
        expect_valid = bool(check.get("expect_valid", True))
        if valid != expect_valid:
            failures.append(
                f"attenuation {check['artifact']}: expected valid={expect_valid} actual valid={valid}"
            )

        expected_failure = check.get("expected_failure_reason")
        actual_failure = attenuation_failure_reason(validation_failures)
        if expected_failure and actual_failure != expected_failure:
            failures.append(
                f"attenuation {check['artifact']}: expected failure={expected_failure} actual failure={actual_failure}"
            )
    return failures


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


def evaluate_al2_context_checks(case: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    runtime_results: list[tuple[str, str, Any]] = []
    checks = case.get("al2_context_checks", [])
    raw_sut_inputs = case.get("sut_inputs")
    sut_inputs = raw_sut_inputs if isinstance(raw_sut_inputs, list) else []
    status_artifacts = {
        check.get("artifact")
        for check in checks
        if isinstance(check, dict)
        and check.get("kind") == "status"
        and isinstance(check.get("artifact"), str)
    }
    status_artifacts.update(
        item.get("artifact")
        for item in sut_inputs
        if isinstance(item, dict)
        and item.get("role") == "status_evidence"
        and isinstance(item.get("artifact"), str)
    )
    for check in checks:
        artifact_name = check["artifact"]
        artifact, artifact_failure = read_case_artifact(case, artifact_name)
        if artifact_failure:
            failures.append(f"al2_context {artifact_name}: {artifact_failure}")
            continue
        kind = check.get("kind")
        if kind == "freshness":
            failures.extend(
                evaluate_context_freshness_check(
                    check,
                    artifact,
                    require_status_context=artifact_name in status_artifacts,
                )
            )
        elif kind == "binding":
            failures.extend(evaluate_context_binding_check(check, artifact))
        elif kind == "replay":
            failures.extend(evaluate_context_replay_check(check, artifact))
        elif kind == "status":
            failures.extend(evaluate_context_status_check(check, artifact))
        else:
            failures.append(f"al2_context {check.get('artifact')}: unsupported kind {kind}")
        failures.extend(evaluate_context_record_binding(case, check, artifact, runtime_results))
    failures.extend(evaluate_runtime_context_results(runtime_results))
    return failures


def evaluate_runtime_context_results(results: list[tuple[str, str, Any]]) -> list[str]:
    """Combine binding and freshness for the single selected runtime evidence."""
    if not results:
        return []
    by_kind: dict[str, set[str]] = {}
    for kind, expected, _actual in results:
        by_kind.setdefault(kind, set()).add(expected)
    label = "al2_context runtime_attestation.record_binding"
    conflicts = [f"{label}: conflicting {kind} context results"
                 for kind, values in sorted(by_kind.items()) if len(values) != 1]
    if conflicts:
        return conflicts
    # A matching runtime alone does not make a stale proof verified. A
    # mismatch remains a failure even when the same proof is also stale.
    if by_kind.get("binding") == {"failed"}:
        expected_result = "failed"
    elif by_kind.get("freshness") == {"stale"}:
        expected_result = "stale"
    else:
        expected_result = "verified"
    if any(actual != expected_result for _kind, _expected, actual in results):
        return [f"{label}: evidence.verification.result must be {expected_result} for these context facts"]
    return []


def context_digest_matches(value: Any, expected: dict[str, str]) -> bool:
    """Compare digest identity without removing permitted annotations."""
    return isinstance(value, dict) and all(value.get(key) == expected[key] for key in ("alg", "value"))


def evaluate_context_record_binding(
    case: dict[str, Any], check: dict[str, Any], context: dict[str, Any],
    runtime_results: list[tuple[str, str, Any]],
) -> list[str]:
    """Check declared context facts against records, without authenticating them.

    A self-consistent context is not sufficient: the runtime, evidence result,
    observation time and consume key must describe the selected admission.
    These legacy contexts select one evidence entry by type. Multiple entries
    require a different, explicit selection contract rather than first-match.
    Runtime result observations are collected for a combined comparison after
    every declared context has been checked; other results are checked here.
    """
    label = f"al2_context {check.get('artifact')}.record_binding"
    failures: list[str] = []
    receipt = load_artifact(case, "admission_receipt")
    if not isinstance(receipt, dict):
        return [f"{label}: admission_receipt must be available"]
    request = receipt.get("request")
    subject = receipt.get("subject")
    decision = receipt.get("decision")
    if not isinstance(request, dict) or any(
        not isinstance(request.get(key), str) or not request[key]
        for key in ("request_id", "transaction_id", "action", "input_hash")
    ):
        failures.append(f"{label}: receipt.request requires request/transaction/action/input identifiers")
    if not isinstance(subject, dict) or any(
        not isinstance(subject.get(key), str) or not subject[key]
        for key in ("principal", "actor", "runtime")
    ):
        failures.append(f"{label}: receipt.subject requires principal, actor and runtime")
    if not isinstance(decision, dict) or not is_string_enum(decision.get("outcome"), {"allow", "attenuate", "deny"}):
        failures.append(f"{label}: receipt.decision.outcome must be allow, attenuate or deny")
    if failures:
        return failures

    admission = None
    if "admission_request" in case_artifacts(case):
        admission = load_artifact(case, "admission_request")
        if not isinstance(admission, dict):
            failures.append(f"{label}: admission_request must be available")
        else:
            for key in ("request_id", "transaction_id", "action", "input_hash"):
                if admission.get(key) != request[key]:
                    failures.append(f"{label}: admission_request.{key} differs from receipt.request.{key}")
            for key in ("principal", "actor", "runtime"):
                if admission.get(key) != subject[key]:
                    failures.append(f"{label}: admission_request.{key} differs from receipt.subject.{key}")

    kind = check.get("kind")
    evidence_type = None
    expected_result = None
    expected_status = None
    authority_digest = None
    if kind == "binding":
        if context.get("binding") != "runtime":
            return failures + [f"{label}: unsupported context binding subject"]
        evidence_type = "runtime_attestation"
        if context.get("actual") != subject["runtime"]:
            failures.append(f"{label}: context.actual differs from receipt.subject.runtime")
        expected_result = "verified" if context.get("actual") == context.get("expected") else "failed"
    elif kind in ("freshness", "status"):
        if not is_string_enum(context.get("source"), {"runtime_attestation", "status_bundle"}):
            return failures + [f"{label}: unsupported context source"]
        evidence_type = context["source"]
        if kind == "status" and evidence_type != "status_bundle":
            return failures + [f"{label}: status context requires status_bundle"]
        if evidence_type == "status_bundle":
            shape_failures = status_context_shape_failures(context, label)
            if shape_failures:
                return failures + shape_failures
        if evidence_type == "status_bundle" and context.get("availability") == "unavailable":
            expected_result = "unavailable"
            expected_status = "unavailable"
        else:
            observed = try_parse_time(context.get("checked_at"))
            source_time = try_parse_time(context.get("source_issued_at"))
            max_age = context.get("max_age_seconds", check.get("max_age_seconds"))
            if observed is None or source_time is None or type(max_age) is not int or max_age < 0:
                return failures + [f"{label}: context freshness facts must be valid"]
            fresh = 0 <= (observed - source_time).total_seconds() <= max_age
            expected_result = "verified" if fresh else "stale"
            if evidence_type == "status_bundle":
                expected_status = context.get("status")
                if expected_status == "revoked":
                    expected_result = "failed"
    elif kind == "replay":
        evidence_type = "admission_request"
        expected_result = "verified" if context.get("state") == "unused" else "failed"
        expected_status = context.get("state")
        inputs = case.get("sut_inputs", [])
        authority_inputs = [item for item in inputs if isinstance(item, dict)
                            and item.get("role") == "normalized_payment_authority"] if isinstance(inputs, list) else []
        if "consume_key_basis" in context or authority_inputs:
            evidence_type = "payment_mandate"
            basis = context.get("consume_key_basis")
            if (len(authority_inputs) != 1 or not isinstance(basis, dict)
                    or not isinstance(basis.get("artifact"), str)
                    or basis["artifact"] != authority_inputs[0].get("artifact")
                    or not usable_path_text(case_artifacts(case).get(basis["artifact"]))
                    or basis.get("canonicalization") != "json-sorted-no-whitespace-vate-v0.3-fixture"):
                return failures + [f"{label}: consume_key_basis must select the declared normalized authority"]
            authority, error = read_case_artifact(case, basis["artifact"])
            if error:
                return failures + [f"{label}: consume_key_basis authority unavailable: {error}"]
            authority_digest = digest_descriptor(authority)
            if not context_digest_matches(basis.get("digest"), authority_digest):
                failures.append(f"{label}: consume_key_basis.digest differs from normalized authority content")
            expected_key = "vate-fixture-json-sha256:" + authority_digest["value"]
            if context.get("replay_key") != expected_key:
                failures.append(f"{label}: consume_key replay_key differs from normalized authority digest")
            authority_constraints = authority.get("constraints")
            authority_nonce = authority_constraints.get("replay_nonce") if isinstance(authority_constraints, dict) else None
            if context.get("nonce") == expected_key or context.get("nonce") == authority_nonce:
                failures.append(f"{label}: consume_key observation nonce must differ from authority nonce and key")
        elif context.get("replay_key") != request["request_id"] + ":" + str(context.get("nonce")):
            failures.append(f"{label}: replay_key must bind receipt.request.request_id and context.nonce")
        checked = try_parse_time(context.get("checked_at"))
        if "first_seen_at" in context or is_string_enum(context.get("state"), {"consumed", "replayed"}):
            first = try_parse_time(context.get("first_seen_at"))
            if first is None or checked is None or first > checked:
                failures.append(f"{label}: first_seen_at must be valid and no later than checked_at")
    else:
        return failures + [f"{label}: unsupported context kind"]

    items = receipt.get("evidence")
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        return failures + [f"{label}: receipt.evidence must be an array of evidence objects"]
    selected = [item for item in items if item.get("type") == evidence_type]
    if len(selected) != 1:
        return failures + [f"{label}: receipt.evidence must select exactly one {evidence_type} entry"]
    evidence = selected[0]
    verification = evidence.get("verification")
    if not isinstance(verification, dict):
        return failures + [f"{label}: selected evidence.verification must be an object"]
    if evidence_type == "runtime_attestation":
        runtime_results.append((kind, expected_result, verification.get("result")))
    elif verification.get("result") != expected_result:
        failures.append(f"{label}: evidence.verification.result must be {expected_result} for these context facts")
    if expected_status is not None and "status_result" in verification and verification["status_result"] != expected_status:
        failures.append(f"{label}: evidence.verification.status_result differs from context state")
    optional_unavailable = (evidence_type == "status_bundle" and expected_result == "unavailable"
                            and context.get("required") is False)
    if expected_result != "verified" and not optional_unavailable and decision["outcome"] != "deny":
        failures.append(f"{label}: failed context requires receipt.decision.outcome=deny")

    evidence_time = try_parse_time(verification.get("checked_at"))
    receipt_time = try_parse_time(receipt.get("issued_at"))
    if evidence_time is None or receipt_time is None or evidence_time > receipt_time:
        failures.append(f"{label}: evidence checked_at must be valid and no later than receipt.issued_at")
    if kind != "binding" or "checked_at" in context:
        context_time = try_parse_time(context.get("checked_at"))
        if context_time is None or context_time != evidence_time:
            failures.append(f"{label}: context.checked_at differs from evidence.verification.checked_at")
    if authority_digest is not None:
        if not context_digest_matches(evidence.get("digest"), authority_digest):
            failures.append(f"{label}: consume_key authority differs from receipt evidence digest")
        refs = admission.get("evidence_refs") if isinstance(admission, dict) else None
        matching = [ref for ref in refs if isinstance(ref, dict) and ref.get("type") == evidence_type
                    and ref.get("uri") == evidence.get("uri")] if isinstance(refs, list) else []
        if len(matching) != 1 or not context_digest_matches(matching[0].get("digest"), authority_digest):
            failures.append(f"{label}: consume_key authority differs from admission_request evidence reference")
    return failures


def status_context_shape_failures(artifact: Any, label: str) -> list[str]:
    if not isinstance(artifact, dict):
        return [f"{label}: expected status context object"]

    failures: list[str] = []
    allowed_fields = {
        "version",
        "source",
        "required",
        "availability",
        "status",
        "source_issued_at",
        "checked_at",
        "max_age_seconds",
    }
    for field in sorted(set(artifact) - allowed_fields):
        failures.append(f"{label}.{field}: unsupported status context field")
    if artifact.get("version") != STATUS_CONTEXT_VERSION:
        failures.append(
            f"{label}.version: expected {STATUS_CONTEXT_VERSION} actual {artifact.get('version')}"
        )
    if artifact.get("source") != "status_bundle":
        failures.append(
            f"{label}.source: expected status_bundle actual {artifact.get('source')}"
        )
    if not isinstance(artifact.get("required"), bool):
        failures.append(f"{label}.required: expected boolean")

    availability = artifact.get("availability")
    if not is_string_enum(availability, {"available", "unavailable"}):
        failures.append(f"{label}.availability: expected available or unavailable")
    if try_parse_time(artifact.get("checked_at")) is None:
        failures.append(f"{label}.checked_at: expected valid timestamp")

    has_source_issued_at = "source_issued_at" in artifact
    if has_source_issued_at and try_parse_time(artifact.get("source_issued_at")) is None:
        failures.append(f"{label}.source_issued_at: expected valid timestamp when present")
    has_max_age_seconds = "max_age_seconds" in artifact
    max_age_seconds = artifact.get("max_age_seconds")
    if has_max_age_seconds and (
        isinstance(max_age_seconds, bool)
        or not isinstance(max_age_seconds, int)
        or max_age_seconds < 0
    ):
        failures.append(f"{label}.max_age_seconds: expected non-negative integer when present")

    if availability == "available":
        if not is_string_enum(artifact.get("status"), {"active", "revoked"}):
            failures.append(f"{label}.status: available context requires active or revoked")
        if not has_source_issued_at:
            failures.append(f"{label}.source_issued_at: available context requires timestamp")
        if not has_max_age_seconds:
            failures.append(f"{label}.max_age_seconds: available context requires integer")
    elif availability == "unavailable" and "status" in artifact:
        failures.append(f"{label}.status: unavailable context must not carry a status value")

    return failures


def evaluate_context_status_check(check: dict[str, Any], artifact: dict[str, Any]) -> list[str]:
    failures = status_context_shape_failures(
        artifact,
        f"al2_context {check['artifact']}",
    )
    if failures:
        return failures
    expected_status = check.get("expect_status")
    expected_required = check.get("expect_required")
    availability = artifact.get("availability")
    required = artifact.get("required")

    if not is_string_enum(
        expected_status,
        {"active", "revoked", "unavailable"},
    ):
        failures.append(
            f"al2_context {check['artifact']}: status check requires a supported expect_status"
        )
    if not isinstance(expected_required, bool):
        failures.append(
            f"al2_context {check['artifact']}: status check requires boolean expect_required"
        )
    if not is_string_enum(availability, {"available", "unavailable"}):
        failures.append(
            f"al2_context {check['artifact']}: availability must be available or unavailable"
        )
    if not isinstance(required, bool):
        failures.append(f"al2_context {check['artifact']}: required must be boolean")
    if failures:
        return failures

    if availability == "available":
        actual_status = artifact.get("status")
        if not is_string_enum(actual_status, {"active", "revoked"}):
            failures.append(
                f"al2_context {check['artifact']}: available status must be active or revoked"
            )
    else:
        actual_status = "unavailable"
        if "status" in artifact:
            failures.append(
                f"al2_context {check['artifact']}: unavailable status must not carry a status value"
            )

    if actual_status != expected_status:
        failures.append(
            f"al2_context {check['artifact']}: expected status={expected_status} actual status={actual_status}"
        )
    if required != expected_required:
        failures.append(
            f"al2_context {check['artifact']}: expected required={expected_required} actual required={required}"
        )

    expected_failure = check.get("expected_failure_reason")
    if actual_status == "revoked":
        actual_failure = "STATUS_REVOKED"
    elif actual_status == "unavailable" and required:
        actual_failure = "STATUS_UNAVAILABLE"
    else:
        actual_failure = None
    if expected_failure is not None and actual_failure != expected_failure:
        failures.append(
            f"al2_context {check['artifact']}: expected failure={expected_failure} actual failure={actual_failure}"
        )
    if expected_failure is None and actual_failure is not None:
        failures.append(
            f"al2_context {check['artifact']}: unexpected derived failure={actual_failure}"
        )
    return failures


def sut_input_contract_failures(
    case: dict[str, Any], *, authoritative_only: bool = False, require_usable_paths: bool = True,
) -> list[str]:
    raw_context_checks = case.get("al2_context_checks")
    status_artifacts = {
        check.get("artifact")
        for check in raw_context_checks
        if isinstance(check, dict)
        and check.get("kind") == "status"
        and isinstance(check.get("artifact"), str)
        and check.get("artifact")
    } if isinstance(raw_context_checks, list) else set()

    artifacts = case.get("artifacts")
    if not isinstance(artifacts, dict):
        if "sut_inputs" in case or status_artifacts:
            return ["sut_inputs: case artifacts must be an object"]
        # The rejected envelope already reports the malformed field. It
        # declares no authoritative inputs that could block other cases.
        if authoritative_only:
            return []
        return ["artifacts: expected object"]
    if "sut_inputs" not in case:
        if status_artifacts:
            return ["sut_inputs: required for cases with status context checks"]
        return []
    raw_inputs = case["sut_inputs"]
    if not isinstance(raw_inputs, list) or not raw_inputs:
        return ["sut_inputs: expected non-empty array"]

    failures: list[str] = []
    seen: dict[tuple[str, str], int] = {}
    for index, item in enumerate(raw_inputs):
        label = f"sut_inputs[{index}]"
        if not isinstance(item, dict):
            failures.append(f"{label}: expected object")
            continue
        for field in sorted(set(item) - {"artifact", "role", "media_type"}):
            failures.append(f"{label}.{field}: unsupported SUT input field")
        artifact_name = item.get("artifact")
        role = item.get("role")
        media_type = item.get("media_type")
        if not isinstance(artifact_name, str) or not artifact_name:
            failures.append(f"{label}.artifact: expected non-empty string")
        elif not isinstance(artifacts.get(artifact_name), str):
            failures.append(f"{label}.artifact: missing string artifact path for {artifact_name}")
        elif require_usable_paths and not usable_path_text(artifacts[artifact_name]):
            failures.append(f"{label}.artifact: invalid local artifact path for {artifact_name}")
        if not isinstance(role, str) or not role:
            failures.append(f"{label}.role: expected non-empty string")
        if not isinstance(media_type, str) or not media_type:
            failures.append(f"{label}.media_type: expected non-empty string")
        if isinstance(artifact_name, str) and artifact_name and isinstance(role, str) and role:
            key = (artifact_name, role)
            first_index = seen.get(key)
            if first_index is not None:
                failures.append(
                    f"{label}: duplicate logical input artifact={artifact_name} role={role}; "
                    f"first used at index {first_index}"
                )
            else:
                seen[key] = index
    for artifact_name in sorted(status_artifacts):
        if (artifact_name, "status_evidence") not in seen:
            failures.append(
                "sut_inputs: status context check requires "
                f"artifact={artifact_name} role=status_evidence"
            )
    return failures


def corpus_sut_input_contract_failures(corpus_root: Path) -> list[str]:
    rejected: list[str] = []
    records, _ = load_corpus_case_records(corpus_root, rejected_input_failures=rejected)
    return rejected + loaded_sut_input_failures(records)


def loaded_sut_input_failures(records: list[tuple[Path, dict[str, Any]]]) -> list[str]:
    return [
        f"{case['case_id']}.{failure}"
        for _, case in records
        for failure in sut_input_contract_failures(case)
    ]


def evaluate_context_freshness_check(
    check: dict[str, Any],
    artifact: dict[str, Any],
    *,
    require_status_context: bool = False,
) -> list[str]:
    checked_at = try_parse_time(artifact.get("checked_at"))
    source_issued_at = try_parse_time(artifact.get("source_issued_at"))
    max_age_seconds = artifact.get("max_age_seconds", check.get("max_age_seconds"))
    is_status_context = require_status_context or artifact.get("version") == STATUS_CONTEXT_VERSION
    failures: list[str] = (
        status_context_shape_failures(artifact, f"al2_context {check['artifact']}")
        if is_status_context
        else []
    )
    if not isinstance(check.get("expect_fresh"), bool):
        failures.append(f"al2_context {check['artifact']}: freshness check requires boolean expect_fresh")
    if checked_at is None or source_issued_at is None:
        failures.append(f"al2_context {check['artifact']}: freshness timestamps must be valid")
    if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int) or max_age_seconds < 0:
        failures.append(f"al2_context {check['artifact']}: max_age_seconds must be a non-negative integer")
    if is_status_context and artifact.get("availability") != "available":
        failures.append(
            f"al2_context {check['artifact']}: freshness requires availability=available"
        )
    if failures:
        return failures
    age_seconds = (checked_at - source_issued_at).total_seconds()
    fresh = 0 <= age_seconds <= max_age_seconds
    expect_fresh = check["expect_fresh"]
    if fresh != expect_fresh:
        failures.append(f"al2_context {check['artifact']}: expected fresh={expect_fresh} actual fresh={fresh}")
    if not fresh and is_status_context:
        actual_failure = "STATUS_STALE"
    else:
        actual_failure = artifact.get("failure_reason") if not fresh else None
    expected_failure = check.get("expected_failure_reason")
    if expected_failure and actual_failure != expected_failure:
        failures.append(
            f"al2_context {check['artifact']}: expected failure={expected_failure} actual failure={actual_failure}"
        )
    return failures


def evaluate_context_binding_check(check: dict[str, Any], artifact: dict[str, Any]) -> list[str]:
    expected_value = artifact.get("expected")
    actual_value = artifact.get("actual")
    matched = expected_value == actual_value
    failures: list[str] = []
    if not isinstance(check.get("expect_match"), bool):
        failures.append(f"al2_context {check['artifact']}: binding check requires boolean expect_match")
    if not isinstance(expected_value, str) or not expected_value or not isinstance(actual_value, str) or not actual_value:
        failures.append(f"al2_context {check['artifact']}: binding values must be non-empty strings")
    if failures:
        return failures
    expect_match = check["expect_match"]
    if matched != expect_match:
        failures.append(f"al2_context {check['artifact']}: expected match={expect_match} actual match={matched}")
    actual_failure = artifact.get("failure_reason") if not matched else None
    expected_failure = check.get("expected_failure_reason")
    if expected_failure and actual_failure != expected_failure:
        failures.append(
            f"al2_context {check['artifact']}: expected failure={expected_failure} actual failure={actual_failure}"
        )
    return failures


def evaluate_context_replay_check(check: dict[str, Any], artifact: dict[str, Any]) -> list[str]:
    replay_key = artifact.get("replay_key")
    nonce = artifact.get("nonce")
    state = artifact.get("state")
    failures: list[str] = []
    if not isinstance(check.get("expect_replayed"), bool):
        failures.append(f"al2_context {check['artifact']}: replay check requires boolean expect_replayed")
    if not isinstance(replay_key, str) or not replay_key or not isinstance(nonce, str) or not nonce:
        failures.append(f"al2_context {check['artifact']}: replay_key and nonce must be non-empty strings")
    if not is_string_enum(state, {"unused", "consumed", "replayed"}):
        failures.append(f"al2_context {check['artifact']}: replay state must be unused, consumed, or replayed")
    if failures:
        return failures
    expect_replayed = check["expect_replayed"]
    replayed = is_string_enum(state, {"consumed", "replayed"})
    if replayed != expect_replayed:
        failures.append(f"al2_context {check['artifact']}: expected replayed={expect_replayed} actual replayed={replayed}")
    actual_failure = artifact.get("failure_reason") if replayed else None
    expected_failure = check.get("expected_failure_reason")
    if expected_failure and actual_failure != expected_failure:
        failures.append(
            f"al2_context {check['artifact']}: expected failure={expected_failure} actual failure={actual_failure}"
        )
    return failures


@lru_cache(maxsize=1)
def request_binding_support() -> Any:
    path = ROOT / "reference/request-binding/runner_binding.py"
    spec = importlib.util.spec_from_file_location("vate_runner_request_binding", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("request-binding adapter unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


UNREQUESTED_BINDING = "request_binding_artifacts: case does not require binding"


def binding_comparison_failures(
    case: dict[str, Any], admission: dict[str, Any], *, review: _CaseReview | None = None,
) -> list[str]:
    """Check shared case obligations before inspecting any submission."""
    adapter = request_binding_support()
    if case["request_binding"]["required_contract"] != adapter.binding.CONTRACT:
        return ["request_binding: UNSUPPORTED_BINDING_PROFILE"]
    try:
        role = "admission_request"
        path = resolve_artifact_path(case, role)
        read = review.read_fixture if review else lambda path: sources.strict_read(path, adapter)
        raw = read(path)
        request = adapter.binding.decode(raw)
        adapter.validate_comparison_basis(request, admission, admission_receipt_semantic_projection(admission))
        role = "request_binding_manifest"
        path = resolve_artifact_path(case, role)
        witnesses = adapter.fixture_witnesses(path, read=read)
        adapter.validate_pinned_order(request, admission, witnesses)
    except OSError as exc:
        return ["request_binding: " + fixture_read_diagnostic(binding_fixture_read_failure(exc, role, path))]
    except (ValueError, TypeError) as exc:
        return [f"request_binding: {exc}"]
    return []


def record_read_error(
    errors: list[str] | None, label: str, exc: Exception, *, binding_read: bool = False,
) -> None:
    """A local I/O failure cannot establish a negative result for a submitter."""
    if errors is None or not isinstance(exc, OSError):
        return
    # Missing files, invalid components and an observed final-link rejection
    # are submission errors. ELOOP alone does not establish the last of these.
    if isinstance(exc, (FileNotFoundError, NotADirectoryError, IsADirectoryError)) or exc.errno in {
        errno.ENOENT, errno.ENOTDIR, errno.EISDIR, errno.ENAMETOOLONG, errno.EINVAL,
    }:
        return
    # Other readers retain their existing path-error classification and do
    # not need to load the optional binding adapter.
    if exc.errno == errno.ELOOP and (
        not binding_read or isinstance(exc, request_binding_support().FinalSymlinkError)
    ):
        return
    errors.append(f"{label}: cannot read input ({type(exc).__name__}: {exc}). Check local access and retry.")


def submitted_binding_manifest(
    result: dict[str, Any], sut_path: Path, *, read_errors: list[str] | None = None,
) -> tuple[Path, dict[str, Any]]:
    ref = result.get("request_binding_artifacts")
    label = "request_binding_artifacts"
    errors = sut_artifact_ref_failures(ref, label, require_media_type=True)
    if not isinstance(ref, dict) or ref.get("media_type") != "application/json":
        raise ValueError(f"{label} must reference an application/json manifest")
    path, failures = resolve_sut_generated_artifact_path(
        ref, sut_path, label, reject_symlinks=True, read_errors=read_errors)
    if errors or failures or path is None:
        raise ValueError("; ".join(errors + failures) or "invalid binding manifest path")
    return path, ref["digest"]


def selected_binding_failures(
    case: dict[str, Any], result: dict[str, Any], sut_path: Path, *, use_fixture: bool, read_errors: list[str],
    review: _CaseReview | None = None, unique_row: bool = True,
) -> list[str]:
    """Only the case pin, never an issuer's choice, can invalidate both modes."""
    # Duplicate rows share one case, but no submitted artifacts are selected.
    submission = review if unique_row else None
    adapter = request_binding_support()
    binding = adapter.binding
    try:
        path, digest = submitted_binding_manifest(result, sut_path, read_errors=read_errors)
    except ValueError as exc:
        if submission:
            submission.manifest_error = str(exc)
        submitted = {}
    else:
        witness_errors: list[OSError] = []
        submitted = adapter.comparison_witnesses(
            path, digest, read_errors=witness_errors, read=submission.read_submitted if submission else None)
        for exc in witness_errors:
            record_read_error(read_errors, "request_binding_artifacts", exc, binding_read=True)
    if not submitted and not use_fixture:
        return []
    try:
        role = "admission_request"
        path = resolve_artifact_path(case, role)
        read = review.read_fixture if review else lambda path: sources.strict_read(path, adapter)
        request = read(path)
        if use_fixture:
            role = "admission_receipt"
            path = resolve_artifact_path(case, role)
            receipt = read(path)
            admission = binding.decode(receipt)
            adapter.validate_receipt_references(admission)
        else:
            admission, _, failure = (review.read_source("admission_receipt") if review
                                     else _read_case_source(case, "admission_receipt"))
            if failure:
                return [f"admission_receipt: {failure.message}"]
        adapter.validate_pinned_order(binding.decode(request), admission, submitted)
        if not use_fixture:
            return []
        # Assess only references fixed by the selected fixture. An absent
        # witness alone cannot disqualify a valid submission.
        role = "request_binding_manifest"
        path = resolve_artifact_path(case, role)
        artifacts = adapter.fixture_witnesses(path, read=read)
        artifacts.update(submitted)
        pinned = binding.reference(request)
        artifacts[pinned["uri"]] = request
        assessment = binding.assess_request_binding(
            receipt, artifacts, required_contract=case["request_binding"]["required_contract"],
            expected_admission_request_ref=pinned,
        )
    except OSError as exc:
        return ["request_binding: " + fixture_read_diagnostic(binding_fixture_read_failure(exc, role, path))]
    except (ValueError, TypeError) as exc:
        return [f"request_binding: {exc}"]
    return ["request_binding: " + cause for cause in adapter.established_failures(assessment)]


def check_selected_binding_receipts(
    records: list[tuple[Path, dict[str, Any]]], normalized: dict[str, Any],
    invalid: dict[str, list[str]], sut_path: Path, *, reviews: dict[str, _CaseReview] | None = None,
) -> list[str]:
    # An ambiguous row cannot select a fixture. Independently pinned
    # content can still show that neither mode could satisfy the case.
    cases = {case["case_id"]: case for _, case in records
             if case["category"] != "linkage" and "request_binding" in case}
    if not cases:
        return []
    errors: list[str] = []
    for result in normalized["submitted_rows"]:
        case_id = result.get("case_id") if isinstance(result, dict) else None
        if not isinstance(case_id, str) or case_id not in cases:
            continue
        case = cases[case_id]
        key = fixture_check_name(case)
        if key in invalid:
            continue
        row = normalized["cases_by_id"][case_id]
        use_fixture = (not row["duplicate"] and not row["artifact_mode_failures"]
                       and not normalized["default_artifact_mode_failure"]
                       and row["artifact_mode"] == SUT_ARTIFACT_MODE_CORPUS)
        read_errors: list[str] = []
        review = reviews.get(case_id) if reviews else None
        failures = selected_binding_failures(
            case, result, sut_path, use_fixture=use_fixture, read_errors=read_errors,
            review=review, unique_row=not row["duplicate"])
        if review and not row["duplicate"]:
            review.submitted_errors.extend(read_errors)
        errors.extend(f"sut_results.{case_id}.{error}" for error in read_errors)
        if failures:
            invalid[key] = failures
    return errors


def binding_file_failure(
    exc: OSError, *, manifest: Path, receipt: Path | None = None, request: Path | None = None,
) -> str:
    """Identify the failed dependency without persisting its directory or OS message."""
    path = Path(exc.filename) if isinstance(exc.filename, str) else None
    roles = {receipt: "admission_receipt", request: "admission_request", manifest: "request_binding_artifacts"}
    role = roles.get(path, "request_binding") if path is not None else "request_binding"
    if path is not None and path not in roles and path.parent == manifest.parent:
        # Manifest members are validated single filenames, relative to the manifest.
        role = f"request_binding_artifacts member {path.name}"
    return f"{role}: {binding_io_reason(exc)}"


def binding_io_reason(exc: OSError) -> str:
    adapter = request_binding_support()
    if isinstance(exc, adapter.UnavailableFixture):
        return exc.strerror
    if isinstance(exc, FileNotFoundError):
        return "file not found"
    if isinstance(exc, adapter.FinalSymlinkError):
        return adapter.LINK_REFUSAL
    return errno.errorcode.get(exc.errno, type(exc).__name__)


def binding_fixture_read_failure(exc: OSError, role: str, manifest: Path | None = None) -> _SourceFailure:
    """Use the selected corpus role even if the OS supplied no filename."""
    if role == "request_binding_manifest" and manifest is not None and isinstance(exc.filename, str):
        path = Path(exc.filename)
        if path != manifest and path.parent == manifest.parent:
            role += f" member {path.name}"
    adapter = request_binding_support()
    rejected = (isinstance(exc, adapter.FinalSymlinkError)
                or isinstance(exc, adapter.UnavailableFixture) and exc.policy_rejected)
    return _SourceFailure(f"{role}: {binding_io_reason(exc)}", read_error=True, policy_rejected=rejected)


def fixture_read_diagnostic(failure: _SourceFailure) -> str:
    if failure.policy_rejected:
        return f"fixture input rejected ({failure.message})"
    return f"cannot read fixture ({failure.message}). Check local access and retry."


def evaluate_request_binding(case: dict[str, Any], *, sut_result: dict[str, Any] | None = None,
                             sut_results_path: Path | None = None,
                             artifact_mode: str | None = None,
                             read_errors: list[str] | None = None,
                             fixture_errors: list[_SourceFailure] | None = None,
                             fixture: Any = None,
                             review: _CaseReview | None = None) -> dict[str, Any] | None:
    if "request_binding" not in case:
        if sut_result is not None and "request_binding_artifacts" in sut_result:
            return {"assessment": None, "failures": [UNREQUESTED_BINDING]}
        return None
    failures: list[str] = []
    assessment = None
    try:
        config = case["request_binding"]
        if (not isinstance(config, dict) or set(config) != {"required_contract"}
                or not isinstance(config.get("required_contract"), str) or not config["required_contract"]):
            raise ValueError("invalid required binding contract")
        receipt_path = resolve_artifact_path(case, "admission_receipt")
        manifest_path = resolve_artifact_path(case, "request_binding_manifest")
        receipt_digest = manifest_digest = None
        if sut_results_path is not None:
            if sut_result is None:
                raise ValueError("binding artifacts missing from SUT result")
            if review and review.manifest_error:
                raise ValueError(review.manifest_error)
            manifest_path, manifest_digest = submitted_binding_manifest(
                sut_result, sut_results_path, read_errors=read_errors)
            if artifact_mode == SUT_ARTIFACT_MODE_GENERATED:
                generated = sut_result.get("generated_artifacts")
                receipt_ref = generated.get("admission_receipt") if isinstance(generated, dict) else None
                failures.extend(sut_artifact_ref_failures(receipt_ref, "binding.admission_receipt", require_media_type=True))
                if not isinstance(receipt_ref, dict):
                    raise ValueError("generated admission receipt required for binding")
                if review and review.receipt_path_errors:
                    receipt_path, path_failures = None, review.receipt_path_errors
                else:
                    receipt_path, path_failures = resolve_sut_generated_artifact_path(
                        receipt_ref, sut_results_path, "binding.admission_receipt",
                        reject_symlinks=True, read_errors=read_errors)
                failures.extend(path_failures)
                receipt_digest = receipt_ref.get("digest")
            if failures or receipt_path is None or manifest_path is None:
                raise ValueError("invalid SUT binding artifact references")
        request_path = resolve_artifact_path(case, "admission_request")
        adapter = request_binding_support()
        if fixture is None and review:
            fixture = adapter.FixtureInputs(read=review.read_fixture)
        try:
            assessment = adapter.assess(
                required_contract=config["required_contract"], receipt_path=receipt_path,
                admission_path=request_path, manifest_path=manifest_path,
                receipt_digest=receipt_digest, manifest_digest=manifest_digest,
                fixture=fixture, read_submitted=review.read_submitted if review else None,
            )
        except adapter.FixtureReadError as exc:
            # Even ENOENT here concerns a selected corpus input, not a
            # missing file in the submission.
            failure = binding_fixture_read_failure(exc.error, exc.role, manifest_path)
            if fixture_errors is not None:
                fixture_errors.append(failure)
            raise ValueError(failure.message) from exc
        except OSError as exc:
            record_read_error(read_errors, "request_binding", exc, binding_read=True)
            raise ValueError(binding_file_failure(
                exc, manifest=manifest_path, receipt=receipt_path, request=request_path,
            )) from exc
        if not assessment["binding_requirement_met"]:
            failures.extend(check["cause"] for check in assessment["checks"]
                            if "cause" in check and check["name"] not in {
                                "execution.actual_input", "evidence.authentication"})
            if not failures:
                failures.append("required request binding was not established")
    except (ValueError, TypeError) as exc:
        failures.append(str(exc))
    return {"assessment": assessment, "failures": failures}


def request_binding_satisfied(block: Any) -> bool:
    """Binding success is independent of the enclosing conformance verdict."""
    assessment = block.get("assessment") if isinstance(block, dict) else None
    return (isinstance(assessment, dict) and block.get("failures") == []
            and assessment.get("status") == "checked" and assessment.get("pass") is True
            and assessment.get("binding_requirement_met") is True)


def request_binding_coverage(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Report preimage coverage separately from fixture/implementation matches."""
    required = [case for case in cases if case.get("request_binding_required") is True]
    satisfied = sum(request_binding_satisfied(case.get("request_binding")) for case in required)
    return {"required_cases": len(required), "satisfied_cases": satisfied,
            "not_required_cases": len(cases) - len(required),
            "all_cases_satisfied": bool(cases) and satisfied == len(cases)}


def evaluate_case(case_path: Path) -> dict[str, Any]:
    return evaluate_loaded_case(read_json(case_path))


def load_fixture_inputs(
    case: dict[str, Any], *, review: _CaseReview | None = None,
) -> tuple[_FixtureBasis, list[str]]:
    """Read each declared receipt and keep the diagnostic from that same read."""
    failures: list[str] = []

    def read_receipt(role: str) -> dict[str, Any] | None:
        if role not in case_artifacts(case):
            return None
        receipt, _, failure = review.read_source(role) if review else _read_case_source(case, role)
        if failure:
            failures.append(f"{role}: unavailable fixture receipt ({failure.message})")
            return None
        failures.extend(receipt_projection_failures(receipt, role, admission=role == "admission_receipt"))
        return receipt

    if (case["category"] == "linkage" or "linkage_checks" in case) and not case.get("linkage_checks"):
        failures.append("linkage_checks: at least one check is required")
    # Validate the expectation itself even when a receipt is available.
    # Attenuation can either permit execution or require a fresh permit.
    if case["category"] != "linkage":
        decision = expected_outcome(case)
        if decision in ("allow", "deny") and expected_should_execute(case) != (decision == "allow"):
            failures.append(f"expected.should_execute contradicts admission decision {decision}")
    admission = read_receipt("admission_receipt")
    post = read_receipt("post_execution_receipt")
    # Do not issue a comparison that no submitter can satisfy. Validate
    # only the references selected by this case, not every fixture file.
    if "sut_inputs" in case:
        required_sut_artifacts(case, errors=failures, review=review)
    failures.extend(post_execution_policy_violation_token_failures(post))
    return _FixtureBasis(case, admission, post), failures


def evaluate_loaded_case(case: dict[str, Any], *, review: _CaseReview | None = None) -> dict[str, Any]:
    with _observe_case_reads(review):
        return _evaluate_fixture(*load_fixture_inputs(case, review=review), review=review)


def _evaluate_fixture(
    basis: _FixtureBasis, failures: list[str], *, review: _CaseReview | None = None,
) -> dict[str, Any]:
    case = basis.case
    admission, post_execution = basis.admission, basis.post
    # Every declared request supplies evidence vocabulary to this check.
    # A read failure must not look like a case without a request.
    admission_request = None
    if "admission_request" in case_artifacts(case):
        admission_request, error = read_case_artifact(case, "admission_request")
        if error:
            failures.append(f"admission_request: {error}")
    a2a_metadata = load_artifact(case, "a2a_metadata")

    expected_codes = [str(code) for code in case["expected"]["reason_codes"]]
    actual_codes, linkage_failures = _observe_linkage(basis, warn=True)
    if case["category"] == "linkage":
        if "admission_decision" in case["expected"] and case["expected"]["admission_decision"] != actual_decision(admission):
            linkage_failures.append("expected.admission_decision differs from the admission receipt")
    else:
        actual_codes = actual_reason_codes(admission)
    expected = expected_outcome(case)
    actual = observed_outcome(case, admission, post_execution)
    expected_execute = expected_should_execute(case)
    actual_execute = actual_should_execute(admission)
    jose_results, jose_failures = evaluate_jose_checks(case)

    failures.extend(
        directly_dereferenced_artifact_failures(admission, post_execution)
    )
    if actual != expected:
        failures.append(f"outcome: expected {expected} actual {actual}")
    if actual_execute != expected_execute:
        failures.append(f"should_execute: expected {expected_execute} actual {actual_execute}")
    if actual_codes != expected_codes:
        failures.append(f"reason_codes: expected {expected_codes} actual {actual_codes}")
    failures.extend(reason_code_order_failures(expected_codes, expected, label="expected_reason_codes"))
    failures.extend(reason_code_order_failures(actual_codes, actual, label="actual_reason_codes"))

    failures.extend(named_check_failures(case, admission, post_execution, a2a_metadata, jose_results))
    failures.extend(evaluate_integrity_checks(case))
    failures.extend(evaluate_trust_checks(case))
    failures.extend(jose_failures)
    failures.extend(linkage_failures)
    failures.extend(evaluate_policy_snapshot_checks(case, admission, a2a_metadata))
    failures.extend(evaluate_artifact_reference_checks(case, admission_request, admission, post_execution, a2a_metadata))
    failures.extend(evaluate_attenuation_checks(case, admission))
    failures.extend(evaluate_evidence_vocabulary_checks(admission_request, admission))
    failures.extend(evaluate_al2_context_checks(case))
    failures.extend(sut_input_contract_failures(case))
    binding_read_failures: list[_SourceFailure] = []
    binding_result = evaluate_request_binding(case, fixture_errors=binding_read_failures, review=review)
    for failure in binding_read_failures:
        _record_run_read_failure(case, "request_binding", failure._replace(message=fixture_read_diagnostic(failure)))
    if binding_result is not None:
        failures.extend("request_binding: " + failure for failure in binding_result["failures"])

    result = {
        "case_id": case["case_id"],
        "category": case["category"],
        "request_binding_required": "request_binding" in case,
        "expected_outcome": expected,
        "actual_outcome": actual,
        "expected_should_execute": expected_execute,
        "actual_should_execute": actual_execute,
        "expected_primary_reason_code": primary_reason_code(expected_codes),
        "actual_primary_reason_code": primary_reason_code(actual_codes),
        "expected_reason_codes": expected_codes,
        "actual_reason_codes": actual_codes,
        "pass": not failures,
        "failures": failures,
    }
    if binding_result is not None:
        result["request_binding"] = binding_result
    return result


def run_corpus(corpus_root: Path) -> dict[str, Any]:
    with prepared_inputs(corpus_root) as snapshot:
        return _run_corpus(snapshot)


def _binding_with_read_failures(block: dict[str, Any], errors: list[_SourceFailure]) -> dict[str, Any]:
    """Keep the calculation and any counterevidence, but withhold coverage.

    A peer can encounter an I/O error after this assessment completed.
    Use the enclosing failure list so the assessment still describes the
    bytes actually inspected. Never replace an earlier submission error.
    """
    if block["assessment"] is None:
        return block
    problems = [fixture_read_diagnostic(error) for error in errors if error.read_error]
    if not problems:
        return block
    return {**block, "failures": list(dict.fromkeys(block["failures"] + problems))}


def _finish_reference_case(review: _CaseReview, row: dict[str, Any]) -> None:
    """Apply later failures to the case checks and purchase they actually affect."""
    for name, path in review.observed.items():
        error = review.unavailable(path)
        if error:
            _record_run_read_failure(review.case, name, error)
            row["failures"].append(f"{name}: {error.message}")
    if row["request_binding_required"]:
        errors = review.problems()
        for error in errors:
            if error.read_error:
                _record_run_read_failure(review.case, "request_binding",
                                         error._replace(message=fixture_read_diagnostic(error)))
        binding = _binding_with_read_failures(row["request_binding"], errors)
        if binding is not row["request_binding"]:
            row["request_binding"] = binding
            row["failures"].extend("request_binding: " + msg for msg in binding["failures"])
    row["failures"] = list(dict.fromkeys(row["failures"]))
    row["pass"] = not row["failures"]


def _run_corpus(
    snapshot: _CorpusSnapshot, *, read_errors: list[str] | None = None,
) -> dict[str, Any]:
    corpus_root = snapshot.root
    records = snapshot.records
    input_contract_failures = snapshot.input_failures()
    # Preserve the corpus-wide input contract gate. Other unreadable files
    # need not hide diagnostics for cases whose inputs can still be inspected.
    cases = []
    if read_errors is None:
        read_errors = []
    if not input_contract_failures and not snapshot.selection_failures:
        token = _RUN_READ_ERRORS.set(read_errors)
        try:
            # Start each invocation from the manifest's observations. A
            # nested run must not leak its own failures into the caller.
            failed = snapshot.read_failures.copy()
            reviews = []
            for _, case in records:
                review = _CaseReview(case, failed)
                if "request_binding" in case:
                    review.select_reference()
                    manifest_review = snapshot.bindings.get(case["case_id"])
                    if manifest_review:
                        review.members.update(manifest_review.members)
                        review.refused.update(manifest_review.refused)
                reviews.append(review)
                cases.append(evaluate_loaded_case(case, review=review))
            if failed:
                for review, row in zip(reviews, cases):
                    _finish_reference_case(review, row)
        finally:
            _RUN_READ_ERRORS.reset(token)
    manifest, digest = snapshot.manifest, snapshot.digest
    fatal_errors = list(dict.fromkeys(
        snapshot.load_failures + fixture_diagnostics(snapshot.invalid)
        + loaded_pairing_failures(records) + input_contract_failures + snapshot.manifest_failures
        + [f"reference run input unavailable: {error}" for error in read_errors]
    ))
    failed = sum(1 for item in cases if not item["pass"])
    report = {
        "version": CONFORMANCE_REPORT_VERSION,
        "profile": PROFILE,
        "checked_at": iso_now(),
        "summary": {
            "total": len(cases),
            "passed": len(cases) - failed,
            "failed": failed,
            "skipped": 0,
        },
        "corpus": {
            "name": snapshot.name,
            "root": display_path(corpus_root),
            "artifact_count": len(manifest),
            "digest": digest,
        },
        "cases": cases,
        "request_binding_coverage": request_binding_coverage(cases),
    }
    if not snapshot.case_digests:
        fatal_errors.append("no conformance case files found")
    if fatal_errors:
        report["fatal_errors"] = fatal_errors
    return report


def load_case_expectations(corpus_root: Path) -> list[dict[str, Any]]:
    case_records, _ = load_corpus_case_records(corpus_root)
    return case_expectations(case_records)


def case_expectations(
    case_records: list[tuple[Path, dict[str, Any]]], *, snapshot: _CorpusSnapshot | None = None,
) -> list[dict[str, Any]]:
    expectations: list[dict[str, Any]] = []
    for _, case in case_records:
        expected_reason_codes = [str(code) for code in case["expected"]["reason_codes"]]
        errors: list[str] = []
        review = snapshot.review_for(case) if snapshot else None
        requirements = required_sut_artifacts(case, errors=errors, review=review)
        if errors:
            key = fixture_check_name(case)
            if snapshot is None:
                raise ValueError(f"{key}: {errors[0]}")
            snapshot.invalid.setdefault(key, []).extend(errors)
        expectations.append(
            {
                "case_id": case["case_id"],
                "category": case["category"],
                "expected_outcome": expected_outcome(case),
                "expected_should_execute": expected_should_execute(case),
                "expected_primary_reason_code": primary_reason_code(expected_reason_codes),
                "expected_reason_codes": expected_reason_codes,
                "expected_checks": [
                    {
                        "name": check["name"],
                        "expected": check["expected"],
                    }
                    for check in case["expected"].get("checks", [])
                ],
                "required_artifacts": requirements,
                "case": case,
            }
        )
    return expectations


class _ComparisonInputs:
    """One case's selected inputs. A failed read cannot shrink its requirements."""

    def __init__(self, case: dict[str, Any], errors: list[str] | None = None,
                 review: _CaseReview | None = None):
        self.review = review
        self.case = case
        self.errors = errors
        self._loaded: dict[str, tuple[dict[str, Any] | None, str | None]] = {}
        self._failures: dict[str, _SourceFailure] = {}

    def read(self, name: str) -> tuple[dict[str, Any] | None, str | None]:
        if name not in self._loaded:
            obj, raw, failure = (self.review.read_source(name) if self.review
                                 else _read_case_source(self.case, name))
            if failure:
                message = f"{name}: {failure.message}"
                if self.errors is None:
                    raise ValueError(message)
                self.errors.append(message)
                self._failures[name] = failure._replace(message=message)
            digest = hashlib.sha256(raw).hexdigest() if raw is not None else None
            self._loaded[name] = obj, digest
        return self._loaded[name]

    def digest(self, name: str) -> str | None:
        return self.read(name)[1]

    def digest_requirement(self, name: str, *, named: bool = False) -> dict[str, Any]:
        """Keep the cause with the exact input, even for a partially readable case."""
        if named and name not in case_artifacts(self.case):
            message = f"{name}: artifact reference missing"
            if self.errors is None:
                raise ValueError(message)
            self.errors.append(message)
            return {"expected_digest": None, "source_failure": _SourceFailure(message)}
        digest = self.digest(name)
        if digest is None:
            return {"expected_digest": None, "source_failure": self._failures[name]}
        return {"expected_digest": digest}


def required_sut_artifacts(
    case: dict[str, Any], *, errors: list[str] | None = None, review: _CaseReview | None = None,
) -> dict[str, Any]:
    sources = _ComparisonInputs(case, errors, review)
    artifacts = case_artifacts(case)
    input_artifacts: list[dict[str, Any]] = []
    if "sut_inputs" in case:
        raw_explicit_inputs = case["sut_inputs"]
        explicit_inputs = raw_explicit_inputs if isinstance(raw_explicit_inputs, list) else []
        for item in explicit_inputs:
            if not isinstance(item, dict):
                continue
            artifact_name = item.get("artifact")
            role = item.get("role")
            media_type = item.get("media_type")
            if (
                isinstance(artifact_name, str)
                and artifact_name
                and isinstance(role, str)
                and role
                and isinstance(media_type, str)
                and media_type
            ):
                input_artifacts.append(
                    {
                        "case_artifact": artifact_name,
                        "role": role,
                        "expected_uri": artifacts.get(artifact_name),
                        "expected_media_type": media_type,
                        **sources.digest_requirement(artifact_name, named=True),
                    }
                )

        return {
            "input_artifacts": input_artifacts,
            "receipt_artifacts": [],
            "verification_context": [],
            "proof_artifacts": [],
        }

    receipt_artifacts: list[dict[str, Any]] = []
    for artifact_name in ("admission_receipt", "post_execution_receipt"):
        if isinstance(artifacts, dict) and artifact_name in artifacts:
            receipt_artifacts.append(
                {
                    "name": artifact_name,
                    **sources.digest_requirement(artifact_name),
                }
            )

    context_artifacts: list[dict[str, str]] = []
    for check in case.get("al2_context_checks", []):
        if not isinstance(check, dict):
            continue
        artifact_name = check.get("artifact")
        kind = check.get("kind")
        if isinstance(artifact_name, str) and artifact_name and isinstance(kind, str) and kind:
            context_artifacts.append(
                {
                    "case_artifact": artifact_name,
                    "kind": kind,
                    "expected_digest": sources.digest(artifact_name),
                    "context_bindings": required_context_bindings(case, check, sources=sources),
                }
            )

    proof_artifacts: list[dict[str, str]] = []
    jose_artifact_kinds = {
        "proof_package": "jose_proof_package",
        "detached_payload": "jose_detached_payload",
        "trust_bundle": "jose_trust_bundle",
    }
    for check in case.get("jose_checks", []):
        if not isinstance(check, dict):
            continue
        for field, kind in jose_artifact_kinds.items():
            artifact_name = check.get(field)
            if isinstance(artifact_name, str) and artifact_name:
                proof_artifacts.append(
                    {
                        "case_artifact": artifact_name,
                        "kind": kind,
                        "expected_digest": sources.digest(artifact_name),
                    }
                )

    return {
        "input_artifacts": input_artifacts,
        "receipt_artifacts": receipt_artifacts,
        "verification_context": context_artifacts,
        "proof_artifacts": proof_artifacts,
    }


def artifact_file_binding(sources: _ComparisonInputs, name: str) -> dict[str, Any] | None:
    digest = sources.digest(name)
    if digest is None:
        return None
    return {
        "role": name,
        "source_artifact": name,
        "digest": {"alg": "sha-256", "value": digest},
    }


def value_binding(artifact: dict[str, Any], role: str, source_artifact: str, path: str) -> dict[str, Any] | None:
    try:
        value = get_path(artifact, path)
    except (KeyError, IndexError, TypeError, ValueError):
        return None
    if not isinstance(value, str) or not value:
        return None
    return {
        "role": role,
        "source_artifact": source_artifact,
        "path": path,
        "value": value,
    }


def evidence_bindings(artifact: dict[str, Any], source_artifact: str, path: str, evidence_type: str) -> list[dict[str, Any]]:
    try:
        items = get_path(artifact, path)
    except (KeyError, IndexError, TypeError, ValueError):
        return []
    if not isinstance(items, list):
        return []
    bindings: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict) or item.get("type") != evidence_type:
            continue
        bindings.append(
            {
                "role": "evidence",
                "source_artifact": source_artifact,
                "path": f"{path}[{index}]",
                "evidence_type": evidence_type,
                "digest": digest_descriptor(item),
            }
        )
    return bindings


def context_evidence_type(context_artifact: dict[str, Any], check_kind: Any) -> str | None:
    source = context_artifact.get("source")
    if is_string_enum(source, {"runtime_attestation", "status_bundle"}):
        return source
    if check_kind == "binding" and context_artifact.get("binding") == "runtime":
        return "runtime_attestation"
    if check_kind == "replay":
        return "admission_request"
    return None


def append_binding_once(bindings: list[dict[str, Any]], binding: dict[str, Any] | None) -> None:
    if binding is not None and binding not in bindings:
        bindings.append(binding)


def required_context_bindings(
    case: dict[str, Any], check: dict[str, Any], *, sources: _ComparisonInputs | None = None,
) -> list[dict[str, Any]]:
    bindings: list[dict[str, Any]] = []
    artifacts = case_artifacts(case)
    if sources is None:
        sources = _ComparisonInputs(case)
    admission_receipt = sources.read("admission_receipt")[0] if "admission_receipt" in artifacts else None
    admission_request = sources.read("admission_request")[0] if "admission_request" in artifacts else None
    context_artifact, _ = sources.read(check["artifact"])
    if admission_receipt is not None:
        append_binding_once(bindings, artifact_file_binding(sources, "admission_receipt"))
        append_binding_once(
            bindings,
            value_binding(admission_receipt, "transaction_id", "admission_receipt", "request.transaction_id"),
        )
    if admission_request is not None:
        append_binding_once(bindings, artifact_file_binding(sources, "admission_request"))

    if check.get("kind") == "binding" and admission_receipt is not None:
        append_binding_once(
            bindings,
            value_binding(admission_receipt, "runtime", "admission_receipt", "subject.runtime"),
        )

    evidence_type = context_evidence_type(context_artifact or {}, check.get("kind"))
    if evidence_type and admission_receipt is not None:
        for binding in evidence_bindings(admission_receipt, "admission_receipt", "evidence", evidence_type):
            append_binding_once(bindings, binding)
    if evidence_type and admission_request is not None:
        for binding in evidence_bindings(admission_request, "admission_request", "evidence_refs", evidence_type):
            append_binding_once(bindings, binding)
    return bindings


def digest_descriptor_failures(value: Any, label: str) -> list[str]:
    failures: list[str] = []
    if not isinstance(value, dict):
        return [f"{label}: expected digest object"]
    if value.get("alg") != "sha-256":
        failures.append(f"{label}.alg: expected sha-256 actual {value.get('alg')}")
    digest_value = value.get("value")
    if not isinstance(digest_value, str) or not SHA256_HEX_RE.fullmatch(digest_value):
        failures.append(f"{label}.value: expected lowercase sha-256 hex digest")
    return failures


def digest_descriptors_match(actual: Any, expected: Any) -> bool:
    """Compare valid SHA-256 fields while permitting descriptor annotations."""
    if digest_descriptor_failures(actual, "actual") or digest_descriptor_failures(expected, "expected"):
        return False
    return actual["alg"] == expected["alg"] and actual["value"] == expected["value"]


def sut_artifact_ref_failures(value: Any, label: str, *, require_media_type: bool) -> list[str]:
    failures: list[str] = []
    if not isinstance(value, dict):
        return [f"{label}: expected artifact reference object"]
    uri = value.get("uri")
    if not isinstance(uri, str) or not uri:
        failures.append(f"{label}.uri: expected non-empty string")
    media_type = value.get("media_type")
    if require_media_type and (not isinstance(media_type, str) or not media_type):
        failures.append(f"{label}.media_type: expected non-empty string")
    elif media_type is not None and not isinstance(media_type, str):
        failures.append(f"{label}.media_type: expected string when present")
    failures.extend(digest_descriptor_failures(value.get("digest"), f"{label}.digest"))
    return failures


def sut_artifact_digest_match_failures(value: Any, label: str, expected_digest: Any) -> list[str]:
    if not isinstance(value, dict):
        return []
    digest = value.get("digest")
    if not isinstance(digest, dict):
        return []
    actual_digest = digest.get("value")
    if not isinstance(expected_digest, str):
        return [f"{label}.digest.value: missing expected corpus digest"]
    if actual_digest != expected_digest:
        return [f"{label}.digest.value: expected corpus digest {expected_digest} actual {actual_digest}"]
    return []


def sut_verification_context_failures(value: Any, label: str) -> list[str]:
    failures = sut_artifact_ref_failures(value, label, require_media_type=False)
    if not isinstance(value, dict):
        return failures
    kind = value.get("kind")
    if not isinstance(kind, str) or not kind:
        failures.append(f"{label}.kind: expected non-empty string")
    case_artifact = value.get("case_artifact")
    if not isinstance(case_artifact, str) or not case_artifact:
        failures.append(f"{label}.case_artifact: expected non-empty string")
    raw_bindings = value.get("context_bindings")
    if not isinstance(raw_bindings, list) or not raw_bindings:
        failures.append(f"{label}.context_bindings: expected non-empty array")
    else:
        seen_binding_keys: dict[
            tuple[str, str, str | None, str | None], int
        ] = {}
        for index, binding in enumerate(raw_bindings):
            binding_label = f"{label}.context_bindings[{index}]"
            key, shape_failures = validated_context_binding_key(
                binding,
                binding_label,
            )
            failures.extend(shape_failures)
            if key is None:
                continue
            first_index = seen_binding_keys.get(key)
            if first_index is not None:
                failures.append(
                    f"{binding_label}: duplicate logical binding key "
                    f"role={key[0]} source_artifact={key[1]} path={key[2]} "
                    f"evidence_type={key[3]}; first used at index {first_index}"
                )
            else:
                seen_binding_keys[key] = index
    return failures


def context_binding_shape_failures(value: Any, label: str) -> list[str]:
    _, failures = validated_context_binding_key(value, label)
    return failures


def validated_context_binding_key(
    value: Any,
    label: str,
) -> tuple[
    tuple[str, str, str | None, str | None] | None,
    list[str],
]:
    """Validate a context binding and return only a hash-safe logical key."""
    failures: list[str] = []
    if not isinstance(value, dict):
        return None, [f"{label}: expected object"]
    role = value.get("role")
    if not isinstance(role, str) or role not in {
        "admission_receipt",
        "admission_request",
        "transaction_id",
        "runtime",
        "evidence",
    }:
        failures.append(f"{label}.role: expected known context binding role")
    source_artifact = value.get("source_artifact")
    if not isinstance(source_artifact, str) or not source_artifact:
        failures.append(f"{label}.source_artifact: expected non-empty string")

    requires_digest = isinstance(role, str) and role in {
        "admission_receipt",
        "admission_request",
        "evidence",
    }
    if "digest" in value or requires_digest:
        failures.extend(
            digest_descriptor_failures(value.get("digest"), f"{label}.digest")
        )

    requires_path = isinstance(role, str) and role in {
        "transaction_id",
        "runtime",
        "evidence",
    }
    path = value.get("path") if "path" in value else None
    if "path" in value or requires_path:
        if not isinstance(path, str) or not path:
            failures.append(f"{label}.path: expected non-empty string")

    requires_value = isinstance(role, str) and role in {
        "transaction_id",
        "runtime",
    }
    bound_value = value.get("value") if "value" in value else None
    if "value" in value or requires_value:
        if not isinstance(bound_value, str) or not bound_value:
            failures.append(f"{label}.value: expected non-empty string")

    requires_evidence_type = role == "evidence"
    evidence_type = (
        value.get("evidence_type") if "evidence_type" in value else None
    )
    if "evidence_type" in value or requires_evidence_type:
        if not isinstance(evidence_type, str) or not evidence_type:
            failures.append(
                f"{label}.evidence_type: expected non-empty string"
            )

    if failures:
        return None, failures
    assert isinstance(role, str)
    assert isinstance(source_artifact, str)
    return (role, source_artifact, path, evidence_type), []


def context_binding_match_failures(
    actual_bindings: Any,
    expected_bindings: list[dict[str, Any]],
    label: str,
) -> list[str]:
    if not expected_bindings:
        return []
    if not isinstance(actual_bindings, list):
        return [f"{label}: expected context binding array"]

    actual_by_key: dict[
        tuple[str, str, str | None, str | None], dict[str, Any]
    ] = {}
    duplicate_keys: set[tuple[str, str, str | None, str | None]] = set()
    for index, binding in enumerate(actual_bindings):
        key, _ = validated_context_binding_key(
            binding,
            f"{label}[{index}]",
        )
        if key is None or not isinstance(binding, dict):
            continue
        if key in actual_by_key:
            duplicate_keys.add(key)
        else:
            actual_by_key[key] = binding
    failures: list[str] = []
    for index, expected in enumerate(expected_bindings):
        key, key_failures = validated_context_binding_key(
            expected,
            f"{label}.expected[{index}]",
        )
        if key is None:
            failures.extend(key_failures)
            continue
        if key in duplicate_keys:
            continue
        actual = actual_by_key.get(key)
        if actual is None:
            failures.append(
                f"{label}: missing role={key[0]} source_artifact={key[1]} path={key[2]} evidence_type={key[3]}"
            )
            continue
        if "digest" in expected and not digest_descriptors_match(actual.get("digest"), expected.get("digest")):
            failures.append(f"{label}: digest mismatch for role={key[0]} source_artifact={key[1]} path={key[2]}")
        if "value" in expected and actual.get("value") != expected.get("value"):
            failures.append(f"{label}: value mismatch for role={key[0]} source_artifact={key[1]} path={key[2]}")
    return failures


def sut_proof_artifact_failures(value: Any, label: str) -> list[str]:
    failures = sut_artifact_ref_failures(value, label, require_media_type=True)
    if not isinstance(value, dict):
        return failures
    kind = value.get("kind")
    if not isinstance(kind, str) or kind not in {
        "jose_proof_package",
        "jose_detached_payload",
        "jose_trust_bundle",
    }:
        failures.append(f"{label}.kind: expected JOSE proof artifact kind")
    case_artifact = value.get("case_artifact")
    if not isinstance(case_artifact, str) or not case_artifact:
        failures.append(f"{label}.case_artifact: expected non-empty string")
    return failures


def sut_input_artifact_failures(value: Any, label: str) -> list[str]:
    failures = sut_artifact_ref_failures(value, label, require_media_type=True)
    if not isinstance(value, dict):
        return failures
    allowed_fields = {"case_artifact", "role", "uri", "media_type", "digest"}
    for field in sorted(set(value) - allowed_fields):
        failures.append(f"{label}.{field}: unsupported input artifact field")
    digest = value.get("digest")
    if isinstance(digest, dict):
        for field in sorted(set(digest) - {"alg", "value"}):
            failures.append(f"{label}.digest.{field}: unsupported input digest field")
    case_artifact = value.get("case_artifact")
    role = value.get("role")
    if not isinstance(case_artifact, str) or not case_artifact:
        failures.append(f"{label}.case_artifact: expected non-empty string")
    if not isinstance(role, str) or not role:
        failures.append(f"{label}.role: expected non-empty string")
    return failures


def artifact_entries_by_logical_key(
    entries: list[Any],
    label: str,
) -> tuple[dict[tuple[str, str], dict[str, Any]], set[tuple[str, str]], list[str]]:
    available: dict[tuple[str, str], dict[str, Any]] = {}
    duplicate_keys: set[tuple[str, str]] = set()
    first_index_by_key: dict[tuple[str, str], int] = {}
    failures: list[str] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        case_artifact = entry.get("case_artifact")
        kind = entry.get("kind")
        if not isinstance(case_artifact, str) or not case_artifact:
            continue
        if not isinstance(kind, str) or not kind:
            continue
        key = (case_artifact, kind)
        first_index = first_index_by_key.get(key)
        if first_index is not None:
            duplicate_keys.add(key)
            failures.append(
                f"{label}[{index}]: duplicate logical artifact key "
                f"case_artifact={key[0]} kind={key[1]}; first used at index {first_index}"
            )
        else:
            first_index_by_key[key] = index
            available[key] = entry
    return available, duplicate_keys, failures


def sut_receipt_ref_failures(artifacts: Any, required: dict[str, Any]) -> list[str]:
    name = required["name"]
    label = f"artifacts.{name}"
    if not isinstance(artifacts, dict) or name not in artifacts:
        return [f"{label}: required for this case"]
    ref = artifacts[name]
    return (sut_artifact_ref_failures(ref, label, require_media_type=True)
            + sut_artifact_digest_match_failures(ref, label, required.get("expected_digest")))


def sut_result_artifact_failures(result: dict[str, Any], requirements: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    required_inputs = [
        item for item in requirements.get("input_artifacts", [])
        if isinstance(item, dict)
        and isinstance(item.get("case_artifact"), str)
        and isinstance(item.get("role"), str)
    ]
    required_receipts = [
        receipt for receipt in requirements.get("receipt_artifacts", [])
        if isinstance(receipt, dict) and isinstance(receipt.get("name"), str)
    ]
    required_contexts = [
        context for context in requirements.get("verification_context", [])
        if isinstance(context, dict)
    ]
    required_proofs = [
        proof for proof in requirements.get("proof_artifacts", [])
        if isinstance(proof, dict)
    ]
    artifacts = result.get("artifacts")
    if (
        not required_inputs
        and isinstance(artifacts, dict)
        and "input_artifacts" in artifacts
    ):
        failures.append(
            "artifacts.input_artifacts: not allowed when the case does not declare authoritative sut_inputs"
        )
    if not required_inputs and not required_receipts and not required_contexts and not required_proofs:
        return failures

    if not isinstance(artifacts, dict):
        return ["artifacts: expected object with required artifact references"]

    if required_inputs:
        for key in sorted(set(artifacts) - {"input_artifacts"}):
            failures.append(
                f"artifacts.{key}: not allowed when the case declares authoritative sut_inputs"
            )

        raw_inputs = artifacts.get("input_artifacts")
        if not isinstance(raw_inputs, list) or not raw_inputs:
            failures.append("artifacts.input_artifacts: required non-empty array for this case")
            raw_inputs = []
        elif not all(isinstance(item, dict) for item in raw_inputs):
            failures.append("artifacts.input_artifacts: expected array of objects")
            raw_inputs = [item for item in raw_inputs if isinstance(item, dict)]

        actual_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        duplicate_keys: set[tuple[str, str]] = set()
        for index, item in enumerate(raw_inputs):
            label = f"artifacts.input_artifacts[{index}]"
            failures.extend(sut_input_artifact_failures(item, label))
            if not isinstance(item, dict):
                continue
            case_artifact = item.get("case_artifact")
            role = item.get("role")
            if not isinstance(case_artifact, str) or not case_artifact:
                continue
            if not isinstance(role, str) or not role:
                continue
            key = (case_artifact, role)
            if key in actual_by_key:
                duplicate_keys.add(key)
                failures.append(
                    f"{label}: duplicate logical input artifact key "
                    f"case_artifact={case_artifact} role={role}"
                )
            else:
                actual_by_key[key] = item

        for expected_input in required_inputs:
            key = (expected_input["case_artifact"], expected_input["role"])
            if key in duplicate_keys:
                continue
            actual_input = actual_by_key.get(key)
            if actual_input is None:
                failures.append(
                    "artifacts.input_artifacts: "
                    f"missing case_artifact={key[0]} role={key[1]}"
                )
                continue
            failures.extend(
                sut_artifact_digest_match_failures(
                    actual_input,
                    f"artifacts.input_artifacts case_artifact={key[0]} role={key[1]}",
                    expected_input.get("expected_digest"),
                )
            )
            expected_uri = expected_input.get("expected_uri")
            if actual_input.get("uri") != expected_uri:
                failures.append(
                    "artifacts.input_artifacts: "
                    f"uri mismatch for case_artifact={key[0]} role={key[1]}; "
                    f"expected {expected_uri} actual {actual_input.get('uri')}"
                )
            expected_media_type = expected_input.get("expected_media_type")
            if actual_input.get("media_type") != expected_media_type:
                failures.append(
                    "artifacts.input_artifacts: "
                    f"media_type mismatch for case_artifact={key[0]} role={key[1]}; "
                    f"expected {expected_media_type} actual {actual_input.get('media_type')}"
                )

        expected_keys = {
            (expected_input["case_artifact"], expected_input["role"])
            for expected_input in required_inputs
        }
        for case_artifact, role in sorted(set(actual_by_key) - expected_keys):
            failures.append(
                "artifacts.input_artifacts: "
                f"unexpected case_artifact={case_artifact} role={role}"
            )

    for required_receipt in required_receipts:
        failures.extend(sut_receipt_ref_failures(artifacts, required_receipt))

    raw_contexts = artifacts.get("verification_context", [])
    if required_contexts:
        if not isinstance(raw_contexts, list) or not raw_contexts:
            failures.append("artifacts.verification_context: required non-empty array for this case")
            raw_contexts = []
        elif not all(isinstance(context, dict) for context in raw_contexts):
            failures.append("artifacts.verification_context: expected array of objects")
            raw_contexts = [context for context in raw_contexts if isinstance(context, dict)]
        for index, context in enumerate(raw_contexts):
            failures.extend(
                sut_verification_context_failures(
                    context,
                    f"artifacts.verification_context[{index}]",
                )
            )

        available_contexts, duplicate_context_keys, duplicate_context_failures = artifact_entries_by_logical_key(
            raw_contexts,
            "artifacts.verification_context",
        )
        failures.extend(duplicate_context_failures)
        for expected_context in required_contexts:
            key = (expected_context.get("case_artifact"), expected_context.get("kind"))
            if key in duplicate_context_keys:
                continue
            context_ref = available_contexts.get(key)
            if context_ref is None:
                failures.append(
                    "artifacts.verification_context: "
                    f"missing case_artifact={key[0]} kind={key[1]}"
                )
                continue
            failures.extend(
                sut_artifact_digest_match_failures(
                    context_ref,
                    f"artifacts.verification_context case_artifact={key[0]} kind={key[1]}",
                    expected_context.get("expected_digest"),
                )
            )
            failures.extend(
                context_binding_match_failures(
                    context_ref.get("context_bindings"),
                    [
                        binding
                        for binding in expected_context.get("context_bindings", [])
                        if isinstance(binding, dict)
                    ],
                    f"artifacts.verification_context case_artifact={key[0]} kind={key[1]}.context_bindings",
                )
            )
    elif raw_contexts is not None:
        if not isinstance(raw_contexts, list):
            failures.append("artifacts.verification_context: expected array when present")
        else:
            for index, context in enumerate(raw_contexts):
                failures.extend(
                    sut_verification_context_failures(
                        context,
                        f"artifacts.verification_context[{index}]",
                    )
                )
            _, _, duplicate_context_failures = artifact_entries_by_logical_key(
                raw_contexts,
                "artifacts.verification_context",
            )
            failures.extend(duplicate_context_failures)

    raw_proofs = artifacts.get("proof_artifacts", [])
    if required_proofs:
        if not isinstance(raw_proofs, list) or not raw_proofs:
            failures.append("artifacts.proof_artifacts: required non-empty array for this case")
            raw_proofs = []
        elif not all(isinstance(proof, dict) for proof in raw_proofs):
            failures.append("artifacts.proof_artifacts: expected array of objects")
            raw_proofs = [proof for proof in raw_proofs if isinstance(proof, dict)]
        for index, proof in enumerate(raw_proofs):
            failures.extend(
                sut_proof_artifact_failures(
                    proof,
                    f"artifacts.proof_artifacts[{index}]",
                )
            )

        available_proofs, duplicate_proof_keys, duplicate_proof_failures = artifact_entries_by_logical_key(
            raw_proofs,
            "artifacts.proof_artifacts",
        )
        failures.extend(duplicate_proof_failures)
        for expected_proof in required_proofs:
            key = (expected_proof.get("case_artifact"), expected_proof.get("kind"))
            if key in duplicate_proof_keys:
                continue
            proof_ref = available_proofs.get(key)
            if proof_ref is None:
                failures.append(
                    "artifacts.proof_artifacts: "
                    f"missing case_artifact={key[0]} kind={key[1]}"
                )
                continue
            failures.extend(
                sut_artifact_digest_match_failures(
                    proof_ref,
                    f"artifacts.proof_artifacts case_artifact={key[0]} kind={key[1]}",
                    expected_proof.get("expected_digest"),
                )
            )
    elif raw_proofs is not None:
        if not isinstance(raw_proofs, list):
            failures.append("artifacts.proof_artifacts: expected array when present")
        else:
            for index, proof in enumerate(raw_proofs):
                failures.extend(
                    sut_proof_artifact_failures(
                        proof,
                        f"artifacts.proof_artifacts[{index}]",
                    )
                )
            _, _, duplicate_proof_failures = artifact_entries_by_logical_key(
                raw_proofs,
                "artifacts.proof_artifacts",
            )
            failures.extend(duplicate_proof_failures)

    return failures


def usable_path_text(name: Any) -> bool:
    return (isinstance(name, str) and bool(name) and "\x00" not in name
            and not any(0xD800 <= ord(ch) <= 0xDFFF for ch in name))


def case_file_name(name: Any) -> bool:
    """A missing file has a name to reserve. A directory cannot name the selected file."""
    return (usable_path_text(name) and os.path.basename(name) not in ("", ".", "..")
            and not sources.is_dir(ROOT / name))


def submitted_relative_path(value: dict[str, Any], label: str) -> tuple[Path | None, list[str]]:
    """Parse the declared name before resolving any links in this copy."""
    local_path = value.get("local_path")
    if "local_path" in value and (not isinstance(local_path, str) or not local_path):
        return None, [f"{label}.local_path: expected non-empty string when present"]

    path_value = local_path if isinstance(local_path, str) and local_path else value.get("uri")
    if not isinstance(path_value, str) or not path_value:
        return None, [f"{label}: local artifact path is unavailable"]
    if "\x00" in path_value:
        return None, [f"{label}.local_path: NUL characters are not allowed"]
    if not usable_path_text(path_value):
        return None, [f"{label}.local_path: invalid Unicode in file name"]
    if "://" in path_value:
        return None, [f"{label}.local_path: required when uri is not a local path"]

    raw_path = Path(path_value)
    if raw_path.is_absolute():
        return None, [f"{label}.local_path: absolute paths are not allowed"]
    if ".." in raw_path.parts:
        return None, [f"{label}.local_path: parent traversal is not allowed"]
    return raw_path, []


def resolve_sut_generated_artifact_path(
    value: dict[str, Any],
    sut_results_path: Path,
    label: str,
    *,
    reject_symlinks: bool = False,
    require_file: bool = True,
    read_errors: list[str] | None = None,
) -> tuple[Path | None, list[str]]:
    raw_path, failures = submitted_relative_path(value, label)
    if raw_path is None:
        return None, failures
    try:
        artifact_root = sources.resolve(sut_results_path.parent)
        candidate = artifact_root / raw_path
        if reject_symlinks:
            component = artifact_root
            for part in raw_path.parts:
                component /= part
                try:
                    mode = sources.info(component, follow=False).st_mode
                except FileNotFoundError:
                    break
                if stat.S_ISLNK(mode):
                    return None, [f"{label}.local_path: symbolic links are not allowed"]
        resolved = sources.resolve(candidate)
        if not resolved.is_relative_to(artifact_root):
            return None, [f"{label}.local_path: resolved path escapes the SUT result directory"]
        # Path.is_file() can turn a permissions or device error into False.
        if require_file and not stat.S_ISREG(sources.info(candidate).st_mode):
            return None, [f"{label}: expected a regular file"]
    except FileNotFoundError:
        return None, [f"{label}: generated artifact file not found"]
    except NotADirectoryError:
        return None, [f"{label}.local_path: path component is not a directory"]
    except (OSError, ValueError, RuntimeError) as exc:
        record_read_error(read_errors, label, exc, binding_read=reject_symlinks)
        # pathlib can raise before open(), including RuntimeError for symlink
        # loops on older supported Python versions. Both report entrypoints
        # must retain a structured failure rather than abort report generation.
        return None, [f"{label}.local_path: unable to inspect generated artifact path ({type(exc).__name__})"]
    # Preserve the submitted path for the binding adapter's O_NOFOLLOW open.
    acquired = sources.ACTIVE.get()
    if acquired is not None and not acquired.judging:
        acquired.select(candidate)
    return candidate if reject_symlinks else resolved, []


def load_sut_generated_artifact(
    value: Any,
    sut_results_path: Path,
    label: str,
    *,
    require_request_binding: bool = False,
    reject_symlinks: bool = False,
    read_errors: list[str] | None = None,
    review: _CaseReview | None = None,
) -> tuple[dict[str, Any] | None, Path | None, list[str]]:
    failures = sut_artifact_ref_failures(value, label, require_media_type=True)
    if not isinstance(value, dict):
        return None, None, failures

    path, path_failures = resolve_sut_generated_artifact_path(
        value, sut_results_path, label, reject_symlinks=require_request_binding or reject_symlinks,
        read_errors=read_errors)
    failures.extend(path_failures)
    if path is None:
        if review:
            # Preserve the binding reader's labels for saved failures.
            review.receipt_path_errors = [
                error.replace(label, "binding.admission_receipt", 1) for error in path_failures
            ]
        return None, None, failures

    try:
        file_size = sources.info(path).st_size
    except OSError as exc:
        record_read_error(read_errors, label, exc, binding_read=require_request_binding or reject_symlinks)
        if review:
            review.remember_submission_error(path, exc)
        failures.append(f"{label}: unable to inspect generated artifact: {exc}")
        return None, path, failures
    if file_size > MAX_GENERATED_ARTIFACT_BYTES:
        failures.append(
            f"{label}: generated artifact exceeds {MAX_GENERATED_ARTIFACT_BYTES} byte limit"
        )
        return None, path, failures

    try:
        if require_request_binding:
            read = review.read_submitted if review else lambda path: sources.strict_read(path, request_binding_support())
            raw_bytes = read(path)
        else:
            raw_bytes = sources.read(path, MAX_GENERATED_ARTIFACT_BYTES)
    except (OSError, ValueError) as exc:
        record_read_error(read_errors, label, exc, binding_read=require_request_binding or reject_symlinks)
        failures.append(f"{label}: unable to read generated artifact: {exc}")
        return None, path, failures
    if len(raw_bytes) > MAX_GENERATED_ARTIFACT_BYTES:
        failures.append(
            f"{label}: generated artifact exceeds {MAX_GENERATED_ARTIFACT_BYTES} byte limit"
        )
        return None, path, failures

    digest = value.get("digest")
    submitted_digest = digest.get("value") if isinstance(digest, dict) else None
    actual_digest = hashlib.sha256(raw_bytes).hexdigest()
    if submitted_digest != actual_digest:
        failures.append(
            f"{label}.digest.value: expected submitted artifact digest {submitted_digest} actual {actual_digest}"
        )

    try:
        if require_request_binding:
            artifact = request_binding_support().binding.decode(raw_bytes)
        else:
            artifact = strict_json_loads(raw_bytes.decode("utf-8"))
    except JsonDepthError as exc:
        problem = f"{label}: runner input limit ({exc})"
        if read_errors is not None:
            read_errors.append(problem)
        failures.append(problem)
        return None, path, failures
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        failures.append(f"{label}: generated artifact must be a UTF-8 JSON object: {exc}")
        return None, path, failures
    if not isinstance(artifact, dict):
        failures.append(f"{label}: generated artifact must be a JSON object")
        return None, path, failures
    return artifact, path, failures


def json_semantic_equal(left: Any, right: Any) -> bool:
    """Compare JSON values, allowing equivalent number representations only."""
    return json_value_equal(left, right, equivalent_numbers=True)


def semantic_projection_failures(
    expected: Any,
    actual: Any,
    label: str,
    *,
    limit: int = 8,
) -> list[str]:
    failures: list[str] = []

    def visit(expected_value: Any, actual_value: Any, path: str) -> None:
        if len(failures) >= limit:
            return
        if isinstance(expected_value, dict):
            if not isinstance(actual_value, dict):
                failures.append(f"{path}: expected object actual {type(actual_value).__name__}")
                return
            for key in sorted(set(expected_value) | set(actual_value)):
                if key not in expected_value:
                    failures.append(f"{path}.{key}: unexpected semantic field")
                elif key not in actual_value:
                    failures.append(f"{path}.{key}: required semantic field missing")
                else:
                    visit(expected_value[key], actual_value[key], f"{path}.{key}")
                if len(failures) >= limit:
                    return
            return
        if isinstance(expected_value, list):
            if not isinstance(actual_value, list):
                failures.append(f"{path}: expected array actual {type(actual_value).__name__}")
                return
            if len(expected_value) != len(actual_value):
                failures.append(f"{path}: expected {len(expected_value)} items actual {len(actual_value)}")
                return
            for index, (expected_item, actual_item) in enumerate(zip(expected_value, actual_value)):
                visit(expected_item, actual_item, f"{path}[{index}]")
                if len(failures) >= limit:
                    return
            return
        if not json_semantic_equal(expected_value, actual_value):
            failures.append(f"{path}: expected {expected_value!r} actual {actual_value!r}")

    visit(expected, actual, label)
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


def generated_receipt_names(case: dict[str, Any]) -> set[str]:
    """Receipt roles used for both scoring and preserving submitted files."""
    artifacts = case_artifacts(case)
    return {name for name in GENERATED_ARTIFACT_NAMES if isinstance(artifacts.get(name), str)}


def generated_admission_needs_binding_reader(
    case: dict[str, Any] | None, result: dict[str, Any], *, declared_purchase: bool = False,
) -> bool:
    """Use one receipt read policy, independent of row mode or grading eligibility."""
    return (declared_purchase or case is not None and "request_binding" in case
            or case is None and "request_binding_artifacts" in result)


def generated_sut_artifact_failures(
    result: dict[str, Any],
    expected: dict[str, Any] | None,
    sut_results_path: Path,
    *,
    basis: _FixtureBasis | None,
    read_errors: list[str] | None = None,
    review: _CaseReview | None = None,
    declared_purchase: bool = False,
) -> list[str]:
    failures: list[str] = []
    generated = result.get("generated_artifacts")
    if not isinstance(generated, dict):
        return ["generated_artifacts: expected object for generated-receipts mode"]

    case = expected["case"] if expected is not None else {}

    required_receipt_names = generated_receipt_names(case)
    if expected is None:
        # The case is unavailable. Check only submitted bytes and
        # their own declarations. Never infer requirements from this row.
        required_receipt_names = set(generated) & GENERATED_ARTIFACT_NAMES
        if not required_receipt_names:
            failures.append("generated_artifacts: no recognized receipt to inspect")
    unknown_names = set(generated) - GENERATED_ARTIFACT_NAMES
    for name in sorted(unknown_names):
        failures.append(f"generated_artifacts.{name}: unsupported generated artifact name")
    unexpected_names = (set(generated) & GENERATED_ARTIFACT_NAMES) - required_receipt_names
    for name in sorted(unexpected_names):
        failures.append(f"generated_artifacts.{name}: not applicable to case {case['case_id']}")

    generated_admission: dict[str, Any] | None = None
    expected_admission = basis.admission if basis is not None else None
    if "admission_receipt" in required_receipt_names:
        label = "generated_artifacts.admission_receipt"
        if "admission_receipt" not in generated:
            failures.append(f"{label}: required for generated-receipts mode")
        else:
            generated_admission, _, load_failures = load_sut_generated_artifact(
                generated.get("admission_receipt"),
                sut_results_path,
                label,
                # A damaged title can hide the expectation while the case
                # still independently identifies the purchase and its limits.
                require_request_binding=generated_admission_needs_binding_reader(
                    case if expected is not None else None, result,
                    declared_purchase=declared_purchase or review is not None),
                reject_symlinks=expected is None,
                # Only the admission is part of a generated purchase.
                read_errors=read_errors if read_errors is not None else (review.submitted_errors if review else None),
                review=review,
            )
            failures.extend(load_failures)
            admission_ref = generated.get("admission_receipt")
            if (
                isinstance(admission_ref, dict)
                and admission_ref.get("media_type") != "application/vate-admission-receipt+json"
            ):
                failures.append(
                    f"{label}.media_type: expected application/vate-admission-receipt+json "
                    f"actual {admission_ref.get('media_type')}"
                )
            if generated_admission is not None:
                failures.extend(receipt_projection_failures(generated_admission, label, admission=True))
                if expected_admission is not None:
                    failures.extend(semantic_projection_failures(
                        admission_receipt_semantic_projection(expected_admission),
                        admission_receipt_semantic_projection(generated_admission),
                        f"{label}.semantics",
                    ))
                    failures.extend(admission_expectation_failures(case, generated_admission, label))

    generated_post: dict[str, Any] | None = None
    expected_post = basis.post if basis is not None else None
    if "post_execution_receipt" in required_receipt_names:
        label = "generated_artifacts.post_execution_receipt"
        if "post_execution_receipt" not in generated:
            failures.append(f"{label}: required for generated-receipts mode")
        else:
            generated_post, _, load_failures = load_sut_generated_artifact(
                generated.get("post_execution_receipt"),
                sut_results_path,
                label,
                reject_symlinks=expected is None,
                read_errors=read_errors,
            )
            failures.extend(load_failures)
            post_ref = generated.get("post_execution_receipt")
            if (
                isinstance(post_ref, dict)
                and post_ref.get("media_type") != "application/vate-post-execution-receipt+json"
            ):
                failures.append(
                    f"{label}.media_type: expected application/vate-post-execution-receipt+json "
                    f"actual {post_ref.get('media_type')}"
                )
            if generated_post is not None:
                failures.extend(receipt_projection_failures(generated_post, label, admission=False))
                failures.extend(f"{label}: {error}" for error in post_execution_policy_violation_token_failures(generated_post))
                if expected_post is not None:
                    failures.extend(semantic_projection_failures(
                        post_execution_receipt_semantic_projection(expected_post),
                        post_execution_receipt_semantic_projection(generated_post),
                        f"{label}.semantics",
                    ))

    if generated_post is not None and "admission_receipt" in required_receipt_names:
        linked = generated_post.get("admission")
        reference = generated.get("admission_receipt")
        uri = reference.get("uri") if isinstance(reference, dict) else None
        if not isinstance(uri, str) or not isinstance(linked, dict) or linked.get("uri") != uri:
            failures.append(
                "generated_artifacts.linkage.uri_match: post-execution admission.uri must equal "
                "generated_artifacts.admission_receipt.uri"
            )

    if (
        generated_admission is not None
        and generated_post is not None
        and expected_admission is not None
        and expected_post is not None
        and expected is not None
        and basis is not None
    ):
        failures.extend(generated_link_relation_failures(
            expected_admission, expected_post, generated_admission, generated_post
        ))
        generated_codes, linkage_failures = _observe_linkage(basis, submitted=(generated_admission, generated_post))
        if case.get("category") == "linkage":
            if generated_codes != expected["expected_reason_codes"]:
                failures.append(
                    "generated_artifacts.linkage.reason_codes: "
                    f"expected {expected['expected_reason_codes']} actual {generated_codes}"
                )
            generated_outcome = observed_outcome(case, generated_admission, generated_post)
            if generated_outcome != expected["expected_outcome"]:
                failures.append(
                    "generated_artifacts.post_execution_receipt.result.outcome: "
                    f"expected {expected['expected_outcome']} actual {generated_outcome}"
                )
        for failure in linkage_failures:
            failures.append(f"generated_artifacts.linkage: {failure}")

    return failures


def sut_result_envelope_failures(sut_results: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    if try_parse_time(sut_results.get("generated_at")) is None:
        failures.append("sut_results.generated_at: expected valid RFC3339 date-time")

    if "results" not in sut_results or not isinstance(sut_results.get("results"), list):
        failures.append("sut_results.results: expected array")

    implementation = sut_results.get("implementation")
    if not isinstance(implementation, dict):
        failures.append("sut_results.implementation: expected object")
        return failures
    for field in ("name", "type", "version", "language"):
        value = implementation.get(field)
        if not isinstance(value, str) or not value:
            failures.append(
                f"sut_results.implementation.{field}: expected non-empty string"
            )
    for field in ("source", "commit"):
        if field in implementation:
            value = implementation[field]
            if not isinstance(value, str) or not value:
                failures.append(
                    f"sut_results.implementation.{field}: expected non-empty string"
                )
    return failures


def effective_artifact_mode(result: dict[str, Any], default: str) -> tuple[str, list[str]]:
    mode = result.get("artifact_mode", default)
    if not isinstance(mode, str) or mode not in SUT_ARTIFACT_MODES:
        return default, [f"artifact_mode: expected one of {sorted(SUT_ARTIFACT_MODES)} actual {mode}"]
    if default == SUT_ARTIFACT_MODE_GENERATED and mode != default:
        return mode, ["artifact_mode: a generated-receipts default cannot be downgraded per case"]
    return mode, []


def default_sut_artifact_mode(sut_results: dict[str, Any]) -> tuple[str, str | None]:
    default_mode = sut_results.get("artifact_mode", SUT_ARTIFACT_MODE_CORPUS)
    default_mode_failure: str | None = None
    if not isinstance(default_mode, str) or default_mode not in SUT_ARTIFACT_MODES:
        default_mode_failure = (
            "sut_results.artifact_mode: expected one of "
            f"{sorted(SUT_ARTIFACT_MODES)} actual {default_mode}"
        )
        default_mode = SUT_ARTIFACT_MODE_CORPUS
    return default_mode, default_mode_failure


def normalize_sut_results(
    sut_results: dict[str, Any],
    canonical_case_ids: list[str],
    *, additional_case_ids: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Normalize one supplied SUT result without evaluating corpus expectations."""
    structural_failures: list[str] = []
    default_mode, default_mode_failure = default_sut_artifact_mode(sut_results)

    raw_results = sut_results.get("results")
    if not isinstance(raw_results, list):
        structural_failures.append("sut_results.results: expected array")
        raw_results = []

    results_by_case: dict[str, dict[str, Any]] = {}
    duplicate_case_ids: set[str] = set()
    for index, result in enumerate(raw_results):
        if not isinstance(result, dict):
            structural_failures.append(
                f"sut_results.results[{index}]: expected object"
            )
            continue
        case_id = result.get("case_id")
        if not isinstance(case_id, str) or not case_id:
            structural_failures.append(
                f"sut_results.results[{index}]: expected non-empty string case_id"
            )
            continue
        if case_id in results_by_case:
            duplicate_case_ids.add(case_id)
        results_by_case[case_id] = result
    for case_id in sorted(duplicate_case_ids):
        structural_failures.append(
            f"sut_results.results: duplicate case_id {case_id}"
        )

    canonical_case_id_set = set(canonical_case_ids)
    for case_id in sorted(set(results_by_case) - canonical_case_id_set):
        structural_failures.append(
            f"sut_results.results: unknown case_id {case_id}"
        )

    normalized_cases: list[dict[str, Any]] = []
    artifact_mode_counts = {
        mode: 0 for mode in sorted(SUT_ARTIFACT_MODES)
    }
    skipped_count = 0
    for case_id in canonical_case_ids + sorted(set(additional_case_ids) - canonical_case_id_set):
        result = results_by_case.get(case_id)
        artifact_mode = default_mode
        artifact_mode_failures: list[str] = []
        field_failures: list[str] = []
        if result is None:
            actual_outcome = "missing"
            actual_should_execute_value = None
            actual_reason_codes: list[str] = []
            status = "missing"
            state_failure = "sut result missing"
            field_failures.append(state_failure)
        else:
            artifact_mode, artifact_mode_failures = effective_artifact_mode(result, default_mode)
            field_failures.extend(artifact_mode_failures)

            raw_outcome = result.get("outcome")
            if isinstance(raw_outcome, str) and raw_outcome:
                actual_outcome = raw_outcome
            else:
                actual_outcome = "missing"
                field_failures.append("outcome: expected non-empty string")

            raw_should_execute = result.get("should_execute")
            if isinstance(raw_should_execute, bool):
                actual_should_execute_value = raw_should_execute
            else:
                actual_should_execute_value = None
                field_failures.append("should_execute: expected boolean")

            raw_reason_codes = result.get("reason_codes", [])
            if not isinstance(raw_reason_codes, list):
                actual_reason_codes = []
                field_failures.append("reason_codes: expected array")
            else:
                actual_reason_codes = [
                    code
                    for code in raw_reason_codes
                    if isinstance(code, str) and code
                ]
                if len(actual_reason_codes) != len(raw_reason_codes):
                    field_failures.append(
                        "reason_codes: expected non-empty string entries"
                    )

            status = result.get("status")
            state_failure = None
            if status == "skipped":
                state_failure = "sut result skipped"
                skipped_count += int(case_id in canonical_case_id_set)
            elif status != "completed":
                state_failure = (
                    "sut result status: expected completed actual "
                    f"{status}"
                )
            if state_failure is not None:
                field_failures.append(state_failure)

        if case_id in canonical_case_id_set:
            artifact_mode_counts[artifact_mode] += 1
        normalized_cases.append(
            {
                "case_id": case_id,
                "result": result,
                "duplicate": case_id in duplicate_case_ids,
                "status": status,
                "state_failure": state_failure,
                "artifact_mode": artifact_mode,
                "artifact_mode_failures": artifact_mode_failures,
                "actual_outcome": actual_outcome,
                "actual_should_execute": actual_should_execute_value,
                "actual_reason_codes": actual_reason_codes,
                "actual_primary_reason_code": primary_reason_code(
                    actual_reason_codes
                ),
                "field_failures": field_failures,
            }
        )

    return {
        "default_artifact_mode": default_mode,
        "default_artifact_mode_failure": default_mode_failure,
        "structural_failures": structural_failures,
        "submitted_rows": raw_results,
        "duplicate_case_ids": sorted(duplicate_case_ids),
        "cases": [case for case in normalized_cases if case["case_id"] in canonical_case_id_set],
        "cases_by_id": {
            case["case_id"]: case for case in normalized_cases
        },
        "artifact_mode_counts": artifact_mode_counts,
        "skipped_count": skipped_count,
    }


def compare_sut_results(corpus_root: Path, sut_results_path: Path) -> dict[str, Any]:
    with prepared_inputs(corpus_root, sut_results_path) as snapshot:
        return _compare_sut_results(snapshot, sut_results_path)


def _compare_sut_results(snapshot: _CorpusSnapshot, sut_results_path: Path) -> dict[str, Any]:
    corpus_root = snapshot.root
    records, invalid = snapshot.records, snapshot.invalid
    manifest, digest = snapshot.manifest, snapshot.digest
    fatal_errors = list(dict.fromkeys(
        snapshot.load_failures + loaded_pairing_failures(records)
        + snapshot.input_failures() + snapshot.manifest_failures
    ))
    corpus = {
        "name": snapshot.name,
        "root": display_path(corpus_root),
        "artifact_count": len(manifest),
        "digest": digest,
    }
    if not snapshot.case_digests:
        fatal_errors.append("no conformance case files found")
    elif not records:
        fatal_errors.append("no valid conformance cases loaded")

    def stopped_comparison(errors: list[str]) -> dict[str, Any]:
        return {
            "version": CONFORMANCE_REPORT_VERSION,
            "profile": PROFILE,
            "checked_at": iso_now(),
            "summary": {"total": 0, "passed": 0, "failed": 0, "skipped": 0},
            "corpus": corpus,
            "cases": [],
            "request_binding_coverage": request_binding_coverage([]),
            "fatal_errors": fixture_diagnostics(invalid) + errors,
        }

    reviews = snapshot.bindings
    bases = prepare_fixture_bases(snapshot, comparing=True)
    if fatal_errors or invalid:
        # Shared inputs failed. No submission is needed to establish this.
        return stopped_comparison(fatal_errors)

    try:
        sut_results = read_json(sut_results_path)
    except JsonDepthError as exc:
        return stopped_comparison([f"sut_results: runner input limit ({exc})"])
    except OSError as exc:
        return stopped_comparison([f"sut_results: could not read file ({type(exc).__name__}: {exc})"])
    except ValueError as exc:
        return stopped_comparison([f"sut_results: invalid strict JSON input ({type(exc).__name__}: {exc})"])
    # Only an actual result array (including an empty one) can establish
    # that a row was omitted. Never hash or grade a substitute document.
    if not isinstance(sut_results, dict):
        return stopped_comparison(["sut_results: expected object"])
    if not isinstance(sut_results.get("results"), list):
        return stopped_comparison(["sut_results.results: expected array"])

    # A missing selection inside a context is just as consequential as a
    # missing top-level digest. Neither can establish a submitted difference.
    expectations = case_expectations(records, snapshot=snapshot)
    if invalid:
        return stopped_comparison([])

    if sut_results.get("version") != SUT_RESULTS_VERSION:
        fatal_errors.append(f"sut_results.version: expected {SUT_RESULTS_VERSION} actual {sut_results.get('version')}")
    if sut_results.get("profile") != PROFILE:
        fatal_errors.append(f"sut_results.profile: expected {PROFILE} actual {sut_results.get('profile')}")

    sut_corpus = sut_results.get("corpus", {})
    if not isinstance(sut_corpus, dict):
        fatal_errors.append("sut_results.corpus: expected object")
        sut_corpus = {}
    if sut_corpus.get("profile") != PROFILE:
        fatal_errors.append(f"sut_results.corpus.profile: expected {PROFILE} actual {sut_corpus.get('profile')}")
    if not digest_descriptors_match(sut_corpus.get("digest"), digest):
        fatal_errors.append("sut_results.corpus.digest: does not match current corpus digest")

    sut_implementation = sut_results.get("implementation")
    if not isinstance(sut_implementation, dict):
        sut_implementation = {}

    normalized_sut_results = normalize_sut_results(
        sut_results,
        [expected["case_id"] for expected in expectations],
    )
    # A row can choose generated receipts even under the fixture default.
    # Resolve that choice before attributing any outcome to the submitter.
    selection_errors = check_selected_binding_receipts(
        records, normalized_sut_results, invalid, sut_results_path, reviews=reviews)
    # Only the named profile and snapshot, a valid default mode and an
    # unambiguous row mapping support grades. The default also constrains
    # per-row overrides. Keep normalization available for historical bundles.
    fatal_errors.extend(normalized_sut_results["structural_failures"])
    if normalized_sut_results["default_artifact_mode_failure"]:
        fatal_errors.append(normalized_sut_results["default_artifact_mode_failure"])
    fatal_errors.extend(selection_errors)
    # Metadata errors still permit per-case diagnostics when the comparison
    # basis is known. They always fail the overall report.
    metadata_errors = sut_result_envelope_failures(sut_results)
    if invalid or fatal_errors:
        return stopped_comparison(fatal_errors + metadata_errors)
    default_artifact_mode = normalized_sut_results["default_artifact_mode"]

    cases: list[dict[str, Any]] = []
    for expected in expectations:
        read_errors: list[str] = []
        review = reviews.get(expected["case_id"])
        normalized_result = normalized_sut_results["cases_by_id"][
            expected["case_id"]
        ]
        result = normalized_result["result"]
        failures = list(normalized_result["field_failures"])
        artifact_mode = normalized_result["artifact_mode"]
        actual_outcome = normalized_result["actual_outcome"]
        actual_should_execute_value = normalized_result[
            "actual_should_execute"
        ]
        actual_reason_codes = normalized_result["actual_reason_codes"]
        actual_primary_reason_code = normalized_result[
            "actual_primary_reason_code"
        ]
        if result is not None:
            if (
                isinstance(actual_should_execute_value, bool)
                and actual_should_execute_value
                != expected["expected_should_execute"]
            ):
                failures.append(
                    "should_execute: "
                    f"expected {expected['expected_should_execute']} actual "
                    f"{actual_should_execute_value}"
                )

            if actual_outcome != expected["expected_outcome"]:
                failures.append(f"outcome: expected {expected['expected_outcome']} actual {actual_outcome}")
            if actual_reason_codes != expected["expected_reason_codes"]:
                failures.append(f"reason_codes: expected {expected['expected_reason_codes']} actual {actual_reason_codes}")
            if actual_primary_reason_code != expected["expected_primary_reason_code"]:
                failures.append(
                    "primary_reason_code: "
                    f"expected {expected['expected_primary_reason_code']} "
                    f"actual {actual_primary_reason_code}"
                )
            failures.extend(
                reason_code_order_failures(
                    actual_reason_codes,
                    actual_outcome,
                    label="actual_reason_codes",
                )
            )

            raw_checks = result.get("checks", [])
            if raw_checks is None:
                raw_checks = []
            if not isinstance(raw_checks, list):
                failures.append("checks: expected array")
                raw_checks = []
            check_results: dict[str, dict[str, Any]] = {}
            for check_index, check in enumerate(raw_checks):
                if not isinstance(check, dict):
                    failures.append(f"checks[{check_index}]: expected object")
                    continue
                check_name = check.get("name")
                if not isinstance(check_name, str) or not check_name:
                    failures.append(f"checks[{check_index}].name: expected non-empty string")
                    continue
                if check_name in check_results:
                    failures.append(f"checks[{check_index}].name: duplicate check name {check_name}")
                    continue
                check_results[check_name] = check
            for check in expected["expected_checks"]:
                actual_check = check_results.get(check["name"])
                if actual_check is None:
                    failures.append(f"check {check['name']}: missing")
                    continue
                if actual_check.get("pass") is not True:
                    failures.append(f"check {check['name']}: expected pass")
            failures.extend(sut_result_artifact_failures(result, expected["required_artifacts"]))
            if artifact_mode == SUT_ARTIFACT_MODE_GENERATED:
                failures.extend(generated_sut_artifact_failures(
                    result, expected, sut_results_path, basis=bases[expected["case_id"]],
                    read_errors=read_errors, review=review))
            elif "generated_artifacts" in result:
                failures.append(
                    "generated_artifacts: set artifact_mode to generated-receipts before claiming generated output"
                )

        if "request_binding" in expected["case"]:
            fixture_errors: list[_SourceFailure] = []
            binding_result = recompute_submitted_binding(
                expected["case"], normalized_sut_results, sut_results_path, expected["required_artifacts"],
                read_errors=read_errors, fixture_errors=fixture_errors, review=review,
            )
            if fixture_errors:
                invalid[fixture_check_name(expected["case"])] = [
                    "request_binding: " + fixture_read_diagnostic(error) if error.read_error else error.message
                    for error in fixture_errors
                ]
                return stopped_comparison([])
        else:
            binding_result = evaluate_request_binding(expected["case"], sut_result=result)
        if read_errors:
            return stopped_comparison([f"sut_results.{expected['case_id']}.{error}" for error in read_errors])
        if binding_result is not None:
            failures.extend("request_binding: " + failure for failure in binding_result["failures"])
        cases.append(
            {
                "case_id": expected["case_id"],
                "category": expected["category"],
                "request_binding_required": "request_binding" in expected["case"],
                "artifact_mode": artifact_mode,
                "expected_outcome": expected["expected_outcome"],
                "actual_outcome": actual_outcome,
                "expected_should_execute": expected["expected_should_execute"],
                "actual_should_execute": actual_should_execute_value,
                "expected_primary_reason_code": expected["expected_primary_reason_code"],
                "actual_primary_reason_code": actual_primary_reason_code,
                "expected_reason_codes": expected["expected_reason_codes"],
                "actual_reason_codes": actual_reason_codes,
                "pass": not failures,
                "failures": failures,
            }
        )
        if binding_result is not None and "request_binding" in expected["case"]:
            cases[-1]["request_binding"] = binding_result

    failed = sum(1 for case in cases if not case["pass"])
    skipped = normalized_sut_results["skipped_count"]
    artifact_mode_counts = effective_sut_artifact_mode_counts(
        normalized_sut_results
    )
    report = {
        "version": CONFORMANCE_REPORT_VERSION,
        "profile": PROFILE,
        "checked_at": iso_now(),
        "summary": {
            "total": len(cases),
            "passed": len(cases) - failed,
            "failed": failed,
            "skipped": skipped,
        },
        "corpus": corpus,
        "sut_results": {
            "path": display_path(sut_results_path, preserve_leaf=True),
            "digest": digest_descriptor(sut_results),
            "digest_basis": "json-sorted-no-whitespace",
            "artifact_mode": default_artifact_mode,
            "artifact_mode_counts": artifact_mode_counts,
            "implementation": sut_implementation,
        },
        "cases": cases,
        "request_binding_coverage": request_binding_coverage(cases),
    }
    if metadata_errors:
        report["fatal_errors"] = metadata_errors
    return report


def add_bundle_check(
    checks: list[dict[str, Any]],
    name: str,
    passed: bool,
    *,
    expected: Any | None = None,
    actual: Any | None = None,
    details: str | None = None,
) -> None:
    check: dict[str, Any] = {
        "name": name,
        "pass": passed,
    }
    if expected is not None:
        check["expected"] = expected
    if actual is not None:
        check["actual"] = actual
    if details:
        check["details"] = details
    checks.append(check)


def add_generated_artifact_bundle_checks(
    checks: list[dict[str, Any]],
    normalized_sut_results: dict[str, Any],
    sut_results_path: Path,
    expectations: dict[str, dict[str, Any]],
    invalid_fixtures: dict[str, list[str]],
    bases: dict[str, _FixtureBasis],
    reviews: dict[str, _CaseReview],
) -> None:
    default_mode_failure = normalized_sut_results[
        "default_artifact_mode_failure"
    ]
    if default_mode_failure is not None:
        add_bundle_check(
            checks,
            "sut_results.artifact_mode",
            False,
            expected=sorted(SUT_ARTIFACT_MODES),
            actual=default_mode_failure,
        )

    # Coverage uses the canonical cases. File integrity also applies to rows
    # left over when a case was deleted, rejected or submitted more than once.
    default = normalized_sut_results["default_artifact_mode"]
    duplicates = set(normalized_sut_results["duplicate_case_ids"])
    for index, result in enumerate(normalized_sut_results["submitted_rows"]):
        if not isinstance(result, dict):
            continue  # Reported by the structural check.
        mode, mode_errors = effective_artifact_mode(result, default)
        if mode_errors:
            add_bundle_check(checks, f"sut_results.artifact_mode.result_{index}", False,
                             expected="valid effective artifact mode", actual=mode_errors)
        if mode != SUT_ARTIFACT_MODE_GENERATED and "generated_artifacts" not in result:
            continue

        key = result.get("case_id")
        expected = expectations.get(key) if isinstance(key, str) else None
        unique = expected is not None and not normalized_sut_results["cases_by_id"][key]["duplicate"]
        fixture = fixture_check_name(expected["case"]) if expected is not None else None
        basis_valid = unique and fixture not in invalid_fixtures
        errors = generated_sut_artifact_failures(
            result, expected, sut_results_path, basis=bases[key] if basis_valid else None,
            declared_purchase=isinstance(key, str) and key in reviews,
            review=reviews.get(key) if (isinstance(key, str) and key not in duplicates
                                        and mode == SUT_ARTIFACT_MODE_GENERATED) else None)
        if mode != SUT_ARTIFACT_MODE_GENERATED:
            errors.insert(0, "generated_artifacts requires generated-receipts mode")
        if expected is None:
            errors.insert(0, "case unavailable, semantics not assessed")
        elif not unique:
            errors.insert(0, "duplicate result, semantics not assessed")

        details = list(errors)
        if unique and not basis_valid:
            details.append(f"fixture-dependent semantics and linkage not assessed: {fixture}")
        name = key if unique and mode == SUT_ARTIFACT_MODE_GENERATED else f"result_{index}"
        add_bundle_check(checks, f"sut_results.generated_artifacts.{name}", not errors,
                         details="; ".join(details) or "generated receipt digests, bounded semantics, and linkage revalidated")


def effective_sut_artifact_mode_counts(
    normalized_sut_results: dict[str, Any],
) -> dict[str, int]:
    return dict(normalized_sut_results["artifact_mode_counts"])


def sut_result_report_projection_failures(
    normalized_sut_results: dict[str, Any],
    conformance_cases: Any,
    expectations: dict[str, dict[str, Any]],
) -> list[str]:
    if not isinstance(conformance_cases, list):
        return ["conformance_report.cases: expected array"]

    report_cases_by_id: dict[str, dict[str, Any]] = {}
    for case in conformance_cases:
        if not isinstance(case, dict):
            continue
        case_id = case.get("case_id")
        if isinstance(case_id, str) and case_id not in report_cases_by_id:
            report_cases_by_id[case_id] = case

    failures: list[str] = []
    state_failure_prefix = "sut result status: expected completed actual "
    for normalized_result in normalized_sut_results["cases"]:
        case_id = normalized_result["case_id"]
        report_case = report_cases_by_id.get(case_id)
        if report_case is None:
            failures.append(f"{case_id}: conformance report case missing")
            continue

        expected_projection = {
            "actual_outcome": normalized_result["actual_outcome"],
            "actual_should_execute": normalized_result[
                "actual_should_execute"
            ],
            "actual_reason_codes": normalized_result[
                "actual_reason_codes"
            ],
            "actual_primary_reason_code": normalized_result[
                "actual_primary_reason_code"
            ],
            "artifact_mode": normalized_result["artifact_mode"],
        }
        actual_projection = {
            field: report_case.get(field) for field in expected_projection
        }
        if actual_projection != expected_projection:
            failures.append(
                f"{case_id}: expected actual projection {expected_projection} "
                f"actual {actual_projection}"
            )

        recorded_failures = report_case.get("failures")
        recorded_failure_strings = (
            recorded_failures
            if isinstance(recorded_failures, list)
            and all(isinstance(item, str) for item in recorded_failures)
            else []
        )
        result = normalized_result["result"]
        if "request_binding" not in expectations[case_id]["case"]:
            extra = result is not None and "request_binding_artifacts" in result
            reported = "request_binding: " + UNREQUESTED_BINDING in recorded_failure_strings
            if extra != reported or (extra and report_case.get("pass") is not False):
                failures.append(f"{case_id}: unexpected binding input differs from the recorded failure")
        recorded_state_failures = [
            item
            for item in recorded_failure_strings
            if item in {"sut result missing", "sut result skipped"}
            or item.startswith(state_failure_prefix)
        ]
        expected_state_failure = normalized_result["state_failure"]
        expected_state_failures = (
            [expected_state_failure]
            if isinstance(expected_state_failure, str)
            else []
        )
        if recorded_state_failures != expected_state_failures:
            failures.append(
                f"{case_id}: expected state failures "
                f"{expected_state_failures} actual {recorded_state_failures}"
            )
        if expected_state_failures and report_case.get("pass") is not False:
            failures.append(
                f"{case_id}: non-completed SUT state requires pass=false"
            )
    return failures


def non_empty_string_failure(value: Any, label: str) -> list[str]:
    if isinstance(value, str) and value:
        return []
    return [f"{label}: expected non-empty string"]


def non_negative_integer_failure(value: Any, label: str) -> list[str]:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return []
    return [f"{label}: expected non-negative integer"]


def digest_contract_failures(value: Any, label: str) -> list[str]:
    if not isinstance(value, dict):
        return [f"{label}: expected digest object"]
    failures: list[str] = []
    if value.get("alg") != "sha-256":
        failures.append(f"{label}.alg: expected sha-256")
    digest_value = value.get("value")
    if (
        not isinstance(digest_value, str)
        or SHA256_HEX_RE.fullmatch(digest_value) is None
    ):
        failures.append(
            f"{label}.value: expected lowercase SHA-256 hex"
        )
    return failures


def string_array_contract_failures(value: Any, label: str) -> list[str]:
    if not isinstance(value, list):
        return [f"{label}: expected array"]
    failures: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item:
            failures.append(f"{label}[{index}]: expected non-empty string")
    return failures


def artifact_mode_counts_contract_failures(
    value: Any,
    label: str,
) -> list[str]:
    if not isinstance(value, dict):
        return [f"{label}: expected object"]
    failures: list[str] = []
    expected_fields = set(SUT_ARTIFACT_MODES)
    if set(value) != expected_fields:
        failures.append(
            f"{label}: expected exactly {sorted(expected_fields)}"
        )
    for field in sorted(expected_fields):
        failures.extend(
            non_negative_integer_failure(value.get(field), f"{label}.{field}")
        )
    return failures


def json_value_equal(left: Any, right: Any, *, equivalent_numbers: bool = False) -> bool:
    """Compare JSON structure without Python's boolean/number coercion."""
    if equivalent_numbers and type(left) in (int, float) and type(right) in (int, float):
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        if left.keys() != right.keys():
            return False
        pairs = ((left[k], right[k]) for k in left)
    elif isinstance(left, list):
        if len(left) != len(right):
            return False
        pairs = zip(left, right)
    else:
        return left == right
    # Keep a single active call frame per container, including on Python 3.11.
    for a, b in pairs:
        if not json_value_equal(a, b, equivalent_numbers=equivalent_numbers):
            return False
    return True


def request_binding_report_contract_failures(value: Any, label: str) -> list[str]:
    """Dependency-free validation of the closed request-binding report block."""
    if not isinstance(value, dict):
        return [f"{label}: expected object"]
    failures: list[str] = []
    if set(value) != {"assessment", "failures"}:
        failures.append(f"{label}: expected exactly assessment and failures")
    failures.extend(string_array_contract_failures(value.get("failures"), f"{label}.failures"))
    assessment = value.get("assessment")
    if assessment is None:
        return failures
    label += ".assessment"
    if not isinstance(assessment, dict):
        return failures + [f"{label}: expected object or null"]
    fields = {"contract", "required_contract", "receipt_digest", "status", "pass", "binding_requirement_met",
              "decision_allows_immediate_execution", "checks"}
    if set(assessment) != fields:
        failures.append(f"{label}: expected exactly {sorted(fields)}")
    if assessment.get("contract") != "vate-request-binding-assessment-v1":
        failures.append(f"{label}.contract: unsupported assessment contract")
    failures.extend(non_empty_string_failure(assessment.get("required_contract"), f"{label}.required_contract"))
    digest = assessment.get("receipt_digest")
    failures.extend(digest_contract_failures(digest, f"{label}.receipt_digest"))
    if isinstance(digest, dict) and set(digest) != {"alg", "value"}:
        failures.append(f"{label}.receipt_digest: expected exactly alg and value")

    def status_failures(item: dict[str, Any], path: str) -> list[str]:
        status, passed = item.get("status"), item.get("pass")
        if status == "checked":
            return [] if type(passed) is bool else [f"{path}.pass: checked requires boolean"]
        if status == "not_checked":
            return [] if passed is None else [f"{path}.pass: not_checked requires null"]
        return [f"{path}.status: expected checked or not_checked"]

    failures.extend(status_failures(assessment, label))
    for field in ("binding_requirement_met", "decision_allows_immediate_execution"):
        if type(assessment.get(field)) is not bool:
            failures.append(f"{label}.{field}: expected boolean")
    if assessment.get("binding_requirement_met") is True and (
            assessment.get("status") != "checked" or assessment.get("pass") is not True):
        failures.append(f"{label}.binding_requirement_met: requires checked / true")
    if (assessment.get("decision_allows_immediate_execution") is True
            and assessment.get("binding_requirement_met") is not True):
        failures.append(f"{label}.decision_allows_immediate_execution: requires binding_requirement_met")
    checks = assessment.get("checks")
    if not isinstance(checks, list) or not checks:
        failures.append(f"{label}.checks: expected non-empty array")
    else:
        for index, check in enumerate(checks):
            path = f"{label}.checks[{index}]"
            if not isinstance(check, dict):
                failures.append(f"{path}: expected object")
                continue
            required = {"name", "status", "pass"}
            if not required <= set(check) <= required | {"cause"}:
                failures.append(f"{path}: expected name, status, pass and optional cause")
            failures.extend(non_empty_string_failure(check.get("name"), f"{path}.name"))
            failures.extend(status_failures(check, path))
            if "cause" in check:
                failures.extend(non_empty_string_failure(check["cause"], f"{path}.cause"))
    return failures


def conformance_case_contract_failures(value: Any, label: str) -> list[str]:
    if not isinstance(value, dict):
        return [f"{label}: expected object"]
    failures: list[str] = []
    required_fields = {
        "case_id",
        "category",
        "expected_outcome",
        "actual_outcome",
        "expected_should_execute",
        "actual_should_execute",
        "expected_primary_reason_code",
        "actual_primary_reason_code",
        "expected_reason_codes",
        "actual_reason_codes",
        "pass",
        "failures",
    }
    for field in sorted(required_fields - set(value)):
        failures.append(f"{label}.{field}: required")
    for field in ("case_id", "category", "expected_outcome", "actual_outcome"):
        failures.extend(non_empty_string_failure(value.get(field), f"{label}.{field}"))
    artifact_mode = value.get("artifact_mode")
    if "artifact_mode" in value and not is_string_enum(
        artifact_mode,
        SUT_ARTIFACT_MODES,
    ):
        failures.append(
            f"{label}.artifact_mode: expected one of {sorted(SUT_ARTIFACT_MODES)}"
        )
    if not isinstance(value.get("expected_should_execute"), bool):
        failures.append(f"{label}.expected_should_execute: expected boolean")
    actual_should_execute = value.get("actual_should_execute")
    if actual_should_execute is not None and not isinstance(
        actual_should_execute, bool
    ):
        failures.append(
            f"{label}.actual_should_execute: expected boolean or null"
        )
    for field in (
        "expected_primary_reason_code",
        "actual_primary_reason_code",
    ):
        reason_code = value.get(field)
        if reason_code is not None and (
            not isinstance(reason_code, str) or not reason_code
        ):
            failures.append(f"{label}.{field}: expected non-empty string or null")
    failures.extend(
        string_array_contract_failures(
            value.get("expected_reason_codes"),
            f"{label}.expected_reason_codes",
        )
    )
    failures.extend(
        string_array_contract_failures(
            value.get("actual_reason_codes"),
            f"{label}.actual_reason_codes",
        )
    )
    if not isinstance(value.get("pass"), bool):
        failures.append(f"{label}.pass: expected boolean")
    if "failures" in value:
        failures.extend(
            string_array_contract_failures(
                value.get("failures"), f"{label}.failures"
            )
        )
    if "request_binding" in value:
        failures.extend(request_binding_report_contract_failures(value["request_binding"], f"{label}.request_binding"))
    if "request_binding_required" in value and type(value["request_binding_required"]) is not bool:
        failures.append(f"{label}.request_binding_required: expected boolean")
    return failures


def conformance_case_consistency_failures(value: Any, label: str) -> list[str]:
    """Validate one report case without re-running raw SUT semantics."""
    if not isinstance(value, dict):
        return []

    failures: list[str] = []
    expected_reason_codes = value.get("expected_reason_codes")
    actual_reason_codes = value.get("actual_reason_codes")
    expected_reasons_valid = (
        isinstance(expected_reason_codes, list)
        and all(
            isinstance(code, str) and code
            for code in expected_reason_codes
        )
    )
    actual_reasons_valid = (
        isinstance(actual_reason_codes, list)
        and all(
            isinstance(code, str) and code
            for code in actual_reason_codes
        )
    )
    if expected_reasons_valid:
        derived_expected_primary = primary_reason_code(expected_reason_codes)
        if value.get("expected_primary_reason_code") != derived_expected_primary:
            failures.append(
                f"{label}.expected_primary_reason_code: expected derived value "
                f"{derived_expected_primary!r}"
            )
    if actual_reasons_valid:
        derived_actual_primary = primary_reason_code(actual_reason_codes)
        if value.get("actual_primary_reason_code") != derived_actual_primary:
            failures.append(
                f"{label}.actual_primary_reason_code: expected derived value "
                f"{derived_actual_primary!r}"
            )

    passed = value.get("pass")
    recorded_failures = value.get("failures")
    if passed is True:
        for expected_field, actual_field in (
            ("expected_outcome", "actual_outcome"),
            ("expected_should_execute", "actual_should_execute"),
            (
                "expected_primary_reason_code",
                "actual_primary_reason_code",
            ),
            ("expected_reason_codes", "actual_reason_codes"),
        ):
            if value.get(expected_field) != value.get(actual_field):
                failures.append(
                    f"{label}.{actual_field}: pass=true requires equality with "
                    f"{expected_field}"
                )
        if recorded_failures != []:
            failures.append(f"{label}.failures: pass=true requires an empty array")
    elif passed is False:
        if not isinstance(recorded_failures, list) or not recorded_failures:
            failures.append(
                f"{label}.failures: pass=false requires at least one failure"
            )
    return failures


def conformance_cases_consistency_failures(cases: Any) -> list[str]:
    if not isinstance(cases, list):
        return []
    failures: list[str] = []
    for index, case in enumerate(cases):
        failures.extend(
            conformance_case_consistency_failures(case, f"cases[{index}]")
        )
    return failures


def implementation_case_contract_failures(value: Any, label: str) -> list[str]:
    if not isinstance(value, dict):
        return [f"{label}: expected object"]
    failures: list[str] = []
    required_fields = {
        "case_id",
        "expected_outcome",
        "actual_outcome",
        "expected_should_execute",
        "actual_should_execute",
        "expected_primary_reason_code",
        "actual_primary_reason_code",
        "pass",
    }
    for field in sorted(required_fields - set(value)):
        failures.append(f"{label}.{field}: required")
    for field in ("case_id", "expected_outcome", "actual_outcome"):
        failures.extend(non_empty_string_failure(value.get(field), f"{label}.{field}"))
    artifact_mode = value.get("artifact_mode")
    if "artifact_mode" in value and not is_string_enum(
        artifact_mode,
        SUT_ARTIFACT_MODES,
    ):
        failures.append(
            f"{label}.artifact_mode: expected one of {sorted(SUT_ARTIFACT_MODES)}"
        )
    if not isinstance(value.get("expected_should_execute"), bool):
        failures.append(f"{label}.expected_should_execute: expected boolean")
    actual_should_execute = value.get("actual_should_execute")
    if actual_should_execute is not None and not isinstance(
        actual_should_execute, bool
    ):
        failures.append(
            f"{label}.actual_should_execute: expected boolean or null"
        )
    for field in (
        "expected_primary_reason_code",
        "actual_primary_reason_code",
    ):
        reason_code = value.get(field)
        if reason_code is not None and (
            not isinstance(reason_code, str) or not reason_code
        ):
            failures.append(f"{label}.{field}: expected non-empty string or null")
    if not isinstance(value.get("pass"), bool):
        failures.append(f"{label}.pass: expected boolean")
    return failures


def report_corpus_contract_failures(
    value: Any,
    label: str,
    *,
    implementation: bool,
) -> list[str]:
    if not isinstance(value, dict):
        return [f"{label}: expected object"]
    failures: list[str] = []
    for field in ("name", "root"):
        failures.extend(non_empty_string_failure(value.get(field), f"{label}.{field}"))
    failures.extend(
        non_negative_integer_failure(
            value.get("artifact_count"), f"{label}.artifact_count"
        )
    )
    failures.extend(digest_contract_failures(value.get("digest"), f"{label}.digest"))
    if not implementation:
        return failures
    failures.extend(
        non_negative_integer_failure(
            value.get("case_count"), f"{label}.case_count"
        )
    )
    manifest = value.get("manifest")
    if not isinstance(manifest, list):
        failures.append(f"{label}.manifest: expected array")
        return failures
    for index, item in enumerate(manifest):
        item_label = f"{label}.manifest[{index}]"
        if not isinstance(item, dict):
            failures.append(f"{item_label}: expected object")
            continue
        failures.extend(
            non_empty_string_failure(item.get("path"), f"{item_label}.path")
        )
        sha256 = item.get("sha256")
        if not isinstance(sha256, str) or SHA256_HEX_RE.fullmatch(sha256) is None:
            failures.append(f"{item_label}.sha256: expected lowercase SHA-256 hex")
    return failures


def conformance_report_contract_failures(report: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    if report.get("version") != CONFORMANCE_REPORT_VERSION:
        failures.append(
            f"version: expected {CONFORMANCE_REPORT_VERSION}"
        )
    if report.get("profile") != PROFILE:
        failures.append(f"profile: expected {PROFILE}")
    if try_parse_time(report.get("checked_at")) is None:
        failures.append("checked_at: expected supported RFC3339 timestamp")
    cases = report.get("cases")
    if not isinstance(cases, list):
        failures.append("cases: expected array")
    else:
        for index, case in enumerate(cases):
            failures.extend(
                conformance_case_contract_failures(case, f"cases[{index}]")
            )
    failures.extend(conformance_summary_failures(report.get("summary"), cases))
    if (isinstance(cases, list) and any(isinstance(case, dict)
            and ("request_binding_required" in case or "request_binding" in case) for case in cases)
            and "request_binding_coverage" not in report):
        failures.append("request_binding_coverage: required for reports with binding coverage fields")
    if "request_binding_coverage" in report:
        if (not isinstance(cases, list) or any(not isinstance(case, dict)
                or type(case.get("request_binding_required")) is not bool for case in cases)):
            failures.append("request_binding_coverage: every case must state request_binding_required")
        elif not json_value_equal(report["request_binding_coverage"], request_binding_coverage(cases)):
            failures.append("request_binding_coverage: must equal the typed counts derived from cases")
    failures.extend(
        report_corpus_contract_failures(
            report.get("corpus"), "corpus", implementation=False
        )
    )
    if "fatal_errors" in report:
        failures.extend(
            string_array_contract_failures(
                report.get("fatal_errors"), "fatal_errors"
            )
        )
    if "sut_results" in report:
        sut_results = report.get("sut_results")
        if not isinstance(sut_results, dict):
            failures.append("sut_results: expected object")
        else:
            failures.extend(
                non_empty_string_failure(sut_results.get("path"), "sut_results.path")
            )
            failures.extend(
                digest_contract_failures(
                    sut_results.get("digest"), "sut_results.digest"
                )
            )
            if sut_results.get("digest_basis") != "json-sorted-no-whitespace":
                failures.append(
                    "sut_results.digest_basis: expected json-sorted-no-whitespace"
                )
            if not is_string_enum(
                sut_results.get("artifact_mode"),
                SUT_ARTIFACT_MODES,
            ):
                failures.append(
                    "sut_results.artifact_mode: expected supported artifact mode"
                )
            failures.extend(
                artifact_mode_counts_contract_failures(
                    sut_results.get("artifact_mode_counts"),
                    "sut_results.artifact_mode_counts",
                )
            )
            if not isinstance(sut_results.get("implementation"), dict):
                failures.append("sut_results.implementation: expected object")
    return failures


def implementation_report_contract_failures(report: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    if report.get("version") != IMPLEMENTATION_REPORT_VERSION:
        failures.append(
            f"version: expected {IMPLEMENTATION_REPORT_VERSION}"
        )
    if report.get("profile") != PROFILE:
        failures.append(f"profile: expected {PROFILE}")
    if try_parse_time(report.get("generated_at")) is None:
        failures.append("generated_at: expected supported RFC3339 timestamp")
    if not is_string_enum(
        report.get("status"),
        {"pass", "fail", "partial", "not_applicable"},
    ):
        failures.append("status: expected pass, fail, partial, or not_applicable")
    implementation = report.get("implementation")
    if not isinstance(implementation, dict):
        failures.append("implementation: expected object")
    else:
        for field in ("name", "type", "version", "language"):
            failures.extend(
                non_empty_string_failure(
                    implementation.get(field), f"implementation.{field}"
                )
            )
        for field in ("source", "commit", "environment"):
            if field in implementation:
                failures.extend(
                    non_empty_string_failure(
                        implementation.get(field), f"implementation.{field}"
                    )
                )
    failures.extend(
        report_corpus_contract_failures(
            report.get("corpus"), "corpus", implementation=True
        )
    )
    conformance_report = report.get("conformance_report")
    if not isinstance(conformance_report, dict):
        failures.append("conformance_report: expected object")
    else:
        failures.extend(
            non_empty_string_failure(
                conformance_report.get("uri"), "conformance_report.uri"
            )
        )
        if (
            conformance_report.get("media_type")
            != "application/vate-conformance-report+json"
        ):
            failures.append(
                "conformance_report.media_type: expected "
                "application/vate-conformance-report+json"
            )
        failures.extend(
            digest_contract_failures(
                conformance_report.get("digest"), "conformance_report.digest"
            )
        )
        if not is_string_enum(
            conformance_report.get("digest_basis"),
            {"json-sorted-no-whitespace", "exact-bytes"},
        ):
            failures.append(
                "conformance_report.digest_basis: expected supported digest basis"
            )
    case_results = report.get("case_results")
    if not isinstance(case_results, list):
        failures.append("case_results: expected array")
    else:
        for index, case in enumerate(case_results):
            failures.extend(
                implementation_case_contract_failures(
                    case, f"case_results[{index}]"
                )
            )
    failures.extend(
        conformance_summary_failures(report.get("summary"), case_results)
    )
    if "artifact_mode_counts" in report:
        failures.extend(
            artifact_mode_counts_contract_failures(
                report.get("artifact_mode_counts"), "artifact_mode_counts"
            )
        )
    if "limitations" in report:
        failures.extend(
            string_array_contract_failures(
                report.get("limitations"), "limitations"
            )
        )
    return failures


def case_collection_failures(
    value: Any,
    *,
    label: str,
    require_pass: bool,
) -> tuple[list[str], list[str]]:
    if not isinstance(value, list):
        return [], [f"{label}: expected array"]
    case_ids: list[str] = []
    failures: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        item_label = f"{label}[{index}]"
        if not isinstance(item, dict):
            failures.append(f"{item_label}: expected object")
            continue
        case_id = item.get("case_id")
        if not isinstance(case_id, str) or not case_id:
            failures.append(f"{item_label}.case_id: expected non-empty string")
        else:
            if case_id in seen:
                failures.append(f"{item_label}.case_id: duplicate case_id {case_id}")
            seen.add(case_id)
            case_ids.append(case_id)
        if require_pass and not isinstance(item.get("pass"), bool):
            failures.append(f"{item_label}.pass: expected boolean")
    return case_ids, failures


def conformance_summary_failures(
    summary: Any,
    cases: Any,
) -> list[str]:
    if not isinstance(summary, dict):
        return ["summary: expected object"]
    if not isinstance(cases, list):
        return ["cases: expected array before summary arithmetic"]
    failures: list[str] = []
    values: dict[str, int] = {}
    for field in ("total", "passed", "failed", "skipped"):
        value = summary.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            failures.append(f"summary.{field}: expected non-negative integer")
        else:
            values[field] = value
    if len(values) != 4:
        return failures

    passed = sum(
        1 for case in cases if isinstance(case, dict) and case.get("pass") is True
    )
    failed = sum(
        1 for case in cases if isinstance(case, dict) and case.get("pass") is False
    )
    if values["total"] != len(cases):
        failures.append(
            f"summary.total: expected {len(cases)} from cases actual {values['total']}"
        )
    if values["passed"] != passed:
        failures.append(
            f"summary.passed: expected {passed} from cases actual {values['passed']}"
        )
    if values["failed"] != failed:
        failures.append(
            f"summary.failed: expected {failed} from cases actual {values['failed']}"
        )
    if values["passed"] + values["failed"] != values["total"]:
        failures.append("summary: passed + failed must equal total")
    if values["skipped"] > values["failed"]:
        failures.append("summary.skipped: cannot exceed failed cases")
    return failures


def conformance_case_expectation_failures(
    cases: Any,
    expected_by_id: dict[str, dict[str, Any]],
) -> list[str]:
    if not isinstance(cases, list):
        return ["conformance_report.cases: expected array"]
    fields = (
        "category",
        "expected_outcome",
        "expected_should_execute",
        "expected_primary_reason_code",
        "expected_reason_codes",
    )
    failures: list[str] = []
    for index, case in enumerate(cases):
        if not isinstance(case, dict):
            continue
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or not case_id:
            continue
        expected = expected_by_id.get(case_id)
        if expected is None:
            continue
        binding_required = "request_binding" in expected["case"]
        if (binding_required or "request_binding_required" in case) and case.get("request_binding_required") is not binding_required:
            failures.append(f"conformance_report.cases[{index}].request_binding_required: does not match canonical case {case_id}")
        for field in fields:
            if case.get(field) != expected.get(field):
                failures.append(
                    f"conformance_report.cases[{index}].{field}: does not match "
                    f"canonical case {case_id}"
                )
    return failures


def summary_status(summary: Any) -> str:
    if not isinstance(summary, dict):
        return "fail"
    total = summary.get("total")
    passed = summary.get("passed")
    failed = summary.get("failed")
    skipped = summary.get("skipped")
    if any(
        isinstance(value, bool) or not isinstance(value, int) or value < 0
        for value in (total, passed, failed, skipped)
    ):
        return "fail"
    if total <= 0 or passed + failed != total or skipped > failed:
        return "fail"
    if failed:
        return "fail"
    if skipped:
        return "partial"
    return "pass"


def conformance_report_status(report: dict[str, Any]) -> str:
    if report.get("fatal_errors"):
        return "fail"
    return summary_status(report.get("summary"))


def implementation_case_result(case: dict[str, Any]) -> dict[str, Any]:
    result = {
        "case_id": case.get("case_id"),
        "expected_outcome": case.get("expected_outcome"),
        "actual_outcome": case.get("actual_outcome"),
        "expected_should_execute": case.get("expected_should_execute"),
        "actual_should_execute": case.get("actual_should_execute"),
        "expected_primary_reason_code": case.get("expected_primary_reason_code"),
        "actual_primary_reason_code": case.get("actual_primary_reason_code"),
        "pass": case.get("pass"),
    }
    artifact_mode = case.get("artifact_mode")
    if isinstance(artifact_mode, str) and artifact_mode in SUT_ARTIFACT_MODES:
        result["artifact_mode"] = artifact_mode
    return result


def implementation_case_results_match(
    conformance_report: dict[str, Any],
    implementation_report: dict[str, Any],
) -> bool:
    conformance_cases = conformance_report.get("cases")
    implementation_cases = implementation_report.get("case_results")
    if not isinstance(conformance_cases, list) or not isinstance(implementation_cases, list):
        return False
    if not all(isinstance(case, dict) for case in conformance_cases):
        return False
    expected = [implementation_case_result(case) for case in conformance_cases]
    return implementation_cases == expected


def bundle_object(value: Any, checks: list[dict[str, Any]], label: str) -> dict[str, Any] | None:
    if isinstance(value, dict):
        add_bundle_check(checks, f"{label}.shape", True)
        return value
    add_bundle_check(
        checks,
        f"{label}.shape",
        False,
        expected="object",
        actual=type(value).__name__,
    )
    return None


def read_bundle_json(
    path: Path,
    checks: list[dict[str, Any]],
    label: str,
    *,
    report_version: str | None = None,
) -> Any:
    try:
        return read_json(path, report_version=report_version)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        add_bundle_check(
            checks,
            f"{label}.json",
            False,
            expected="strict UTF-8 JSON",
            actual=type(exc).__name__,
            details=f"input could not be read: {exc}",
        )
        # Required report slots retain their legacy failure representation.
        # The optional submission descriptor must only describe real data.
        return {} if label in ("conformance_report", "implementation_report") else None


def independent_binding_cases(declarations: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Identify purchases without relying on the verdict, title or unrelated checks."""
    seen = set()
    bindings = {}
    for case in declarations:
        key = case.get("case_id")
        if not isinstance(key, str) or not key:
            continue
        if key in seen:
            # Never choose between two cases that could own the same row.
            bindings.pop(key, None)
            continue
        seen.add(key)
        if ("request_binding" not in case or case.get("version") != "vate-conformance-0.3"
                or case.get("profile") != PROFILE
                or not is_string_enum(case.get("category"), {"positive", "negative", "linkage"})
                or request_binding_selector_failures(case)
                # A broken path still identifies a declared input. Keep the
                # order so its own diagnostic can name the unusable input.
                or sut_input_contract_failures(case, require_usable_paths=False)):
            continue
        bindings[key] = case
    return bindings


def recompute_submitted_binding(
    case: dict[str, Any],
    normalized: dict[str, Any] | None,
    sut_results_path: Path | None,
    requirements: dict[str, Any],
    *,
    read_errors: list[str] | None = None,
    fixture_errors: list[_SourceFailure] | None = None,
    fixture: Any = None,
    review: _CaseReview | None = None,
) -> dict[str, Any] | None:
    """A saved binding depends on this row, even if another case cannot be scored."""

    use_receipt = False
    if review:
        review.inputs.update(ref["case_artifact"] for ref in requirements["input_artifacts"])

    def blocked(failures: list[str]) -> dict[str, Any]:
        # Preserve the submission failure. Only diagnose the case-owned
        # inputs known independently of it, once, without retrying aliases.
        result = {"assessment": None, "failures": failures}
        if fixture is None or not review or fixture.attempted:
            return result
        request = review.paths["admission_request"]
        if review.unavailable(request, strict=True):
            return result
        receipt = review.paths["admission_receipt"] if use_receipt else None
        adapter = request_binding_support()
        try:
            if receipt and review.unavailable(receipt, strict=True):
                receipt = None
            fixture.load(request, receipt)
        except adapter.FixtureReadError as exc:
            if fixture_errors is not None:
                fixture_errors.append(binding_fixture_read_failure(exc.error, exc.role))
        except ValueError:
            pass  # The fixture retains the failing role and cause.
        return result

    if sut_results_path is None:
        return blocked(["binding requires the saved SUT result file"])
    if normalized is None:
        return blocked(["binding requires a readable submission with a results array"])
    row = normalized["cases_by_id"].get(case["case_id"])
    if not row or row["result"] is None or row["duplicate"]:
        return blocked(["binding requires exactly one submitted row"])
    if row["artifact_mode_failures"] or normalized["default_artifact_mode_failure"]:
        return blocked(["invalid binding artifact mode"])
    result = row["result"]
    # Bind the selected inputs, never the post-execution verdict. Generated
    # mode reads the submitted admission itself in evaluate_request_binding.
    if row["artifact_mode"] == SUT_ARTIFACT_MODE_CORPUS and "generated_artifacts" in result:
        return blocked(["generated_artifacts requires generated-receipts mode"])
    use_receipt = row["artifact_mode"] == SUT_ARTIFACT_MODE_CORPUS
    if review and use_receipt:
        review.roles.add("admission_receipt")
    selected = requirements["input_artifacts"]
    if not selected and use_receipt:
        selected = [ref for ref in requirements["receipt_artifacts"] if ref["name"] == "admission_receipt"]
        if not selected:
            return blocked(["binding requires a selected admission receipt"])
    unavailable = []
    for ref in selected:
        if "source_failure" not in ref:
            continue
        failure = ref["source_failure"]
        name = ref.get("case_artifact", ref.get("name"))
        if review and name in review.roles and name in review.paths and failure.read_error:
            # A dangling final link can fail the ordinary digest read first.
            # Restoring the target still would not satisfy the strict reader.
            strict = review.unavailable(review.paths[name], strict=True)
            if strict and strict.policy_rejected:
                failure = strict._replace(message=f"{name}: {strict.message}")
        unavailable.append(failure)
    if unavailable:
        if fixture_errors is not None:
            fixture_errors.extend(unavailable)
        return blocked([f"corpus input {error.message}" for error in unavailable])
    if requirements["input_artifacts"]:
        errors = sut_result_artifact_failures(result, {"input_artifacts": selected})
    elif selected:
        errors = sut_receipt_ref_failures(result.get("artifacts"), selected[0])
    else:
        errors = []
    if errors:
        return blocked(errors)
    current = evaluate_request_binding(
        case, sut_result=result, sut_results_path=sut_results_path,
        artifact_mode=row["artifact_mode"], read_errors=read_errors,
        fixture_errors=fixture_errors, fixture=fixture, review=review)
    if current["assessment"] is None:
        return blocked(current["failures"])
    return current


def changed_manifest_inputs(
    conformance: Any, implementation: Any, current: list[dict[str, str]],
) -> set[str]:
    """Compare only common paths in a saved list bound by both reports. Never open a saved path."""
    if not isinstance(conformance, dict) or not isinstance(implementation, dict):
        return set()
    saved = implementation.get("manifest")
    if not isinstance(saved, list) or saved == current:
        return set()
    by_name = {}
    for item in saved:
        if (not isinstance(item, dict) or set(item) != {"path", "sha256"}
                or not isinstance(item["path"], str) or not item["path"]
                or not isinstance(item["sha256"], str) or not SHA256_HEX_RE.fullmatch(item["sha256"])
                or item["path"] in by_name):
            return set()
        by_name[item["path"]] = item["sha256"]
    digest = digest_descriptor(saved)
    if not all(digest_descriptors_match(corpus.get("digest"), digest) for corpus in (conformance, implementation)):
        return set()
    return {row["path"] for row in current
            if row["path"] in by_name and by_name[row["path"]] != row["sha256"]}


def binding_review_details(
    current: dict[str, Any], saved: Any, *, agrees: bool, satisfied: bool,
    missing_submission: bool, read_failed: bool, invalid_source: bool,
    problems: list[str], changed: list[str], policy_rejected: bool = False,
) -> str | None:
    """Separate the ability to assess, agreement with the saved result and observed input problems."""
    if policy_rejected:
        message = "cannot recompute binding: provide regular files for inputs rejected by the binding reader's symbolic-link rule"
    elif read_failed:
        if current["assessment"] is not None:
            message = "assessment available, recheck the binding after restoring local read access"
        else:
            message = "cannot recompute binding. Check that the original files are present and restore local read access"
    elif missing_submission:
        message = "cannot recompute binding without a readable submission and results array"
    elif invalid_source:
        # The failure or the accompanying detail identifies the selected input.
        message = "cannot recompute binding from invalid corpus inputs"
    elif current["assessment"] is None:
        message = "cannot recompute binding"
        if agrees:
            message += ". The saved failure was reproduced"
        elif saved is not None:
            message += ". The current failure differs from the saved result"
    elif saved is None:
        message = "no saved binding result to compare"
    elif not agrees:
        message = "saved binding assessment differs from recomputation"
    elif not satisfied:
        message = "saved assessment reproduced, required binding was not established"
    elif changed:
        message = "binding recomputed and agrees with the saved result"
    else:
        return None
    if problems:
        label = "Corpus inputs" if invalid_source and not (missing_submission or read_failed) else "Found invalid corpus inputs"
        message += f". {label}: " + ", ".join(problems)
    if changed:
        message += ". Input bytes differ from the saved manifest for " + ", ".join(changed)
    return message


def _verify_report_bundle(
    snapshot: _CorpusSnapshot,
    conformance_report_path: Path,
    implementation_report_path: Path,
    sut_results_path: Path | None,
) -> dict[str, Any]:
    corpus_root = snapshot.root
    checks: list[dict[str, Any]] = []
    raw_conformance_report = read_bundle_json(
        conformance_report_path,
        checks,
        "conformance_report",
        report_version=CONFORMANCE_REPORT_VERSION,
    )
    raw_implementation_report = read_bundle_json(
        implementation_report_path,
        checks,
        "implementation_report",
    )
    raw_sut_results = (
        read_bundle_json(sut_results_path, checks, "sut_results")
        if sut_results_path
        else None
    )
    cases_dir = corpus_root / "cases"
    invalid = snapshot.invalid
    case_records, case_load_failures = snapshot.records, snapshot.load_failures
    reviews = snapshot.bindings
    bases = prepare_fixture_bases(snapshot, comparing=sut_results_path is not None)
    canonical_case_ids = [case.get("case_id") for _, case in case_records]
    canonical_case_ids = [
        case_id for case_id in canonical_case_ids if isinstance(case_id, str)
    ]
    add_bundle_check(
        checks,
        "corpus.cases.directory",
        sources.is_dir(cases_dir),
        expected="readable cases directory",
        actual=(display_path(cases_dir) if sources.is_dir(cases_dir) else "missing"),
    )
    add_bundle_check(
        checks,
        "corpus.cases.envelope",
        not case_load_failures,
        expected="all case files are valid case objects",
        actual=case_load_failures,
    )
    add_bundle_check(
        checks,
        "corpus.cases.non_empty",
        bool(canonical_case_ids),
        expected="at least one valid conformance case",
        actual=len(canonical_case_ids),
    )
    add_bundle_check(
        checks,
        "corpus.cases.unique",
        len(canonical_case_ids) == len(set(canonical_case_ids)),
        expected="unique canonical case_id values",
        actual=canonical_case_ids,
    )
    manifest, corpus_digest = snapshot.manifest, snapshot.digest
    for index, failure in enumerate(snapshot.manifest_failures):
        add_bundle_check(
            checks,
            f"corpus.manifest[{index}]",
            False,
            expected="readable regular file",
            actual=failure,
        )
    for index, failure in enumerate(snapshot.input_failures()):
        add_bundle_check(
            checks,
            f"corpus.sut_inputs[{index}]",
            False,
            expected="valid authoritative SUT input contract",
            actual=failure,
        )

    for _, case in case_records:
        if case.get("al2_context_checks"):
            with _observe_case_reads(snapshot.review_for(case)):
                context_failures = evaluate_al2_context_checks(case)
            add_bundle_check(
                checks,
                f"al2_context.{case['case_id']}.correspondence",
                not context_failures,
                expected="context facts agree with selected admission records",
                actual=context_failures,
            )

    conformance_report = bundle_object(raw_conformance_report, checks, "conformance_report") or {}
    implementation_report = bundle_object(raw_implementation_report, checks, "implementation_report") or {}
    sut_results = (
        bundle_object(raw_sut_results, checks, "sut_results")
        if sut_results_path
        else None
    )
    normalized_sut_results = (
        normalize_sut_results(sut_results, canonical_case_ids, additional_case_ids=tuple(reviews))
        if sut_results is not None and isinstance(sut_results.get("results"), list)
        else None
    )
    binding_read_errors: list[str] = []
    if normalized_sut_results is not None:
        binding_read_errors = check_selected_binding_receipts(
            case_records, normalized_sut_results, invalid, sut_results_path, reviews=reviews)
    expectations = {row["case_id"]: row
                    for row in case_expectations(case_records, snapshot=snapshot)}
    # A damaged case can still identify a purchase. Keep general input
    # errors with the case, even when the purchase uses a different receipt.
    binding_cases = {key: review.case for key, review in reviews.items()}
    partial = binding_cases.keys() - expectations.keys()
    reference_run = sut_results_path is None and "sut_results" not in conformance_report
    partial_requirements = {}
    if not reference_run:
        for key in sorted(partial):
            case = binding_cases[key]
            selection = {k: case[k] for k in ("artifacts", "sut_inputs") if k in case}
            errors: list[str] = []
            partial_requirements[key] = required_sut_artifacts(selection, errors=errors, review=reviews[key])
            if errors:
                invalid.setdefault(fixture_check_name(case), []).extend(errors)
    for name, failures in invalid.items():
        add_bundle_check(checks, name, False, expected="fixture satisfies its expectations", actual=failures)
    conformance_envelope_failures = conformance_report_contract_failures(
        conformance_report
    )
    add_bundle_check(
        checks,
        "conformance_report.envelope",
        not conformance_envelope_failures,
        expected="dependency-free conformance report contract",
        actual=conformance_envelope_failures,
    )
    implementation_envelope_failures = implementation_report_contract_failures(
        implementation_report
    )
    add_bundle_check(
        checks,
        "implementation_report.envelope",
        not implementation_envelope_failures,
        expected="dependency-free implementation report contract",
        actual=implementation_envelope_failures,
    )

    add_bundle_check(
        checks,
        "conformance_report.version",
        conformance_report.get("version") == CONFORMANCE_REPORT_VERSION,
        expected=CONFORMANCE_REPORT_VERSION,
        actual=conformance_report.get("version"),
    )
    add_bundle_check(
        checks,
        "conformance_report.profile",
        conformance_report.get("profile") == PROFILE,
        expected=PROFILE,
        actual=conformance_report.get("profile"),
    )
    add_bundle_check(
        checks,
        "implementation_report.version",
        implementation_report.get("version") == IMPLEMENTATION_REPORT_VERSION,
        expected=IMPLEMENTATION_REPORT_VERSION,
        actual=implementation_report.get("version"),
    )
    add_bundle_check(
        checks,
        "implementation_report.profile",
        implementation_report.get("profile") == PROFILE,
        expected=PROFILE,
        actual=implementation_report.get("profile"),
    )

    raw_corpus_index = read_bundle_json(
        corpus_root / CORPUS_INDEX_FILENAME,
        checks,
        "corpus_index",
        report_version=CORPUS_INDEX_VERSION,
    )
    if isinstance(raw_corpus_index, dict):
        corpus_index = raw_corpus_index
    else:
        add_bundle_check(
            checks,
            "corpus_index.shape",
            False,
            expected="object",
            actual=type(raw_corpus_index).__name__,
        )
        corpus_index = {}
    expected_corpus_index_identity = {
        "version": CORPUS_INDEX_VERSION,
        "profile": PROFILE,
        "name": snapshot.name,
        "root": display_path(corpus_root),
        "case_schema": display_path(corpus_root / "conformance-case.schema.json"),
        "digest_basis": {
            "alg": "sha-256",
            "canonicalization": (
                "JSON objects are sorted by key with insignificant whitespace "
                "removed before hashing."
            ),
            "manifest_excludes": [display_path(corpus_root / CORPUS_INDEX_FILENAME)],
        },
    }
    actual_corpus_index_identity = {
        field: corpus_index.get(field)
        for field in expected_corpus_index_identity
    }
    add_bundle_check(
        checks,
        "corpus_index.identity",
        json_semantic_equal(actual_corpus_index_identity, expected_corpus_index_identity),
        expected=expected_corpus_index_identity,
        actual=actual_corpus_index_identity,
    )
    add_bundle_check(
        checks,
        "corpus_index.digest",
        digest_descriptors_match(corpus_index.get("digest"), corpus_digest),
        expected=corpus_digest,
        actual=corpus_index.get("digest"),
    )
    add_bundle_check(
        checks,
        "corpus_index.manifest",
        json_semantic_equal(corpus_index.get("manifest"), manifest),
        details="committed corpus.json manifest matches the recomputed corpus manifest",
    )

    corpus_index_case_ids, corpus_index_case_failures = case_collection_failures(
        corpus_index.get("cases"),
        label="corpus_index.cases",
        require_pass=False,
    )
    add_bundle_check(
        checks,
        "corpus_index.cases.shape",
        not corpus_index_case_failures,
        expected="case objects with unique non-empty case_id values",
        actual=corpus_index_case_failures,
    )
    add_bundle_check(
        checks,
        "corpus_index.cases.coverage",
        not corpus_index_case_failures
        and bool(canonical_case_ids)
        and sorted(corpus_index_case_ids) == sorted(canonical_case_ids),
        expected=sorted(canonical_case_ids),
        actual=sorted(corpus_index_case_ids),
    )
    expected_index_cases = [
        case_index_entry(case_path, case) for case_path, case in case_records
    ]
    add_bundle_check(
        checks,
        "corpus_index.cases.entries",
        json_semantic_equal(corpus_index.get("cases"), expected_index_cases),
        details="corpus index case entries match the loaded canonical case files",
    )
    corpus_index_summary = corpus_index.get("summary")
    expected_category_counts = category_counts(
        [case for _, case in case_records]
    )
    add_bundle_check(
        checks,
        "corpus_index.summary.case_count",
        isinstance(corpus_index_summary, dict)
        and json_semantic_equal(corpus_index_summary.get("case_count"), len(canonical_case_ids)),
        expected=len(canonical_case_ids),
        actual=(
            corpus_index_summary.get("case_count")
            if isinstance(corpus_index_summary, dict)
            else None
        ),
    )
    add_bundle_check(
        checks,
        "corpus_index.summary.category_counts",
        isinstance(corpus_index_summary, dict)
        and json_semantic_equal(corpus_index_summary.get("category_counts"), expected_category_counts),
        expected=expected_category_counts,
        actual=(
            corpus_index_summary.get("category_counts")
            if isinstance(corpus_index_summary, dict)
            else None
        ),
    )
    corpus_index_artifact_count = (
        corpus_index_summary.get("artifact_count")
        if isinstance(corpus_index_summary, dict)
        else None
    )
    add_bundle_check(
        checks,
        "corpus_index.summary.artifact_count",
        isinstance(corpus_index_artifact_count, int)
        and not isinstance(corpus_index_artifact_count, bool)
        and corpus_index_artifact_count == len(manifest),
        expected=len(manifest),
        actual=corpus_index_artifact_count,
    )

    conformance_cases = conformance_report.get("cases")
    conformance_case_ids, conformance_case_failures = case_collection_failures(
        conformance_cases,
        label="conformance_report.cases",
        require_pass=True,
    )
    add_bundle_check(
        checks,
        "conformance_report.cases.shape",
        not conformance_case_failures,
        expected="case result objects with unique case_id and boolean pass",
        actual=conformance_case_failures,
    )
    add_bundle_check(
        checks,
        "conformance_report.cases.coverage",
        not conformance_case_failures
        and bool(canonical_case_ids)
        and sorted(conformance_case_ids) == sorted(canonical_case_ids),
        expected=sorted(canonical_case_ids),
        actual=sorted(conformance_case_ids),
    )
    expectation_failures = conformance_case_expectation_failures(conformance_cases, expectations)
    add_bundle_check(
        checks,
        "conformance_report.cases.expectations",
        not expectation_failures,
        expected="canonical expected case projection",
        actual=expectation_failures,
    )
    conformance_consistency_failures = (
        conformance_cases_consistency_failures(conformance_cases)
    )
    add_bundle_check(
        checks,
        "conformance_report.cases.internal_consistency",
        not conformance_consistency_failures,
        expected=(
            "pass cases have matching expected/actual projections and no failures; "
            "failed cases carry at least one failure"
        ),
        actual=conformance_consistency_failures,
    )
    conformance_arithmetic_failures = conformance_summary_failures(
        conformance_report.get("summary"),
        conformance_cases,
    )
    add_bundle_check(
        checks,
        "conformance_report.summary.arithmetic",
        not conformance_arithmetic_failures,
        expected="summary counts derived from cases",
        actual=conformance_arithmetic_failures,
    )

    conformance_corpus = conformance_report.get("corpus", {})
    add_bundle_check(
        checks,
        "conformance_report.corpus.digest",
        isinstance(conformance_corpus, dict) and digest_descriptors_match(conformance_corpus.get("digest"), corpus_digest),
        expected=corpus_digest,
        actual=conformance_corpus.get("digest") if isinstance(conformance_corpus, dict) else None,
    )
    conformance_artifact_count = (
        conformance_corpus.get("artifact_count")
        if isinstance(conformance_corpus, dict)
        else None
    )
    add_bundle_check(
        checks,
        "conformance_report.corpus.artifact_count",
        isinstance(conformance_artifact_count, int)
        and not isinstance(conformance_artifact_count, bool)
        and conformance_artifact_count == len(manifest),
        expected=len(manifest),
        actual=conformance_artifact_count,
    )

    implementation_corpus = implementation_report.get("corpus", {})
    add_bundle_check(
        checks,
        "implementation_report.corpus.digest",
        isinstance(implementation_corpus, dict) and digest_descriptors_match(implementation_corpus.get("digest"), corpus_digest),
        expected=corpus_digest,
        actual=implementation_corpus.get("digest") if isinstance(implementation_corpus, dict) else None,
    )
    add_bundle_check(
        checks,
        "implementation_report.corpus.manifest",
        isinstance(implementation_corpus, dict) and implementation_corpus.get("manifest") == manifest,
        details="implementation report manifest matches the recomputed corpus manifest",
    )
    add_bundle_check(
        checks,
        "implementation_report.corpus.case_count",
        isinstance(implementation_corpus, dict)
        and implementation_corpus.get("case_count") == len(canonical_case_ids),
        expected=len(canonical_case_ids),
        actual=(
            implementation_corpus.get("case_count")
            if isinstance(implementation_corpus, dict)
            else None
        ),
    )
    implementation_artifact_count = (
        implementation_corpus.get("artifact_count")
        if isinstance(implementation_corpus, dict)
        else None
    )
    add_bundle_check(
        checks,
        "implementation_report.corpus.artifact_count",
        isinstance(implementation_artifact_count, int)
        and not isinstance(implementation_artifact_count, bool)
        and implementation_artifact_count == len(manifest),
        expected=len(manifest),
        actual=implementation_artifact_count,
    )

    implementation_cases = implementation_report.get("case_results")
    implementation_case_ids, implementation_case_failures = case_collection_failures(
        implementation_cases,
        label="implementation_report.case_results",
        require_pass=True,
    )
    add_bundle_check(
        checks,
        "implementation_report.case_results.shape",
        not implementation_case_failures,
        expected="case result objects with unique case_id and boolean pass",
        actual=implementation_case_failures,
    )
    add_bundle_check(
        checks,
        "implementation_report.case_results.coverage",
        not implementation_case_failures
        and bool(canonical_case_ids)
        and sorted(implementation_case_ids) == sorted(canonical_case_ids),
        expected=sorted(canonical_case_ids),
        actual=sorted(implementation_case_ids),
    )

    conformance_digest = digest_descriptor(raw_conformance_report)
    implementation_conformance = implementation_report.get("conformance_report", {})
    add_bundle_check(
        checks,
        "implementation_report.conformance_report.digest",
        isinstance(implementation_conformance, dict)
        and digest_descriptors_match(implementation_conformance.get("digest"), conformance_digest),
        expected=conformance_digest,
        actual=implementation_conformance.get("digest") if isinstance(implementation_conformance, dict) else None,
    )
    add_bundle_check(
        checks,
        "implementation_report.conformance_report.digest_basis",
        isinstance(implementation_conformance, dict)
        and implementation_conformance.get("digest_basis") == "json-sorted-no-whitespace",
        expected="json-sorted-no-whitespace",
        actual=implementation_conformance.get("digest_basis") if isinstance(implementation_conformance, dict) else None,
    )

    add_bundle_check(
        checks,
        "implementation_report.summary",
        implementation_report.get("summary") == conformance_report.get("summary"),
        expected=conformance_report.get("summary"),
        actual=implementation_report.get("summary"),
    )
    add_bundle_check(
        checks,
        "implementation_report.status",
        implementation_report.get("status") == conformance_report_status(conformance_report),
        expected=conformance_report_status(conformance_report),
        actual=implementation_report.get("status"),
    )
    add_bundle_check(
        checks,
        "implementation_report.case_results",
        implementation_case_results_match(conformance_report, implementation_report),
        details="implementation case_results are the conformance report case projection",
    )

    conformance_sut = conformance_report.get("sut_results")
    if isinstance(conformance_sut, dict):
        conformance_mode_counts = conformance_sut.get("artifact_mode_counts")
        raw_conformance_cases = conformance_report.get("cases")
        conformance_cases_for_counts = raw_conformance_cases if isinstance(raw_conformance_cases, list) else []
        case_mode_counts = {
            mode: sum(
                1
                for case in conformance_cases_for_counts
                if isinstance(case, dict) and case.get("artifact_mode") == mode
            )
            for mode in sorted(SUT_ARTIFACT_MODES)
        }
        add_bundle_check(
            checks,
            "conformance_report.sut_results.artifact_mode_counts",
            conformance_mode_counts == case_mode_counts,
            expected=case_mode_counts,
            actual=conformance_mode_counts,
        )
        add_bundle_check(
            checks,
            "implementation_report.artifact_mode_counts",
            implementation_report.get("artifact_mode_counts") == conformance_mode_counts,
            expected=conformance_mode_counts,
            actual=implementation_report.get("artifact_mode_counts"),
        )
    if sut_results_path and sut_results is None:
        add_bundle_check(
            checks,
            "conformance_report.sut_results.digest",
            False,
            details="no submission object available to compute the digest",
        )
    elif sut_results is not None:
        sut_digest = digest_descriptor(sut_results)
        sut_corpus = sut_results.get("corpus", {})
        submitted_default_mode = (
            normalized_sut_results["default_artifact_mode"]
            if isinstance(normalized_sut_results, dict)
            else sut_results.get("artifact_mode", SUT_ARTIFACT_MODE_CORPUS)
        )
        submitted_mode_counts = (
            effective_sut_artifact_mode_counts(normalized_sut_results)
            if isinstance(normalized_sut_results, dict)
            else None
        )
        sut_envelope_failures = sut_result_envelope_failures(sut_results)
        add_bundle_check(
            checks,
            "sut_results.envelope",
            not sut_envelope_failures,
            expected="valid SUT result envelope",
            actual=sut_envelope_failures,
        )
        sut_structure_failures = (
            normalized_sut_results["structural_failures"]
            if isinstance(normalized_sut_results, dict)
            else ["sut_results.results: expected array"]
        )
        add_bundle_check(
            checks,
            "sut_results.results.structure",
            not sut_structure_failures,
            expected=(
                "result objects with unique non-empty canonical case_id values"
            ),
            actual=sut_structure_failures,
        )
        add_bundle_check(
            checks,
            "sut_results.version",
            sut_results.get("version") == SUT_RESULTS_VERSION,
            expected=SUT_RESULTS_VERSION,
            actual=sut_results.get("version"),
        )
        add_bundle_check(
            checks,
            "sut_results.profile",
            sut_results.get("profile") == PROFILE,
            expected=PROFILE,
            actual=sut_results.get("profile"),
        )
        add_bundle_check(
            checks,
            "sut_results.corpus.digest",
            isinstance(sut_corpus, dict) and digest_descriptors_match(sut_corpus.get("digest"), corpus_digest),
            expected=corpus_digest,
            actual=sut_corpus.get("digest") if isinstance(sut_corpus, dict) else None,
        )
        add_bundle_check(
            checks,
            "conformance_report.sut_results.digest",
            isinstance(conformance_sut, dict) and digest_descriptors_match(conformance_sut.get("digest"), sut_digest),
            expected=sut_digest,
            actual=conformance_sut.get("digest") if isinstance(conformance_sut, dict) else None,
        )
        add_bundle_check(
            checks,
            "conformance_report.sut_results.digest_basis",
            isinstance(conformance_sut, dict)
            and conformance_sut.get("digest_basis") == "json-sorted-no-whitespace",
            expected="json-sorted-no-whitespace",
            actual=conformance_sut.get("digest_basis") if isinstance(conformance_sut, dict) else None,
        )
        add_bundle_check(
            checks,
            "conformance_report.sut_results.implementation",
            isinstance(conformance_sut, dict)
            and json_semantic_equal(conformance_sut.get("implementation"), sut_results.get("implementation")),
            expected=sut_results.get("implementation"),
            actual=conformance_sut.get("implementation") if isinstance(conformance_sut, dict) else None,
        )
        sut_identity = sut_results.get("implementation")
        expected_identity = (sut_implementation_metadata(sut_identity)
                             if isinstance(sut_identity, dict) else None)
        actual_identity = implementation_report.get("implementation")
        # Extension annotations remain local to each report. The seven fields
        # copied by the generator must describe the same submitted implementation.
        identity_fields = {"name", "type", "version", "language", "source", "commit", "environment"}
        actual_identity = ({key: value for key, value in actual_identity.items() if key in identity_fields}
                           if isinstance(actual_identity, dict) else None)
        add_bundle_check(
            checks,
            "implementation_report.implementation",
            expected_identity is not None and json_semantic_equal(actual_identity, expected_identity),
            expected=expected_identity,
            actual=actual_identity,
        )
        add_bundle_check(
            checks,
            "conformance_report.sut_results.artifact_mode",
            isinstance(conformance_sut, dict)
            and conformance_sut.get("artifact_mode") == submitted_default_mode,
            expected=submitted_default_mode,
            actual=conformance_sut.get("artifact_mode") if isinstance(conformance_sut, dict) else None,
        )
        add_bundle_check(
            checks,
            "conformance_report.sut_results.submitted_artifact_mode_counts",
            submitted_mode_counts is not None and isinstance(conformance_sut, dict)
            and conformance_sut.get("artifact_mode_counts") == submitted_mode_counts,
            expected=submitted_mode_counts,
            actual=(
                conformance_sut.get("artifact_mode_counts")
                if isinstance(conformance_sut, dict)
                else None
            ),
        )
        projection_failures = (
            sut_result_report_projection_failures(
                normalized_sut_results,
                conformance_cases,
                expectations,
            )
            if isinstance(normalized_sut_results, dict)
            else ["sut_results: expected normalized result set"]
        )
        add_bundle_check(
            checks,
            "conformance_report.cases.sut_actual_projection",
            not sut_structure_failures and not projection_failures,
            expected=(
                "actual projection and non-completed state failures derived "
                "from the supplied SUT result"
            ),
            actual=(sut_structure_failures + projection_failures),
        )
        if isinstance(normalized_sut_results, dict):
            add_generated_artifact_bundle_checks(
                checks,
                normalized_sut_results,
                sut_results_path,
                expectations,
                invalid,
                bases,
                reviews,
            )
        expected_skipped = (
            normalized_sut_results["skipped_count"]
            if isinstance(normalized_sut_results, dict)
            else None
        )
        conformance_summary = conformance_report.get("summary")
        add_bundle_check(
            checks,
            "conformance_report.summary.skipped",
            expected_skipped is not None and isinstance(conformance_summary, dict)
            and conformance_summary.get("skipped") == expected_skipped,
            expected=expected_skipped,
            actual=(
                conformance_summary.get("skipped")
                if isinstance(conformance_summary, dict)
                else None
            ),
        )
    else:
        add_bundle_check(
            checks,
            "sut_results.provided",
            conformance_sut is None,
            expected="no SUT result file is required for a reference run bundle",
            actual="SUT result file missing" if conformance_sut is not None else "not applicable",
        )
        conformance_summary = conformance_report.get("summary")
        add_bundle_check(
            checks,
            "conformance_report.summary.skipped",
            isinstance(conformance_summary, dict)
            and conformance_summary.get("skipped") == 0,
            expected=0,
            actual=(
                conformance_summary.get("skipped")
                if isinstance(conformance_summary, dict)
                else None
            ),
        )

    # Recompute each required binding from its own bytes. Never use a stopped
    # comparison's empty case list as the coverage of a saved report.
    binding_results = normalized_sut_results
    recorded_cases = conformance_cases if isinstance(conformance_cases, list) else []
    recorded = {row["case_id"]: row for row in recorded_cases
                if isinstance(row, dict) and isinstance(row.get("case_id"), str)}
    asserted = {key for key, row in recorded.items() if "request_binding" in row}
    # Older reports attached a null assessment to this specific input error.
    # Exempt it only when the supplied row reproduces the entire saved block.
    if normalized_sut_results is not None:
        for key in asserted.difference(binding_cases):
            row = normalized_sut_results["cases_by_id"].get(key)
            if row is None or row["duplicate"] or row["result"] is None:
                continue
            if "request_binding" in expectations[key]["case"]:
                continue
            extra = evaluate_request_binding(expectations[key]["case"], sut_result=row["result"])
            if extra is not None and json_value_equal(recorded[key]["request_binding"], extra):
                asserted.remove(key)
    fresh_bindings = {}
    if binding_cases or asserted:
        changed_inputs = changed_manifest_inputs(conformance_corpus, implementation_corpus, manifest)
        add_bundle_check(checks, "request_binding.coverage", asserted == set(binding_cases),
                         expected=sorted(binding_cases), actual=sorted(asserted))
        # Complete all reads before attributing failures. A later purchase
        # may need the same file under another name. Retain the outcomes,
        # not the raw receipt and manifest bytes, across this boundary.
        observations = {}
        for case_id, case in sorted(binding_cases.items()):
            review = reviews[case_id]
            read_errors = review.submitted_errors
            fixture_errors: list[_SourceFailure] = []
            fixture = request_binding_support().FixtureInputs(read=review.read_fixture)
            if reference_run:
                review.select_reference()
                current = evaluate_request_binding(case, fixture_errors=fixture_errors, fixture=fixture, review=review)
                # A rejected case can still identify a purchase. Its members
                # may first become known during this independent assessment.
                review.members.update(fixture.members)
            else:
                requirements = (partial_requirements[case_id] if case_id in partial
                                else expectations[case_id]["required_artifacts"])
                current = recompute_submitted_binding(
                    case, binding_results, sut_results_path, requirements,
                    read_errors=read_errors, fixture_errors=fixture_errors, fixture=fixture, review=review)
                binding_read_errors.extend(f"sut_results.{case_id}.{error}" for error in read_errors)
            problems = [] if request_binding_satisfied(current) else fixture.explain(
                case["request_binding"]["required_contract"])
            observations[case_id] = current, fixture_errors, problems

        for case_id, (current, fixture_errors, problems) in observations.items():
            review = reviews[case_id]
            case = review.case
            read_errors = review.submitted_errors
            fixture_errors = list(dict.fromkeys(fixture_errors + review.problems()))
            current = _binding_with_read_failures(current, fixture_errors)
            satisfied = request_binding_satisfied(current)
            fixture_read_errors = [error.message for error in fixture_errors if error.read_error]
            if fixture_read_errors:
                add_bundle_check(checks, f"{fixture_check_name(case)}.read", False,
                                 expected="readable corpus binding inputs", actual=fixture_read_errors)
            fresh_bindings[case_id] = current
            saved = recorded.get(case_id, {}).get("request_binding")
            agrees = json_value_equal(saved, current)
            # On an early submission failure the actual result belongs to
            # that submission. Preserve independent input failures in details.
            problems.extend(error.message for error in fixture_errors if not error.read_error
                            and f"corpus input {error.message}" not in current["failures"])
            details = binding_review_details(
                current, saved, agrees=agrees, satisfied=satisfied,
                missing_submission=not reference_run and binding_results is None,
                read_failed=bool(read_errors or fixture_read_errors), invalid_source=bool(fixture_errors),
                policy_rejected=any(error.policy_rejected for error in fixture_errors),
                problems=problems, changed=review.changes(changed_inputs))
            add_bundle_check(checks, f"request_binding.{case_id}.recomputed",
                             not (read_errors or fixture_errors) and satisfied and agrees,
                             expected="successful binding recomputed from supplied raw artifacts",
                             actual=current, details=details)

    if binding_read_errors:
        add_bundle_check(checks, "sut_results.request_binding_artifacts.read", False,
                         expected="readable submitted binding inputs", actual=list(dict.fromkeys(binding_read_errors)))
    if binding_cases or asserted or "request_binding_coverage" in conformance_report:
        fresh_coverage = request_binding_coverage([
            {"request_binding_required": "request_binding" in case,
             "request_binding": fresh_bindings.get(case["case_id"])}
            for _, case in case_records
        ] + [
            {"request_binding_required": True, "request_binding": fresh_bindings[key]} for key in partial
        ])
        add_bundle_check(checks, "request_binding.coverage_summary",
                         json_value_equal(conformance_report.get("request_binding_coverage"), fresh_coverage),
                         expected=fresh_coverage, actual=conformance_report.get("request_binding_coverage"))

    failed = sum(1 for check in checks if not check["pass"])
    report = {
        "version": BUNDLE_VERIFICATION_VERSION,
        "profile": PROFILE,
        "checked_at": iso_now(),
        "status": "fail" if failed else "pass",
        "summary": {
            "total": len(checks),
            "passed": len(checks) - failed,
            "failed": failed,
        },
        "artifacts": {
            "corpus": {
                "root": display_path(corpus_root),
                "digest": corpus_digest,
                "artifact_count": len(manifest),
            },
            "conformance_report": {
                "path": display_path(conformance_report_path),
                "digest": digest_descriptor(raw_conformance_report),
                "digest_basis": "json-sorted-no-whitespace",
            },
            "implementation_report": {
                "path": display_path(implementation_report_path),
                "digest": digest_descriptor(raw_implementation_report),
                "digest_basis": "json-sorted-no-whitespace",
            },
        },
        "checks": checks,
    }
    if sut_results_path and isinstance(sut_results, dict):
        report["artifacts"]["sut_results"] = {
            "path": display_path(sut_results_path, preserve_leaf=True),
            "digest": digest_descriptor(raw_sut_results),
            "digest_basis": "json-sorted-no-whitespace",
        }
    return report


def text_field(source: dict[str, Any], key: str, default: str) -> str:
    value = source.get(key)
    return value if isinstance(value, str) and value else default


def sut_implementation_metadata(source: dict[str, Any]) -> dict[str, Any]:
    """The identity projection shared by report generation and verification."""
    implementation = {
        "name": text_field(source, "name", "Unknown external VATE verifier"),
        "type": text_field(source, "type", "external-verifier"),
        "version": text_field(source, "version", "unknown"),
        "language": text_field(source, "language", "unknown"),
    }
    for optional in ("source", "commit", "environment"):
        if isinstance(source.get(optional), str) and source[optional]:
            implementation[optional] = source[optional]
    return implementation


def implementation_metadata(args: argparse.Namespace, conformance_report: dict[str, Any]) -> dict[str, Any]:
    sut_results = conformance_report.get("sut_results")
    if isinstance(sut_results, dict) and isinstance(sut_results.get("implementation"), dict):
        return sut_implementation_metadata(sut_results["implementation"])

    implementation = {
        "name": getattr(args, "implementation_name", "Unknown VATE verifier"),
        "type": getattr(args, "implementation_type", "external-verifier"),
        "version": getattr(args, "implementation_version", "unknown"),
        "language": getattr(args, "implementation_language", "unknown"),
    }
    if getattr(args, "implementation_repo", None):
        implementation["source"] = args.implementation_repo
    if getattr(args, "implementation_commit", None):
        implementation["commit"] = args.implementation_commit
    if getattr(args, "environment", None):
        implementation["environment"] = args.environment
    return implementation


def add_optional_integrity_metadata(report: dict[str, Any], args: argparse.Namespace) -> None:
    publication: dict[str, Any] = {}
    if getattr(args, "implementation_report_uri", None):
        publication["uri"] = args.implementation_report_uri
    if getattr(args, "publication_controlled_origin", None):
        publication["controlled_origin"] = args.publication_controlled_origin
    if getattr(args, "publication_published_at", None):
        publication["published_at"] = args.publication_published_at
    if getattr(args, "publication_immutability", None):
        publication["immutability"] = args.publication_immutability
    if publication:
        report["publication"] = publication

    if getattr(args, "proof_uri", None):
        proof = {
            "format": getattr(args, "proof_format", None) or "other",
            "uri": args.proof_uri,
        }
        if getattr(args, "proof_key_ref", None):
            proof["key_ref"] = args.proof_key_ref
        if getattr(args, "proof_covered_artifact", None):
            proof["covered_artifact"] = args.proof_covered_artifact
        report["proofs"] = [proof]


def make_implementation_report(
    args: argparse.Namespace, conformance_report: dict[str, Any], *,
    snapshot: _CorpusSnapshot | None = None,
) -> dict[str, Any]:
    if getattr(args, "command", None) == "compare" and "sut_results" not in conformance_report:
        raise ValueError("cannot issue an implementation report before scoring")
    corpus_root = Path(args.corpus_root)
    if snapshot is None:
        # A separate caller may only have the saved conformance report.
        snapshot = _CorpusSnapshot(corpus_root)
    if snapshot.manifest_failures:
        raise ValueError("incomplete corpus manifest: " + "; ".join(snapshot.manifest_failures))
    if not conformance_report.get("cases"):
        raise ValueError("cannot issue an implementation report before evaluating cases")
    manifest = snapshot.manifest
    digest = digest_descriptor(manifest)
    recorded = conformance_report.get("corpus")
    if (snapshot.root != corpus_root or not isinstance(recorded, dict)
            or not digest_descriptors_match(recorded.get("digest"), digest)
            or type(recorded.get("artifact_count")) is not int
            or recorded["artifact_count"] != len(manifest)):
        raise ValueError("corpus manifest differs from the conformance report")

    report = {
        "version": IMPLEMENTATION_REPORT_VERSION,
        "profile": PROFILE,
        "generated_at": conformance_report["checked_at"],
        "status": conformance_report_status(conformance_report),
        "implementation": implementation_metadata(args, conformance_report),
        "corpus": {
            "name": snapshot.name,
            "root": display_path(corpus_root),
            "case_count": conformance_report["summary"]["total"],
            "artifact_count": len(manifest),
            "digest": digest,
            "manifest": manifest,
        },
        "conformance_report": {
            "uri": args.conformance_report_uri or str(Path(args.report)),
            "media_type": "application/vate-conformance-report+json",
            "digest": {
                "alg": "sha-256",
                "value": sha256_value(conformance_report),
            },
            "digest_basis": "json-sorted-no-whitespace",
        },
        "summary": conformance_report["summary"],
        "case_results": [
            implementation_case_result(case)
            for case in conformance_report["cases"]
        ],
        "limitations": [
            "This report records one implementation run against one corpus snapshot.",
            "Passing cases do not imply production readiness or endorsement.",
        ],
    }
    conformance_sut = conformance_report.get("sut_results")
    if isinstance(conformance_sut, dict):
        mode_counts = conformance_sut.get("artifact_mode_counts")
        if isinstance(mode_counts, dict):
            report["artifact_mode_counts"] = copy.deepcopy(mode_counts)
    add_optional_integrity_metadata(report, args)
    return report


def add_implementation_report_args(parser: argparse.ArgumentParser, *, include_identity: bool) -> None:
    parser.add_argument("--implementation-report", help="optional path to write an implementation report")
    parser.add_argument("--implementation-report-uri", help="durable URI where the implementation report will be published")
    parser.add_argument("--publication-controlled-origin", help="origin or repository namespace controlled by the implementer")
    parser.add_argument("--publication-published-at", help="publication timestamp for the implementation report")
    parser.add_argument(
        "--publication-immutability",
        choices=["content_addressed", "release_asset", "git_commit", "versioned_url", "mutable_url"],
        help="immutability level of the published implementation report URI",
    )
    parser.add_argument(
        "--proof-format",
        choices=["detached_jws", "signed_git_tag", "sigstore_bundle", "other"],
        help="optional external proof format for the report or release bundle",
    )
    parser.add_argument("--proof-uri", help="URI of an optional external proof artifact")
    parser.add_argument("--proof-key-ref", help="key or identity reference for the optional external proof")
    parser.add_argument(
        "--proof-covered-artifact",
        choices=["implementation_report", "conformance_report", "sut_results", "release_bundle"],
        help="artifact covered by the optional external proof",
    )
    parser.add_argument("--conformance-report-uri")
    if include_identity:
        parser.add_argument("--implementation-name", default="VATE reference artifact checker")
        parser.add_argument("--implementation-type", default="reference-artifact-checker")
        parser.add_argument("--implementation-version", default="0.2")
        parser.add_argument("--implementation-language", default="Python 3 standard library")
        parser.add_argument("--implementation-repo")
        parser.add_argument("--implementation-commit")
        parser.add_argument("--environment")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Check VATE AL2 v0.3 fixture artifacts or compare external SUT results")
    subparsers = parser.add_subparsers(dest="command", required=True)
    run = subparsers.add_parser("run", help="check repository fixture artifacts with the reference runner")
    run.add_argument("--corpus-root", required=True, help="corpus root containing cases/")
    run.add_argument("--report", required=True, help="path to write the machine-readable report")
    add_implementation_report_args(run, include_identity=True)
    index = subparsers.add_parser("index", help="write a language-neutral corpus index")
    index.add_argument("--corpus-root", required=True, help="corpus root containing cases/")
    index.add_argument("--out", required=True, help="path to write the corpus index")
    compare = subparsers.add_parser("compare", help="compare external SUT results against a corpus snapshot")
    compare.add_argument("--corpus-root", required=True, help="corpus root containing cases/")
    compare.add_argument("--sut-results", required=True, help="path to SUT result JSON")
    compare.add_argument("--report", required=True, help="path to write the comparison report")
    add_implementation_report_args(compare, include_identity=False)
    verify_bundle = subparsers.add_parser("verify-bundle", help="verify a report bundle digest chain")
    verify_bundle.add_argument("--corpus-root", required=True, help="corpus root containing corpus.json and cases/")
    verify_bundle.add_argument("--sut-results", help="optional SUT result JSON for external comparison bundles")
    verify_bundle.add_argument("--conformance-report", required=True, help="path to the conformance report JSON")
    verify_bundle.add_argument("--implementation-report", required=True, help="path to the implementation report JSON")
    verify_bundle.add_argument("--report", required=True, help="path to write the bundle verification report")
    return parser.parse_args()


def validate_args(args: argparse.Namespace) -> None:
    if getattr(args, "publication_published_at", None) and try_parse_time(args.publication_published_at) is None:
        raise SystemExit("--publication-published-at must be a valid date-time")

    publication_metadata_args = [
        getattr(args, "publication_controlled_origin", None),
        getattr(args, "publication_published_at", None),
        getattr(args, "publication_immutability", None),
        getattr(args, "proof_uri", None),
    ]
    if any(publication_metadata_args) and not getattr(args, "implementation_report", None):
        raise SystemExit("publication and proof metadata require --implementation-report")
    if any(publication_metadata_args) and not getattr(args, "implementation_report_uri", None):
        raise SystemExit("publication and proof metadata require --implementation-report-uri")
    if any(publication_metadata_args) and not getattr(args, "conformance_report_uri", None):
        raise SystemExit("publication and proof metadata require --conformance-report-uri")

    proof_metadata_args = [
        getattr(args, "proof_format", None),
        getattr(args, "proof_key_ref", None),
        getattr(args, "proof_covered_artifact", None),
    ]
    if any(proof_metadata_args) and not getattr(args, "proof_uri", None):
        raise SystemExit("--proof-format, --proof-key-ref, and --proof-covered-artifact require --proof-uri")


class ReportInputs:
    """Collect names to preserve independently of validation and digest coverage."""

    def __init__(self) -> None:
        self.files: set[Path] = set()
        self.unread_directories: set[Path] = set()
        self.unread_lists: set[Path] = set()
        self.unidentified_case_inputs: list[str] = []

    def add_corpus_manifest(self, source: Path, *, implementation: bool = False,
                            rebuilding: bool = False) -> None:
        """Reserve both current and archived names, even in a partially damaged list."""
        try:
            # A corpus need not have been indexed yet. A listed but unreadable
            # index, or an unavailable implementation report, is different.
            try:
                mode = source.stat().st_mode
            except FileNotFoundError:
                if implementation or source.is_symlink():
                    self.unread_lists.add(source)
                return
            if not stat.S_ISREG(mode):
                self.unread_lists.add(source)
                return
            version = IMPLEMENTATION_REPORT_VERSION if implementation else CORPUS_INDEX_VERSION
            saved = read_json(source, report_version=version)
            if implementation and isinstance(saved, dict):
                # These fields may instead be publication URIs. Only a
                # local absolute path gives us an unambiguous destination.
                for field in ("conformance_report", "publication"):
                    ref = saved.get(field)
                    uri = ref.get("uri") if isinstance(ref, dict) else None
                    if usable_path_text(uri) and Path(uri).is_absolute():
                        self.files.add(Path(uri))
                saved = saved.get("corpus")
            manifest = saved.get("manifest") if isinstance(saved, dict) else None
            if not isinstance(manifest, list) or not manifest:
                self.unread_lists.add(source)
                return
            for item in manifest:
                name = item.get("path") if isinstance(item, dict) else None
                if not usable_path_text(name) or Path(name).name in ("", ".."):
                    self.unread_lists.add(source)
                    continue
                checksum = item.get("sha256")
                if not isinstance(checksum, str) or not SHA256_HEX_RE.fullmatch(checksum):
                    self.unread_lists.add(source)
                # A recorded path can outlive the case that selected it.
                # Do not read the artifact or require it still to exist.
                member = ROOT / name
                if os.path.isdir(member):
                    self.unread_lists.add(source)
                elif not (rebuilding and destination_key(member) == destination_key(source)):
                    # A damaged index may list itself. Only this obsolete
                    # entry is exempt, never a current case or an alias.
                    self.files.add(member)
            counts = saved if implementation else saved.get("summary")
            count = counts.get("artifact_count") if isinstance(counts, dict) else None
            if (type(count) is not int or count != len(manifest)
                    or not digest_descriptors_match(saved.get("digest"), digest_descriptor(manifest))):
                self.unread_lists.add(source)
        except (OSError, ValueError, RecursionError):
            self.unread_lists.add(source)

    def add_manifest(self, path: Path, digest: dict[str, Any] | None = None) -> None:
        if os.path.isdir(path):
            # A directory such as "." cannot be an artifact list. Its
            # parent may contain unrelated submissions and report folders.
            self.unread_directories.add(path)
            return
        self.files.add(path)
        try:
            # No member reads here. Even a missing first member and all
            # subsequent members must be reserved. The loader still verifies
            # each file in order, with its usual size and symlink restrictions.
            for entry in request_binding_support().manifest_entries(
                    path, digest, read=lambda p: sources.strict_read(p, request_binding_support())):
                self.files.add(path.parent / entry["path"])
        except (OSError, ValueError, TypeError):
            # A malformed list or digest mismatch hides the remaining names.
            self.unread_directories.add(path.parent)

    def add_case(self, case: dict[str, Any]) -> None:
        # Reserve all declared files, but only selected references can make
        # the input list incomplete. Unused extensions need not be paths.
        artifacts = case_artifacts(case)
        self.files.update(ROOT / value for value in artifacts.values() if usable_path_text(value))
        paths, failures = check_referenced_paths(case, for_output=True)
        self.files.update(paths)
        # The fixture reader also selects these slots without an explicit check.
        for name in ("admission_request", "admission_receipt", "post_execution_receipt", "a2a_metadata"):
            if name in artifacts and not case_file_name(artifacts[name]):
                failures.append(f"artifacts.{name}")
        if "sut_inputs" in case:
            selected = case["sut_inputs"]
            if not isinstance(selected, list) or not selected:
                failures.append("sut_inputs")
            else:
                for index, item in enumerate(selected):
                    name = item.get("artifact") if isinstance(item, dict) else None
                    if (not isinstance(name, str) or not name
                            or not case_file_name(artifacts.get(name))):
                        failures.append(f"sut_inputs[{index}].artifact")
        if "request_binding" in case:
            if usable_path_text(artifacts.get("request_binding_manifest")):
                self.add_manifest(resolve_artifact_path(case, "request_binding_manifest"))
            else:
                failures.append("artifacts.request_binding_manifest")
        if failures:
            self.unidentified_case_inputs.append(f"{case.get('case_id')!r} {failures[0]}")

    def recorded_submission(self, report: Path) -> tuple[Path, Any] | None:
        """Reserve the saved local name without opening a path supplied by a report."""
        try:
            data = read_json(report, report_version=CONFORMANCE_REPORT_VERSION) if report.is_file() else None
        except (OSError, ValueError, RecursionError):
            data = None
        if not isinstance(data, dict):
            self.unread_lists.add(report)
            return None
        if "sut_results" not in data:
            return None  # A reference run has no submission.
        ref = data["sut_results"]
        name = ref.get("path") if isinstance(ref, dict) else None
        if not usable_path_text(name) or Path(name).name in ("", ".."):
            self.unread_lists.add(report)
            return None
        original = ROOT / name
        self.files.add(original)
        return original, ref.get("digest")

    def add_submission(self, path: Path, declarations: list[dict[str, Any]], *,
                       recorded: tuple[Path, Any] | None = None) -> None:
        # Resolve only the submission supplied on the command line. A copy
        # may point to different physical files under the same relative names.
        root = path.parent.resolve()
        try:
            sut = read_json(path)
        except (OSError, ValueError, RecursionError):
            sut = None
        if not isinstance(sut, dict):
            self.unread_directories.add(root)
            if recorded is not None:
                self.unread_directories.add(recorded[0].parent)
            return
        members = ReportInputs()
        members.collect_submission_members(path, sut, declarations)
        self.files.update(members.files)
        self.unread_directories.update(members.unread_directories)
        self.unread_lists.update(members.unread_lists)
        if recorded is None:
            return
        original, digest = recorded
        if not digest_descriptors_match(digest, digest_descriptor(sut)):
            # Even a list edited in place may have dropped original members.
            self.unread_directories.add(original.parent)
        elif root != original.parent:
            # Rebase declared names, not the physical targets in this copy.
            for names, destination in ((members.files, self.files),
                                       (members.unread_directories, self.unread_directories)):
                for member in names:
                    if member.is_relative_to(root):
                        destination.add(original.parent / member.relative_to(root))

    def reserve_receipt(self, root: Path, ref: Any) -> None:
        """Protect local names even when the receipt cannot be scored."""
        located = False
        if isinstance(ref, dict):
            # Either field can survive damage to the other. This never
            # selects a substitute file for scoring.
            for field in ("local_path", "uri"):
                if field not in ref:
                    continue
                relative, _ = submitted_relative_path({field: ref[field]}, field)
                if relative is None or not relative.parts:
                    continue
                path = root / relative
                self.files.add(path)
                if os.path.isdir(path):
                    continue
                # A publication identifier alone need not name a file.
                # Keep literal URI filenames usable where they exist.
                if field == "uri" and re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", ref[field]):
                    try:
                        info = path.stat()
                    except OSError:
                        continue
                    if not stat.S_ISREG(info.st_mode) or not info.st_size:
                        continue
                located = True
        if not located:
            self.unread_directories.add(root)

    def collect_submission_members(self, path: Path, sut: dict[str, Any],
                                   declarations: list[dict[str, Any]]) -> None:
        root = path.parent.resolve()
        rows = sut.get("results")
        if not isinstance(rows, list) or not rows:
            # A missing or scalar list names no members. A nonempty
            # object can still contain every reference under case IDs.
            self.unread_lists.add(path)
            if isinstance(rows, dict) and rows:
                self.unread_directories.add(root)
            return
        # A damaged row may have lost a whole reference. Use the corpus
        # only to detect missing names, never to guess a submitted path.
        required: dict[str, set[str]] = {}
        purchases: set[str] = set()
        for case in declarations:
            key = case.get("case_id")
            if isinstance(key, str) and key:
                required.setdefault(key, set()).update(generated_receipt_names(case))
                if "request_binding" in case:
                    purchases.add(key)
        for row in rows:
            if not isinstance(row, dict):
                self.unread_lists.add(path)
                if isinstance(row, list) and row:
                    self.unread_directories.add(root)
                continue
            key = row.get("case_id")
            case_id = key if isinstance(key, str) else ""
            generated = row.get("generated_artifacts")
            if isinstance(generated, dict):
                for ref in generated.values():
                    self.reserve_receipt(root, ref)
                if (generated.keys() - GENERATED_ARTIFACT_NAMES or case_id not in required
                        or not required[case_id].issubset(generated)):
                    self.unread_directories.add(root)
            elif ("generated_artifacts" in row or row.get("artifact_mode") == SUT_ARTIFACT_MODE_GENERATED
                  or sut.get("artifact_mode") == SUT_ARTIFACT_MODE_GENERATED):
                self.unread_directories.add(root)
            if "request_binding_artifacts" in row or case_id in purchases:
                ref = row.get("request_binding_artifacts")
                if case_id not in purchases:
                    # Preserve the declared attachment and its directory,
                    # without opening a list that no case asks us to inspect.
                    self.reserve_receipt(root, ref)
                    self.unread_directories.add(root)
                    continue
                if not isinstance(ref, dict):
                    self.unread_directories.add(root)
                    continue
                manifest, _ = resolve_sut_generated_artifact_path(
                    ref, path, "request_binding_artifacts", reject_symlinks=True, require_file=False)
                if manifest is None:
                    self.unread_directories.add(root)
                elif manifest != root and os.path.isdir(manifest):
                    # The named manifest was replaced by a directory. Its
                    # original members could still be beside it.
                    self.unread_directories.add(manifest.parent)
                else:
                    self.add_manifest(manifest, ref.get("digest"))


def destination_key(path: Path) -> Path:
    """Also compare prospective names, for which samefile cannot be used."""
    # Non-strict realpath keeps the unresolved suffix of a dangling link
    # and handles cycles consistently, including on Python 3.11.
    resolved = Path(os.path.realpath(path))
    if sys.platform == "darwin":
        # The default macOS volume ignores case and canonical Unicode differences.
        return Path(unicodedata.normalize("NFD", str(resolved)).casefold())
    return resolved


def destination_conflict(output: Path, other: Path) -> bool:
    left, right = destination_key(output), destination_key(other)
    return (left == right or left in right.parents or right in left.parents
            or (output.exists() and os.path.exists(other) and output.samefile(other)))


def bundle_verification_contract_failures(value):
    if not isinstance(value, dict) or value.get('version') != BUNDLE_VERIFICATION_VERSION or value.get('profile') != PROFILE:
        return ['unrecognized verification report']
    checks, summary = value.get('checks'), value.get('summary')
    if not isinstance(checks, list) or not isinstance(summary, dict) or not checks:
        return ['invalid verification report']
    if any(not isinstance(check, dict) or not isinstance(check.get('pass'), bool) or not isinstance(check.get('name'), str) or not check['name'] for check in checks):
        return ['invalid checks']
    artifacts = value.get('artifacts')
    if not isinstance(value.get('checked_at'), str) or not value['checked_at'] or not isinstance(artifacts, dict):
        return ['missing verification metadata']
    corpus = artifacts.get('corpus')
    if (not isinstance(corpus, dict) or not isinstance(corpus.get('root'), str)
            or digest_contract_failures(corpus.get('digest'), 'corpus.digest')
            or non_negative_integer_failure(corpus.get('artifact_count'), 'corpus.artifact_count')):
        return ['invalid corpus metadata']
    for label in ('conformance_report', 'implementation_report', *(['sut_results'] if 'sut_results' in artifacts else [])):
        item = artifacts.get(label)
        if (not isinstance(item, dict) or not isinstance(item.get('path'), str) or not item['path']
                or digest_contract_failures(item.get('digest'), label + '.digest')
                or item.get('digest_basis') != 'json-sorted-no-whitespace'):
            return ['invalid report artifact metadata']
    failed = sum(not check['pass'] for check in checks)
    if summary != {'total': len(checks), 'passed': len(checks)-failed, 'failed': failed} or value.get('status') != ('fail' if failed else 'pass'):
        return ['inconsistent verification report']
    return []



def replaceable_output(path: Path, version: str) -> bool:
    """Allow an empty reservation or an earlier output of the same kind."""
    if not path.stat().st_size:
        return True
    try:
        previous = read_json(path, report_version=version)
    except (OSError, ValueError, RecursionError):
        return False
    if version == BUNDLE_VERIFICATION_VERSION:
        return not bundle_verification_contract_failures(previous)
    return (isinstance(previous, dict) and previous.get("version") == version
            and previous.get("profile") == PROFILE and isinstance(previous.get("summary"), dict))


def report_path_error(args: argparse.Namespace, *, stopped: bool = False) -> str | None:
    """Check both destinations before writing either one, including hard links."""
    indexing = args.command == "index"
    corpus = Path(args.corpus_root)
    index = corpus / CORPUS_INDEX_FILENAME
    primary = Path(args.out if indexing else args.report)
    primary_version = (CORPUS_INDEX_VERSION if indexing else
                       BUNDLE_VERIFICATION_VERSION if args.command == "verify-bundle" else
                       CONFORMANCE_REPORT_VERSION)
    outputs = [(primary, primary_version)]
    inputs = ReportInputs()
    try:
        rebuilding = indexing and not index.is_symlink() and primary.resolve() == index.resolve()
        if not rebuilding:
            inputs.files.add(index)
        recorded = None
        if args.command == "verify-bundle":
            inputs.files.update((Path(args.conformance_report), Path(args.implementation_report)))
            inputs.add_corpus_manifest(Path(args.implementation_report), implementation=True)
            recorded = inputs.recorded_submission(Path(args.conformance_report))
        elif not indexing and args.implementation_report:
            second = Path(args.implementation_report)
            if destination_conflict(primary, second):
                return "Conformance and implementation report destinations conflict."
            if not stopped:
                outputs.append((second, IMPLEMENTATION_REPORT_VERSION))
        declarations: list[dict[str, Any]] = []
        records, rejected = load_corpus_case_records(corpus, declared_cases=declarations)
        inputs.files.update(path for path, _ in records)
        for case in declarations:
            inputs.add_case(case)
        if getattr(args, "sut_results", None):
            submission = Path(args.sut_results)
            inputs.files.add(submission)
            if stopped:
                # Even if the SUT file is missing, never create a diagnostic
                # where a member of the unread submission could belong.
                inputs.unread_directories.add(submission.parent)
            else:
                inputs.add_submission(submission, declarations, recorded=recorded)
        elif recorded is not None:
            inputs.unread_directories.add(recorded[0].parent)

        inputs.add_corpus_manifest(index, rebuilding=rebuilding)
        # A dangling JSON symlink can point at a prospective output.
        files, scan_failures = corpus_json_files(corpus)
        if scan_failures:
            inputs.unread_lists.add(corpus)
        inputs.files.update(path for path in files if not rebuilding or path != index)

        corpus_root = destination_key(corpus)
        cases_root = destination_key(corpus / "cases")
        for output, version in outputs:
            if output.is_symlink() or (output.exists() and not output.is_file()):
                return f"report destination must be a regular file: {output}"
            resolved = destination_key(output)
            if not rebuilding and (resolved.is_relative_to(corpus_root)
                                   or (resolved.match("*.json") and resolved.parent == cases_root)):
                return f"keep report destinations outside the corpus: {output}"
            if any(resolved.is_relative_to(destination_key(d)) for d in inputs.unread_directories):
                hint = "" if stopped else ". Choose a new output path outside the input directories."
                return f"cannot identify all files in the input directory: {output}{hint}"
            if output.exists() and (rejected or not records or inputs.unread_directories
                                    or inputs.unidentified_case_inputs
                                    or (inputs.unread_lists and not rebuilding)):
                detail = rejected[0] if rejected else "incomplete input list"
                if not rejected and inputs.unidentified_case_inputs:
                    detail += f" for {inputs.unidentified_case_inputs[0]}"
                elif not rejected and inputs.unread_lists:
                    detail += f" in {min(inputs.unread_lists)}"
                return f"cannot identify all inputs, use a new report path: {output} ({detail})"
            for other in inputs.files:
                # An archived name may be inaccessible here. Preserve the name
                # even when directory and same-file probes cannot inspect it.
                if not os.path.isdir(other) and destination_conflict(output, other):
                    return f"report destination conflicts with input {other}: {output}"
            if output.exists() and not rebuilding and not stopped and not replaceable_output(output, version):
                return f"existing file is not a {version} output, use a new path: {output}"
    except (OSError, ValueError, RuntimeError) as exc:
        return f"could not check report destinations: {exc}"
    return None


def check_report_paths(args: argparse.Namespace) -> None:
    error = report_path_error(args)
    if error:
        if args.command == "compare":
            raise SystemExit(
                f"Comparison completed. Reports not written. {error}. "
                "Existing files do not contain this comparison. Retry with new paths outside the input directories."
            )
        raise SystemExit(error)


def link_or_copy_new(source: Path, destination: Path) -> None:
    """Keep no-clobber semantics even on volumes without hard links."""
    try:
        os.link(source, destination)
        return
    except FileExistsError:
        raise
    except OSError:
        pass
    with source.open("rb") as src:
        dst = destination.open("xb")
        try:
            with dst:
                shutil.copyfileobj(src, dst)
            shutil.copymode(source, destination)
        except OSError:
            destination.unlink(missing_ok=True)
            raise


def publish_reports(outputs: list[tuple[Path, dict[str, Any]]], *, exclusive: bool = False) -> None:
    """Stage every file before publication and undo earlier writes on a local I/O error.

    Each replacement is local to its destination filesystem. A pair of files
    cannot be replaced atomically across a process crash or concurrent writers.
    """
    temporary: list[Path] = []
    prepared: list[tuple[Path, Path, Path | None]] = []
    installed: list[tuple[Path, Path | None]] = []
    try:
        for path, data in outputs:
            target = path.parent.resolve() / path.name
            target.parent.mkdir(parents=True, exist_ok=True)
            folder = Path(tempfile.mkdtemp(prefix=".vate-", dir=target.parent))
            temporary.append(folder)
            staged = folder / "new"
            write_json(staged, data)
            backup = None
            if not exclusive and target.exists():
                # Replacing a file requires only directory permissions. Keep
                # honoring the existing file's write protection and mode.
                mode = target.lstat().st_mode
                if not stat.S_ISREG(mode) or not mode & 0o222 or not os.access(target, os.W_OK):
                    raise PermissionError(f"cannot replace report: {target}")
                staged.chmod(mode & 0o777)
                backup = folder / "previous"
                link_or_copy_new(target, backup)
            prepared.append((target, staged, backup))

        for target, staged, backup in prepared:
            if backup is None:
                # Create only if absent, including aliases on this volume.
                link_or_copy_new(staged, target)
            else:
                os.replace(staged, target)
            installed.append((target, backup))
    except OSError as failure:
        for target, backup in reversed(installed):
            try:
                if backup is None:
                    target.unlink()
                else:
                    os.replace(backup, target)
            except OSError as rollback:
                if backup is not None:
                    temporary.remove(backup.parent)
                location = f"previous report retained at {backup}" if backup else f"check {target}"
                raise OSError(f"{failure}. Could not restore output ({rollback}), {location}") from rollback
        raise
    finally:
        for folder in temporary:
            shutil.rmtree(folder, ignore_errors=True)


def write_reports(
    args: argparse.Namespace, report: dict[str, Any], *, snapshot: _CorpusSnapshot | None = None,
) -> None:
    outputs = [(Path(args.out if args.command == "index" else args.report), report)]
    try:
        if args.command in ("run", "compare") and args.implementation_report:
            implementation = make_implementation_report(args, report, snapshot=snapshot)
            outputs.append((Path(args.implementation_report), implementation))
        publish_reports(outputs)
    except (OSError, ValueError, RuntimeError) as exc:
        prefix = "Comparison completed. " if args.command == "compare" else ""
        raise SystemExit(f"{prefix}could not write {args.command} output: {exc}") from exc


def write_comparison_diagnostic(args: argparse.Namespace, report: dict[str, Any]) -> None:
    error = report_path_error(args, stopped=True)
    if error is None:
        try:
            publish_reports([(Path(args.report), report)], exclusive=True)
            return
        except FileExistsError:
            error = "Existing report preserved."
        except (OSError, RuntimeError) as exc:
            error = f"Could not write diagnostic ({exc})."
    if not args.implementation_report:
        print("Comparison stopped before scoring.", file=sys.stderr)
    print(f"{error} Use a new --report path outside the input directories. Current diagnostic follows.",
          file=sys.stderr)
    print(json.dumps(report, allow_nan=False, sort_keys=True), file=sys.stderr)


def main() -> int:
    args = parse_args()
    validate_args(args)
    with sources.invocation():
        return _main(args)


def _main(args: argparse.Namespace) -> int:
    if args.command == "run":
        check_report_paths(args)
        read_errors: list[str] = []
        with prepared_inputs(Path(args.corpus_root)) as snapshot:
            report = _run_corpus(snapshot, read_errors=read_errors)
        # A stopped run can describe a broken input contract without evaluating
        # a single case. Only a completed evaluation can replace a report pair.
        if snapshot.manifest_failures or read_errors or not report["cases"]:
            if snapshot.manifest_failures:
                problem = "Incomplete corpus manifest."
            elif read_errors:
                problem = "Reference run stopped: input could not be read."
            else:
                problem = "Reference run stopped before evaluating cases."
            print(f"{problem} No implementation report issued.", file=sys.stderr)
            try:
                publish_reports([(Path(args.report), report)], exclusive=True)
            except (OSError, ValueError, RuntimeError) as exc:
                print(f"Could not save run diagnostic ({exc}). Use a fresh --report path.", file=sys.stderr)
                print(json.dumps(report, allow_nan=False, sort_keys=True), file=sys.stderr)
            return 1
        write_reports(args, report, snapshot=snapshot)
        if report.get("fatal_errors") or report["summary"]["failed"]:
            return 1
        return 0
    if args.command == "index":
        try:
            index = make_corpus_index(Path(args.corpus_root))
        except (OSError, UnicodeDecodeError, ValueError, RuntimeError) as exc:
            print(f"corpus index generation failed: {exc}", file=sys.stderr)
            return 1
        check_report_paths(args)
        write_reports(args, index)
        return 0
    if args.command == "compare":
        with prepared_inputs(Path(args.corpus_root), Path(args.sut_results)) as snapshot:
            report = _compare_sut_results(snapshot, Path(args.sut_results))
        if "sut_results" not in report:
            if args.implementation_report:
                print("Comparison stopped before scoring. --implementation-report was not written. "
                      "Any existing file is from an earlier run.", file=sys.stderr)
            write_comparison_diagnostic(args, report)
            return 1
        check_report_paths(args)
        write_reports(args, report, snapshot=snapshot)
        if report.get("fatal_errors") or report["summary"]["failed"]:
            return 1
        return 0
    if args.command == "verify-bundle":
        check_report_paths(args)
        report = verify_report_bundle(
            Path(args.corpus_root),
            Path(args.conformance_report),
            Path(args.implementation_report),
            Path(args.sut_results) if args.sut_results else None,
        )
        if sources.ACTIVE.get().incomplete:
            try:
                publish_reports([(Path(args.report), report)], exclusive=True)
            except (OSError, ValueError, RuntimeError) as exc:
                print(f"Bundle inputs or required fixture basis could not be confirmed. Existing output preserved. Use a new --report path ({exc}).", file=sys.stderr)
                print(json.dumps(report, allow_nan=False, sort_keys=True), file=sys.stderr)
            return 1
        write_reports(args, report)
        if report["summary"]["failed"]:
            return 1
        return 0
    raise RuntimeError(f"unsupported command {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())

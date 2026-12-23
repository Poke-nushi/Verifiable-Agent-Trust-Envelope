"""Case contracts, input selection and the invocation-local corpus snapshot."""

from __future__ import annotations

import os
import stat
import sys
from contextlib import contextmanager
from itertools import chain
from pathlib import Path
from typing import Any, Iterator

from . import vate_inputs as _inputs
from .json_codec import SHA256_HEX_RE, digest_descriptor, get_path, sha256_bytes, try_parse_time
from .contracts import PROFILE, is_string_enum
from .receipt_rules import (
    expected_should_execute, linkage_check_contract_failures, primary_reason_code,
)
from .artifact_access import (
    CORPUS_INDEX_FILENAME, _ArtifactSelection, _CaseReview, _SourceFailure, _observe_case_reads,
    _remember_source_failure, _source_error_kind, _source_io_failure, artifact_selector,
    binding_io_reason, case_artifacts, display_path, read_json, resolve_artifact_path,
    usable_path_text,
)
from .sut_artifacts import (
    GENERATED_ARTIFACT_NAMES, MAX_GENERATED_ARTIFACT_BYTES, SUT_ARTIFACT_MODE_GENERATED,
    default_sut_artifact_mode, effective_artifact_mode, generated_admission_needs_binding_reader,
    generated_receipt_names, resolve_sut_generated_artifact_path,
)

# The facade supplies a view restricted to this layer before module execution.
seams: Any

__all__ = (
    "PAIRING_REQUIRED_FIELDS", "PAIRING_ROLES", "PAIRING_FORBIDDEN_STABLE_FIELDS",
    "case_check_collection_failures", "request_binding_selector_failures", "case_envelope_failures",
    "fixture_check_name", "load_corpus_case_records", "pairing_string_array_failures",
    "corpus_pairing_failures", "loaded_pairing_failures", "check_referenced_paths",
    "referenced_paths", "request_binding_referenced_paths",
    "policy_snapshot_reference_contract_failures", "corpus_json_files", "corpus_manifest",
    "prepared_inputs", "case_index_entry", "category_counts", "sut_input_contract_failures",
    "corpus_sut_input_contract_failures", "loaded_sut_input_failures", "case_file_name",
    "independent_binding_cases",
)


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
            if not stat.S_ISREG(_inputs.info(case_path).st_mode):
                failures.append(f"corpus case {label}: expected regular file")
                continue
            raw = _inputs.read(case_path)
            if source_digests is not None:
                source_digests[label] = sha256_bytes(raw)
            case = seams.strict_json_loads(raw.decode("utf-8"))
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
        adapter = seams.request_binding_support()
        read = review.read_fixture if review else lambda path: _inputs.strict_read(path, adapter)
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
            source, source_failure = seams.read_case_artifact(case, source_name)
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
            self.name = _inputs.resolve(root).name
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


def _select_binding_members(acquired: _inputs.Sources, path: Path) -> None:
    """Select safe local names, including siblings after an invalid entry.

    Selection grants no validity: the adapter independently checks the exact
    envelope, ordered entries and digests when it consumes these bytes.
    """
    adapter = seams.request_binding_support()
    acquired.select(path)
    try:
        raw = _inputs.strict_read(path, adapter)
        value = seams.strict_json_loads(raw.decode("utf-8"))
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
            _inputs.strict_read(member, adapter)
        except (OSError, ValueError):
            pass


def _select_submission(acquired: _inputs.Sources, path: Path, *, verifying: bool) -> None:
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
            seams.request_binding_support()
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
                    _inputs.strict_read(selected, seams.request_binding_support())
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
    with _inputs.invocation() as acquired:
        snapshot = _CorpusSnapshot(corpus_root, verifying=verifying)
        acquired.snapshot = snapshot
        if any("request_binding" in case for case in snapshot.declarations):
            seams.request_binding_support()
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
                                _inputs.strict_read(path, seams.request_binding_support())
                            except (OSError, ValueError):
                                pass
        if sut_results_path is not None:
            _select_submission(acquired, sut_results_path, verifying=verifying)
        with acquired.judge():
            yield snapshot


def _other_linked_definition(raw: bytes, digest: str, linked: dict[str, str]) -> str | None:
    """Recognize another possible definition without following any of its references."""
    try:
        value = seams.strict_json_loads(raw.decode("utf-8"))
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
            return path.relative_to(seams.ROOT).as_posix()
        except ValueError:
            return path.as_posix()

    failures: dict[str, list[str]] = {}
    inspection_failures: set[str] = set()
    system_parents: set[Path] = set()
    # Only acquisition has stable, recorded lstat results. A raw caller
    # must still observe the filesystem, and a judge must replay its inputs.
    acquired = _inputs.ACTIVE.get()
    remember = acquired is not None and not acquired.judging
    clean_parents: set[Path] = set()
    # macOS exposes shared system directories through these root aliases,
    # including when only an external artifact lives there. They do not
    # choose a case-specific source. Keep the exact OS target requirement.
    if sys.platform == "darwin":
        for name in ("tmp", "var"):
            alias = Path("/") / name
            try:
                if (stat.S_ISLNK(_inputs.info(alias, follow=False).st_mode)
                        and _inputs.resolve(alias) == Path("/private") / name):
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
                    _inputs.resolve(path).relative_to(seams.ROOT)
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
        # A cached directory covers its entire ordinary parent chain, never
        # the leaf. Retain the lexical spelling (including "..") as the key.
        ordinary = remember
        inspected = []
        for component in chain((path,), path.parents):
            if component != path and component in clean_parents:
                break
            try:
                mode = _inputs.info(component, follow=False).st_mode
                if not stat.S_ISLNK(mode):
                    if component != path and ordinary:
                        if stat.S_ISDIR(mode):
                            inspected.append(component)
                        else:
                            ordinary = False
                    continue
                ordinary = False
                # Resolve the parent only: ordinary ../ may occur in a path, but
                # resolving this component would erase the link being checked.
                physical_name = _inputs.resolve(component.parent) / component.name
                if component != path and physical_name in system_parents:
                    continue
                message = (
                    f"case artifact uses a symbolic link for case {case_id!r}: "
                    f"{selection.field}: {label(path)} (link: {label(component)}); "
                    "select the intended regular file directly or replace the link, then rebuild the corpus index"
                )
            except (OSError, RuntimeError, ValueError) as exc:
                ordinary = False
                inspection_failures.add(
                    f"case artifact path could not be inspected for case {case_id!r}: "
                    f"{label(path)} ({type(exc).__name__})")
                # Acquisition failures retain the existing per-case run
                # diagnostics. They are not evidence of a forbidden selector.
                continue
            failures.setdefault(case_id, []).append(message)
            break
        if ordinary:
            clean_parents.update(inspected)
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
                raw = _inputs.read(path)
                digest = sha256_bytes(raw)
                conflict = _other_linked_definition(raw, digest, linked)
                if conflict is not None:
                    failures.add(
                        f"ambiguous linked case {conflict!r}: another definition in the "
                        f"corpus manifest at {display_path(path)}"
                    )
            else:
                digest = seams.sha256_file(path)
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


def case_file_name(name: Any) -> bool:
    """A missing file has a name to reserve. A directory cannot name the selected file."""
    return (usable_path_text(name) and os.path.basename(name) not in ("", ".", "..")
            and not _inputs.is_dir(seams.ROOT / name))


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

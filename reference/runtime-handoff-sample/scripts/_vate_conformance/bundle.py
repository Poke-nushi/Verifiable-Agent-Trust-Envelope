"""Saved report contracts, independent bundle verification and implementation reports."""

from __future__ import annotations

import argparse
import copy
import os
from pathlib import Path
from typing import Any, NamedTuple

from . import vate_inputs as _inputs
from .json_codec import (
    SHA256_HEX_RE, digest_descriptor, digest_descriptors_match, json_semantic_equal,
    json_value_equal, sha256_value, try_parse_time,
)
from .contracts import PROFILE, is_string_enum
from .receipt_rules import actual_reason_codes, actual_should_execute, primary_reason_code
from .artifact_access import (
    BUNDLE_VERIFICATION_VERSION, CONFORMANCE_REPORT_VERSION, CORPUS_INDEX_FILENAME,
    CORPUS_INDEX_VERSION, IMPLEMENTATION_REPORT_VERSION, _CaseReview, _SourceFailure,
    _observe_case_reads, display_path, iso_now, read_json,
)
from .sut_artifacts import (
    SUT_ARTIFACT_MODES, SUT_ARTIFACT_MODE_CORPUS, SUT_ARTIFACT_MODE_GENERATED, SUT_RESULTS_VERSION,
    effective_artifact_mode, effective_sut_artifact_mode_counts, normalize_sut_results,
    non_empty_string_failure, string_array_contract_failures, sut_result_envelope_failures,
)
from .evidence_checks import _FixtureBasis, evaluate_al2_context_checks
from .corpus import (
    _CorpusSnapshot, case_index_entry, category_counts, fixture_check_name, prepared_inputs,
)
from .binding import (
    UNREQUESTED_BINDING, _binding_with_read_failures, binding_review_details,
    changed_manifest_inputs, check_selected_binding_receipts, recompute_submitted_binding,
    request_binding_coverage, request_binding_satisfied,
)

# The facade supplies a view restricted to this layer before module execution.
seams: Any

__all__ = (
    "verify_report_bundle", "add_bundle_check", "add_generated_artifact_bundle_checks",
    "sut_result_report_projection_failures", "non_empty_string_failure",
    "non_negative_integer_failure", "digest_contract_failures", "string_array_contract_failures",
    "artifact_mode_counts_contract_failures", "request_binding_report_contract_failures",
    "conformance_case_contract_failures", "conformance_case_consistency_failures",
    "conformance_cases_consistency_failures", "implementation_case_contract_failures",
    "report_corpus_contract_failures", "conformance_report_contract_failures",
    "implementation_report_contract_failures", "case_collection_failures",
    "conformance_summary_failures", "conformance_case_expectation_failures", "summary_status",
    "conformance_report_status", "implementation_case_result", "implementation_case_results_match",
    "bundle_object", "read_bundle_json", "text_field", "sut_implementation_metadata",
    "implementation_metadata", "add_optional_integrity_metadata", "make_implementation_report",
    "bundle_verification_contract_failures",
)


def verify_report_bundle(
    corpus_root: Path, conformance_report_path: Path, implementation_report_path: Path,
    sut_results_path: Path | None,
) -> dict[str, Any]:
    with prepared_inputs(corpus_root, sut_results_path, verifying=True,
                         reports=(conformance_report_path, implementation_report_path)) as snapshot:
        report = _verify_report_bundle(snapshot, conformance_report_path,
                                      implementation_report_path, sut_results_path)
        acquired = _inputs.ACTIVE.get()
        acquired.incomplete |= bool(snapshot.invalid or snapshot.load_failures
                                    or snapshot.manifest_failures or snapshot.input_failures())
        acquired.incomplete |= any(not check["pass"] and check["name"].endswith((".read", ".json"))
                                   for check in report["checks"])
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
        errors = seams.generated_sut_artifact_failures(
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
        if not json_semantic_equal(actual_projection, expected_projection):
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
            if not json_semantic_equal(value.get(expected_field), value.get(actual_field)):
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


def _case_mode_presence_failures(
    case: Any, label: str, report: dict[str, Any], marker: str,
) -> list[str]:
    if not isinstance(case, dict) or ("artifact_mode" in case) == (marker in report):
        return []
    requirement = "required with" if marker in report else "not allowed without"
    return [f"{label}.artifact_mode: {requirement} {marker}"]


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
            label = f"cases[{index}]"
            failures.extend(_case_mode_presence_failures(case, label, report, "sut_results"))
            failures.extend(conformance_case_contract_failures(case, label))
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


_PUBLICATION_IMMUTABILITY = ("content_addressed", "release_asset", "git_commit", "versioned_url", "mutable_url")
_PROOF_FORMATS = ("detached_jws", "signed_git_tag", "sigstore_bundle", "other")
_PROOF_TARGETS = ("implementation_report", "conformance_report", "sut_results", "release_bundle")


def _integrity_metadata_failures(report: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    if "publication" in report:
        publication = report["publication"]
        if not isinstance(publication, dict):
            failures.append("publication: expected object")
        else:
            for field in ("uri", "controlled_origin"):
                if field in publication:
                    failures.extend(non_empty_string_failure(publication[field], f"publication.{field}"))
            if "published_at" in publication and try_parse_time(publication["published_at"]) is None:
                failures.append("publication.published_at: expected supported RFC3339 timestamp")
            if "immutability" in publication and publication["immutability"] not in _PUBLICATION_IMMUTABILITY:
                failures.append(f"publication.immutability: expected one of {_PUBLICATION_IMMUTABILITY}")

    proofs = report.get("proofs", [])
    if not isinstance(proofs, list):
        return failures + ["proofs: expected array"]
    for index, proof in enumerate(proofs):
        label = f"proofs[{index}]"
        if not isinstance(proof, dict):
            failures.append(f"{label}: expected object")
            continue
        if proof.get("format") not in _PROOF_FORMATS:
            failures.append(f"{label}.format: expected one of {_PROOF_FORMATS}")
        failures.extend(non_empty_string_failure(proof.get("uri"), f"{label}.uri"))
        if "key_ref" in proof:
            failures.extend(non_empty_string_failure(proof["key_ref"], f"{label}.key_ref"))
        if "covered_artifact" in proof and proof["covered_artifact"] not in _PROOF_TARGETS:
            failures.append(f"{label}.covered_artifact: expected one of {_PROOF_TARGETS}")
        if "payload_digest" in proof:
            failures.extend(digest_contract_failures(proof["payload_digest"], f"{label}.payload_digest"))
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
    failures.extend(_integrity_metadata_failures(report))
    case_results = report.get("case_results")
    if not isinstance(case_results, list):
        failures.append("case_results: expected array")
    else:
        for index, case in enumerate(case_results):
            label = f"case_results[{index}]"
            failures.extend(_case_mode_presence_failures(case, label, report, "artifact_mode_counts"))
            failures.extend(implementation_case_contract_failures(case, label))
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
            if not json_semantic_equal(case.get(field), expected.get(field)):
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
    return json_semantic_equal(implementation_cases, expected)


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


_Checks = list[dict[str, Any]]


class _Documents(NamedTuple):
    # Preserve the raw JSON values for digests even when shape checks fail.
    conformance: Any
    implementation: Any
    submission: Any


class Claimed(NamedTuple):
    """Object views of the supplied documents, never updated with derived values."""

    raw: _Documents
    conformance: dict[str, Any]
    implementation: dict[str, Any]
    submission: dict[str, Any] | None
    submission_path: Path | None


class Recomputed(NamedTuple):
    """Fixture facts and submission analysis, independent of saved verdicts.

    Keep the stage outputs fixed. Mutable acquisition state lives in the
    invocation's snapshot, including failures shared across binding reviews.
    """

    case_ids: list[str]
    bases: dict[str, _FixtureBasis]
    normalized: dict[str, Any] | None
    expectations: dict[str, dict[str, Any]]
    binding_cases: dict[str, dict[str, Any]]
    partial: set[str]
    partial_requirements: dict[str, dict[str, Any]]
    reference_run: bool
    binding_read_errors: tuple[str, ...]


def _has_comparison_fields(report: Any, marker: str, cases_key: str) -> bool:
    """Even malformed or incomplete comparison fields require the submission."""
    if not isinstance(report, dict):
        return False
    cases = report.get(cases_key)
    return marker in report or (
        isinstance(cases, list)
        and any(isinstance(case, dict) and "artifact_mode" in case for case in cases)
    )


def _verify_report_bundle(
    snapshot: _CorpusSnapshot,
    conformance_report_path: Path,
    implementation_report_path: Path,
    sut_results_path: Path | None,
) -> dict[str, Any]:
    # Check order is part of the serialized report. Read all three inputs
    # before validating cases, but defer shape diagnostics until after them.
    checks: _Checks = []
    raw = _read_documents(checks, conformance_report_path, implementation_report_path, sut_results_path)
    reference_run = (
        sut_results_path is None
        and not _has_comparison_fields(raw.conformance, "sut_results", "cases")
        and not _has_comparison_fields(raw.implementation, "artifact_mode_counts", "case_results")
    )
    case_ids, bases = _check_corpus_inputs(checks, snapshot, comparing=not reference_run)
    claimed = _project_claims(checks, raw, sut_results_path)
    recomputed = _recompute_expectations(checks, snapshot, claimed, case_ids, bases, reference_run=reference_run)
    _check_envelopes(checks, claimed)
    _check_corpus_index(checks, snapshot, recomputed)
    _check_conformance_cases(checks, claimed, recomputed)
    _check_report_manifests(checks, snapshot, claimed, recomputed)
    _check_implementation_projection(checks, claimed, recomputed)
    _check_submission(checks, snapshot, claimed, recomputed)
    _check_bindings(checks, snapshot, claimed, recomputed)
    return _bundle_report(checks, snapshot, claimed, conformance_report_path, implementation_report_path)


def _read_documents(
    checks: _Checks, conformance_report_path: Path, implementation_report_path: Path,
    sut_results_path: Path | None,
) -> _Documents:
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
    return _Documents(raw_conformance_report, raw_implementation_report, raw_sut_results)


def _check_corpus_inputs(
    checks: _Checks, snapshot: _CorpusSnapshot, *, comparing: bool,
) -> tuple[list[str], dict[str, _FixtureBasis]]:
    cases_dir = snapshot.root / "cases"
    case_records, case_load_failures = snapshot.records, snapshot.load_failures
    bases = seams.prepare_fixture_bases(snapshot, comparing=comparing)
    canonical_case_ids = [case.get("case_id") for _, case in case_records]
    canonical_case_ids = [
        case_id for case_id in canonical_case_ids if isinstance(case_id, str)
    ]
    add_bundle_check(
        checks,
        "corpus.cases.directory",
        _inputs.is_dir(cases_dir),
        expected="readable cases directory",
        actual=(display_path(cases_dir) if _inputs.is_dir(cases_dir) else "missing"),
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
    return canonical_case_ids, bases


def _project_claims(checks: _Checks, raw: _Documents, sut_results_path: Path | None) -> Claimed:
    conformance_report = bundle_object(raw.conformance, checks, "conformance_report") or {}
    implementation_report = bundle_object(raw.implementation, checks, "implementation_report") or {}
    sut_results = (
        bundle_object(raw.submission, checks, "sut_results")
        if sut_results_path
        else None
    )
    return Claimed(raw, conformance_report, implementation_report, sut_results, sut_results_path)


def _recompute_expectations(
    checks: _Checks, snapshot: _CorpusSnapshot, claimed: Claimed,
    canonical_case_ids: list[str], bases: dict[str, _FixtureBasis],
    *, reference_run: bool,
) -> Recomputed:
    case_records, invalid, reviews = snapshot.records, snapshot.invalid, snapshot.bindings
    sut_results, sut_results_path = claimed.submission, claimed.submission_path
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
                    for row in seams.case_expectations(case_records, snapshot=snapshot)}
    # A damaged case can still identify a purchase. Keep general input
    # errors with the case, even when the purchase uses a different receipt.
    binding_cases = {key: review.case for key, review in reviews.items()}
    partial = binding_cases.keys() - expectations.keys()
    partial_requirements = {}
    if not reference_run:
        for key in sorted(partial):
            case = binding_cases[key]
            selection = {k: case[k] for k in ("artifacts", "sut_inputs") if k in case}
            errors: list[str] = []
            partial_requirements[key] = seams.required_sut_artifacts(selection, errors=errors, review=reviews[key])
            if errors:
                invalid.setdefault(fixture_check_name(case), []).extend(errors)
    for name, failures in invalid.items():
        add_bundle_check(checks, name, False, expected="fixture satisfies its expectations", actual=failures)
    return Recomputed(
        case_ids=canonical_case_ids, bases=bases, normalized=normalized_sut_results,
        expectations=expectations, binding_cases=binding_cases, partial=partial,
        partial_requirements=partial_requirements, reference_run=reference_run,
        binding_read_errors=tuple(binding_read_errors),
    )


def _check_envelopes(checks: _Checks, claimed: Claimed) -> None:
    conformance_report, implementation_report = claimed.conformance, claimed.implementation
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


def _check_corpus_index(checks: _Checks, snapshot: _CorpusSnapshot, recomputed: Recomputed) -> None:
    corpus_root, case_records = snapshot.root, snapshot.records
    manifest, corpus_digest = snapshot.manifest, snapshot.digest
    canonical_case_ids = recomputed.case_ids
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


def _check_conformance_cases(checks: _Checks, claimed: Claimed, recomputed: Recomputed) -> None:
    conformance_report = claimed.conformance
    canonical_case_ids, expectations = recomputed.case_ids, recomputed.expectations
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


def _check_report_manifests(
    checks: _Checks, snapshot: _CorpusSnapshot, claimed: Claimed, recomputed: Recomputed,
) -> None:
    manifest, corpus_digest = snapshot.manifest, snapshot.digest
    canonical_case_ids = recomputed.case_ids
    conformance_corpus = claimed.conformance.get("corpus", {})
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

    implementation_corpus = claimed.implementation.get("corpus", {})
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
        isinstance(implementation_corpus, dict) and json_semantic_equal(implementation_corpus.get("manifest"), manifest),
        details="implementation report manifest matches the recomputed corpus manifest",
    )
    add_bundle_check(
        checks,
        "implementation_report.corpus.case_count",
        isinstance(implementation_corpus, dict)
        and json_value_equal(implementation_corpus.get("case_count"), len(canonical_case_ids)),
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


def _check_implementation_projection(checks: _Checks, claimed: Claimed, recomputed: Recomputed) -> None:
    conformance_report, implementation_report = claimed.conformance, claimed.implementation
    canonical_case_ids = recomputed.case_ids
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

    conformance_digest = digest_descriptor(claimed.raw.conformance)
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
        json_semantic_equal(implementation_report.get("summary"), conformance_report.get("summary")),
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
            json_value_equal(conformance_mode_counts, case_mode_counts),
            expected=case_mode_counts,
            actual=conformance_mode_counts,
        )
        add_bundle_check(
            checks,
            "implementation_report.artifact_mode_counts",
            json_value_equal(implementation_report.get("artifact_mode_counts"), conformance_mode_counts),
            expected=conformance_mode_counts,
            actual=implementation_report.get("artifact_mode_counts"),
        )


def _check_submission(
    checks: _Checks, snapshot: _CorpusSnapshot, claimed: Claimed, recomputed: Recomputed,
) -> None:
    conformance_report = claimed.conformance
    sut_results, sut_results_path = claimed.submission, claimed.submission_path
    if sut_results_path and sut_results is None:
        add_bundle_check(
            checks,
            "conformance_report.sut_results.digest",
            False,
            details="no submission object available to compute the digest",
        )
    elif sut_results is not None:
        structure_errors = _check_submission_identity(checks, snapshot, claimed, recomputed, sut_results)
        _check_submission_cases(checks, snapshot, claimed, recomputed, structure_errors)
    else:
        add_bundle_check(
            checks,
            "sut_results.provided",
            recomputed.reference_run,
            expected="no SUT result file is required for a reference run bundle",
            actual="not applicable" if recomputed.reference_run else "SUT result file missing",
        )
        conformance_summary = conformance_report.get("summary")
        add_bundle_check(
            checks,
            "conformance_report.summary.skipped",
            isinstance(conformance_summary, dict)
            and json_value_equal(conformance_summary.get("skipped"), 0),
            expected=0,
            actual=(
                conformance_summary.get("skipped")
                if isinstance(conformance_summary, dict)
                else None
            ),
        )


def _check_submission_identity(
    checks: _Checks, snapshot: _CorpusSnapshot, claimed: Claimed, recomputed: Recomputed,
    sut_results: dict[str, Any],
) -> list[str]:
    corpus_digest = snapshot.digest
    conformance_sut = claimed.conformance.get("sut_results")
    implementation_report = claimed.implementation
    normalized_sut_results = recomputed.normalized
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
        and json_semantic_equal(conformance_sut.get("artifact_mode"), submitted_default_mode),
        expected=submitted_default_mode,
        actual=conformance_sut.get("artifact_mode") if isinstance(conformance_sut, dict) else None,
    )
    add_bundle_check(
        checks,
        "conformance_report.sut_results.submitted_artifact_mode_counts",
        submitted_mode_counts is not None and isinstance(conformance_sut, dict)
        and json_value_equal(conformance_sut.get("artifact_mode_counts"), submitted_mode_counts),
        expected=submitted_mode_counts,
        actual=(
            conformance_sut.get("artifact_mode_counts")
            if isinstance(conformance_sut, dict)
            else None
        ),
    )
    return sut_structure_failures


def _check_submission_cases(
    checks: _Checks, snapshot: _CorpusSnapshot, claimed: Claimed, recomputed: Recomputed,
    sut_structure_failures: list[str],
) -> None:
    conformance_report = claimed.conformance
    conformance_cases = conformance_report.get("cases")
    normalized_sut_results, expectations = recomputed.normalized, recomputed.expectations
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
            claimed.submission_path,
            expectations,
            snapshot.invalid,
            recomputed.bases,
            snapshot.bindings,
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
        and json_value_equal(conformance_summary.get("skipped"), expected_skipped),
        expected=expected_skipped,
        actual=(
            conformance_summary.get("skipped")
            if isinstance(conformance_summary, dict)
            else None
        ),
    )


def _check_bindings(
    checks: _Checks, snapshot: _CorpusSnapshot, claimed: Claimed, recomputed: Recomputed,
) -> None:
    conformance_report = claimed.conformance
    conformance_cases = conformance_report.get("cases")
    binding_read_errors = list(recomputed.binding_read_errors)
    binding_cases, expectations = recomputed.binding_cases, recomputed.expectations
    partial, partial_requirements = recomputed.partial, recomputed.partial_requirements
    reference_run = recomputed.reference_run
    reviews = snapshot.bindings
    # Recompute each required binding from its own bytes. Never use a stopped
    # comparison's empty case list as the coverage of a saved report.
    binding_results = recomputed.normalized
    recorded_cases = conformance_cases if isinstance(conformance_cases, list) else []
    recorded = {row["case_id"]: row for row in recorded_cases
                if isinstance(row, dict) and isinstance(row.get("case_id"), str)}
    asserted = {key for key, row in recorded.items() if "request_binding" in row}
    # Older reports attached a null assessment to this specific input error.
    # Exempt it only when the supplied row reproduces the entire saved block.
    if binding_results is not None:
        for key in asserted.difference(binding_cases):
            row = binding_results["cases_by_id"].get(key)
            if row is None or row["duplicate"] or row["result"] is None:
                continue
            if "request_binding" in expectations[key]["case"]:
                continue
            extra = seams.evaluate_request_binding(expectations[key]["case"], sut_result=row["result"])
            if extra is not None and json_value_equal(recorded[key]["request_binding"], extra):
                asserted.remove(key)
    fresh_bindings = {}
    if binding_cases or asserted:
        changed_inputs = changed_manifest_inputs(
            conformance_report.get("corpus", {}), claimed.implementation.get("corpus", {}), snapshot.manifest,
        )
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
            fixture = seams.request_binding_support().FixtureInputs(read=review.read_fixture)
            if reference_run:
                review.select_reference()
                current = seams.evaluate_request_binding(case, fixture_errors=fixture_errors, fixture=fixture, review=review)
                # A rejected case can still identify a purchase. Its members
                # may first become known during this independent assessment.
                review.members.update(fixture.members)
            else:
                requirements = (partial_requirements[case_id] if case_id in partial
                                else expectations[case_id]["required_artifacts"])
                current = recompute_submitted_binding(
                    case, binding_results, claimed.submission_path, requirements,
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
            for _, case in snapshot.records
        ] + [
            {"request_binding_required": True, "request_binding": fresh_bindings[key]} for key in partial
        ])
        add_bundle_check(checks, "request_binding.coverage_summary",
                         json_value_equal(conformance_report.get("request_binding_coverage"), fresh_coverage),
                         expected=fresh_coverage, actual=conformance_report.get("request_binding_coverage"))


def _bundle_report(
    checks: _Checks, snapshot: _CorpusSnapshot, claimed: Claimed,
    conformance_report_path: Path, implementation_report_path: Path,
) -> dict[str, Any]:
    sut_results, sut_results_path = claimed.submission, claimed.submission_path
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
                "root": display_path(snapshot.root),
                "digest": snapshot.digest,
                "artifact_count": len(snapshot.manifest),
            },
            "conformance_report": {
                "path": display_path(conformance_report_path),
                "digest": digest_descriptor(claimed.raw.conformance),
                "digest_basis": "json-sorted-no-whitespace",
            },
            "implementation_report": {
                "path": display_path(implementation_report_path),
                "digest": digest_descriptor(claimed.raw.implementation),
                "digest_basis": "json-sorted-no-whitespace",
            },
        },
        "checks": checks,
    }
    if sut_results_path and isinstance(sut_results, dict):
        report["artifacts"]["sut_results"] = {
            "path": display_path(sut_results_path, preserve_leaf=True),
            "digest": digest_descriptor(claimed.raw.submission),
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


def _validate_nonblank_args(args: argparse.Namespace, *, cli: bool) -> None:
    # Exchanged JSON strings follow the schema's minLength. In-process
    # callers may pass text-valued PathLike objects for filenames.
    paths = {
        "corpus-root": getattr(args, "corpus_root", None),
        "report": getattr(args, "report", None),
        "out": getattr(args, "out", None),
        "sut-results": getattr(args, "sut_results", None),
        "conformance-report": getattr(args, "conformance_report", None),
        "implementation-report": getattr(args, "implementation_report", None),
    }
    fields = {
        **paths,
        "implementation-report-uri": getattr(args, "implementation_report_uri", None),
        "conformance-report-uri": getattr(args, "conformance_report_uri", None),
        "publication-controlled-origin": getattr(args, "publication_controlled_origin", None),
        "publication-published-at": getattr(args, "publication_published_at", None),
        "proof-uri": getattr(args, "proof_uri", None),
        "proof-key-ref": getattr(args, "proof_key_ref", None),
        "implementation-name": getattr(args, "implementation_name", None),
        "implementation-type": getattr(args, "implementation_type", None),
        "implementation-version": getattr(args, "implementation_version", None),
        "implementation-language": getattr(args, "implementation_language", None),
        "implementation-repo": getattr(args, "implementation_repo", None),
        "implementation-commit": getattr(args, "implementation_commit", None),
        "environment": getattr(args, "environment", None),
    }
    for field, value in fields.items():
        if not cli and field in paths and isinstance(value, os.PathLike):
            try:
                value = os.fspath(value)
            except TypeError as exc:
                raise ValueError(f"--{field} must be a non-blank string") from exc
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise ValueError(f"--{field} must be a non-blank string")
    for field, value, choices in (
        ("publication-immutability", getattr(args, "publication_immutability", None), _PUBLICATION_IMMUTABILITY),
        ("proof-format", getattr(args, "proof_format", None), _PROOF_FORMATS),
        ("proof-covered-artifact", getattr(args, "proof_covered_artifact", None), _PROOF_TARGETS),
    ):
        if value is not None and (not isinstance(value, str) or value not in choices):
            raise ValueError(f"--{field} must be one of {choices}")
    published_at = fields["publication-published-at"]
    if published_at is not None and try_parse_time(published_at) is None:
        raise ValueError("--publication-published-at must be a valid date-time")


def implementation_metadata(args: argparse.Namespace, conformance_report: dict[str, Any]) -> dict[str, Any]:
    _validate_nonblank_args(args, cli=False)
    sut_results = conformance_report.get("sut_results")
    if isinstance(sut_results, dict) and isinstance(sut_results.get("implementation"), dict):
        return sut_implementation_metadata(sut_results["implementation"])

    implementation = {
        "name": getattr(args, "implementation_name", None) or "Unknown VATE verifier",
        "type": getattr(args, "implementation_type", None) or "external-verifier",
        "version": getattr(args, "implementation_version", None) or "unknown",
        "language": getattr(args, "implementation_language", None) or "unknown",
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
    implementation = implementation_metadata(args, conformance_report)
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
        "implementation": implementation,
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
    expected_summary = {'total': len(checks), 'passed': len(checks) - failed, 'failed': failed}
    if not json_semantic_equal(summary, expected_summary) or value.get('status') != ('fail' if failed else 'pass'):
        return ['inconsistent verification report']
    return []

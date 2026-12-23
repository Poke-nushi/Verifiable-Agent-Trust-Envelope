"""Reference runs and comparisons against a supplied implementation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .json_codec import JsonDepthError, digest_descriptor, digest_descriptors_match
from .contracts import PROFILE, reason_code_order_failures
from .receipt_rules import actual_reason_codes
from .artifact_access import (
    CONFORMANCE_REPORT_VERSION, _CaseReview, _RUN_READ_ERRORS, _SourceFailure, display_path,
    iso_now, read_json,
)
from .sut_artifacts import (
    SUT_ARTIFACT_MODE_GENERATED, SUT_RESULTS_VERSION, effective_sut_artifact_mode_counts,
    _request_binding_ref_failures, _sut_corpus_profile_failures, _sut_row_fields,
    normalize_sut_results, sut_result_artifact_failures, sut_result_envelope_failures,
)
from .corpus import _CorpusSnapshot, fixture_check_name, loaded_pairing_failures, prepared_inputs
from .binding import (
    _finish_reference_case, check_selected_binding_receipts, fixture_read_diagnostic,
    recompute_submitted_binding, request_binding_coverage,
)
from .fixtures import fixture_diagnostics

# The facade supplies a view restricted to this layer before module execution.
seams: Any

__all__ = (
    "run_corpus", "compare_sut_results",
)


def run_corpus(corpus_root: Path) -> dict[str, Any]:
    with prepared_inputs(corpus_root) as snapshot:
        return _run_corpus(snapshot)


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
                cases.append(seams.evaluate_loaded_case(case, review=review))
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
    bases = seams.prepare_fixture_bases(snapshot, comparing=True)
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
    expectations = seams.case_expectations(records, snapshot=snapshot)
    if invalid:
        return stopped_comparison([])

    if sut_results.get("version") != SUT_RESULTS_VERSION:
        fatal_errors.append(f"sut_results.version: expected {SUT_RESULTS_VERSION} actual {sut_results.get('version')}")
    if sut_results.get("profile") != PROFILE:
        fatal_errors.append(f"sut_results.profile: expected {PROFILE} actual {sut_results.get('profile')}")

    sut_corpus = sut_results.get("corpus")
    fatal_errors.extend(_sut_corpus_profile_failures(sut_corpus))
    if not isinstance(sut_corpus, dict) or not digest_descriptors_match(sut_corpus.get("digest"), digest):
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
    # During scoring, report malformed row fields on their own cases.
    metadata_errors = sut_result_envelope_failures(sut_results, include_rows=bool(invalid or fatal_errors))
    if invalid or fatal_errors:
        return stopped_comparison(list(dict.fromkeys(fatal_errors + metadata_errors)))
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

            named_checks, row_errors = _sut_row_fields(result)
            failures.extend(row_errors)
            check_results: dict[str, dict[str, Any]] = {}
            for check_index, check in named_checks:
                check_name = check["name"]
                if check_name in check_results:
                    failures.append(f"checks[{check_index}].name: duplicate check name {check_name}")
                    continue
                check_results[check_name] = check
            for check in expected["expected_checks"]:
                actual_check = check_results.get(check["name"])
                if actual_check is None:
                    failures.append(f"check {check['name']}: missing")
                    continue
                if actual_check.get("pass") is False:
                    failures.append(f"check {check['name']}: expected pass")
            failures.extend(sut_result_artifact_failures(result, expected["required_artifacts"]))
            if artifact_mode == SUT_ARTIFACT_MODE_GENERATED:
                failures.extend(seams.generated_sut_artifact_failures(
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
            binding_result = seams.evaluate_request_binding(expected["case"], sut_result=result)
        if read_errors:
            return stopped_comparison([f"sut_results.{expected['case_id']}.{error}" for error in read_errors])
        binding_failures = binding_result["failures"] if binding_result is not None else []
        # A binding assessment can stop at an earlier input error. Check the
        # reference even then, unless the assessment already reported it.
        if result is not None and not (review and review.manifest_error in binding_failures):
            failures.extend(_request_binding_ref_failures(result))
        if binding_failures:
            # Preserve the full assessment, but list a shared input error once per case.
            reported = set(failures)
            failures.extend("request_binding: " + error for error in binding_failures if error not in reported)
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

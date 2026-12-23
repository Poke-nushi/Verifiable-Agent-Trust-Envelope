"""Fixture prerequisites, expectations, reference evaluation and corpus indexing."""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Any

from . import vate_inputs as _inputs
from .contracts import PROFILE, reason_code_order_failures
from .receipt_rules import (
    actual_decision, actual_reason_codes, actual_should_execute, admission_expectation_failures,
    evaluate_evidence_vocabulary_checks, expected_outcome, expected_should_execute,
    observed_outcome, post_execution_policy_violation_token_failures, primary_reason_code,
    receipt_projection_failures,
)
from .artifact_access import (
    CORPUS_INDEX_FILENAME, CORPUS_INDEX_VERSION, _CaseReview, _SourceFailure, _observe_case_reads,
    _record_run_read_failure, case_artifacts, display_path, load_artifact, read_json,
)
from .evidence_checks import (
    _FixtureBasis, _admission_reason_order_failures, _observe_linkage, directly_dereferenced_artifact_failures,
    evaluate_al2_context_checks, evaluate_attenuation_checks, evaluate_integrity_checks,
    evaluate_jose_checks, evaluate_policy_snapshot_checks, evaluate_trust_checks,
    named_check_failures,
)
from .corpus import (
    _CorpusSnapshot, case_index_entry, category_counts, fixture_check_name,
    load_corpus_case_records, loaded_pairing_failures, prepared_inputs, sut_input_contract_failures,
)
from .binding import binding_comparison_failures, fixture_read_diagnostic

# The facade supplies a view restricted to this layer before module execution.
seams: Any

__all__ = (
    "make_corpus_index", "prepare_fixture_bases", "fixture_diagnostics", "evaluate_case",
    "load_fixture_inputs", "evaluate_loaded_case", "load_case_expectations", "case_expectations",
)


def make_corpus_index(corpus_root: Path) -> dict[str, Any]:
    with prepared_inputs(corpus_root) as snapshot:
        return _make_corpus_index(snapshot)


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
            basis, errors = seams.load_fixture_inputs(case, review=review)
            if case["category"] == "linkage":
                errors = seams._evaluate_fixture(basis, errors, review=review)["failures"]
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
    if not _inputs.is_dir(cases_dir):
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
    seams.prepare_fixture_bases(snapshot)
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


def evaluate_case(case_path: Path) -> dict[str, Any]:
    return seams.evaluate_loaded_case(read_json(case_path))


def load_fixture_inputs(
    case: dict[str, Any], *, review: _CaseReview | None = None,
) -> tuple[_FixtureBasis, list[str]]:
    """Read each declared receipt and keep the diagnostic from that same read."""
    failures: list[str] = []

    def read_receipt(role: str) -> dict[str, Any] | None:
        if role not in case_artifacts(case):
            return None
        receipt, _, failure = review.read_source(role) if review else seams._read_case_source(case, role)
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
        seams.required_sut_artifacts(case, errors=failures, review=review)
    failures.extend(post_execution_policy_violation_token_failures(post))
    return _FixtureBasis(case, admission, post), failures


def evaluate_loaded_case(case: dict[str, Any], *, review: _CaseReview | None = None) -> dict[str, Any]:
    with _observe_case_reads(review):
        return seams._evaluate_fixture(*seams.load_fixture_inputs(case, review=review), review=review)


def _evaluate_fixture(
    basis: _FixtureBasis, failures: list[str], *, review: _CaseReview | None = None,
) -> dict[str, Any]:
    case = basis.case
    admission, post_execution = basis.admission, basis.post
    # Every declared request supplies evidence vocabulary to this check.
    # A read failure must not look like a case without a request.
    admission_request = None
    if "admission_request" in case_artifacts(case):
        admission_request, error = seams.read_case_artifact(case, "admission_request")
        if error:
            failures.append(f"admission_request: {error}")
    a2a_metadata = load_artifact(case, "a2a_metadata")

    expected_codes = [str(code) for code in case["expected"]["reason_codes"]]
    actual_codes, linkage_failures = _observe_linkage(basis, warn=True)
    if case["category"] == "linkage":
        if admission is not None:
            failures.extend(_admission_reason_order_failures(admission, "admission_receipt"))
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
    failures.extend(seams.evaluate_artifact_reference_checks(case, admission_request, admission, post_execution, a2a_metadata))
    failures.extend(evaluate_attenuation_checks(case, admission))
    failures.extend(evaluate_evidence_vocabulary_checks(admission_request, admission))
    failures.extend(evaluate_al2_context_checks(case))
    failures.extend(sut_input_contract_failures(case))
    binding_read_failures: list[_SourceFailure] = []
    binding_result = seams.evaluate_request_binding(case, fixture_errors=binding_read_failures, review=review)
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


def load_case_expectations(corpus_root: Path) -> list[dict[str, Any]]:
    case_records, _ = load_corpus_case_records(corpus_root)
    return seams.case_expectations(case_records)


def case_expectations(
    case_records: list[tuple[Path, dict[str, Any]]], *, snapshot: _CorpusSnapshot | None = None,
) -> list[dict[str, Any]]:
    expectations: list[dict[str, Any]] = []
    for _, case in case_records:
        expected_reason_codes = [str(code) for code in case["expected"]["reason_codes"]]
        errors: list[str] = []
        review = snapshot.review_for(case) if snapshot else None
        requirements = seams.required_sut_artifacts(case, errors=errors, review=review)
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

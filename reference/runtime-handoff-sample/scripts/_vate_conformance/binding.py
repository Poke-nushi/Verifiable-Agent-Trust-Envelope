"""Purchase binding checks, independent recomputation and coverage."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import vate_inputs as _inputs
from .json_codec import SHA256_HEX_RE, digest_descriptor, digest_descriptors_match
from .receipt_rules import admission_receipt_semantic_projection
from .artifact_access import (
    _CaseReview, _SourceFailure, _record_run_read_failure, binding_io_reason, record_read_error,
    resolve_artifact_path,
)
from .sut_artifacts import (
    SUT_ARTIFACT_MODE_CORPUS, SUT_ARTIFACT_MODE_GENERATED, resolve_sut_generated_artifact_path,
    sut_artifact_ref_failures, sut_receipt_ref_failures, sut_result_artifact_failures,
)
from .corpus import fixture_check_name

# The facade supplies a view restricted to this layer before module execution.
seams: Any

__all__ = (
    "UNREQUESTED_BINDING", "binding_comparison_failures", "submitted_binding_manifest",
    "selected_binding_failures", "check_selected_binding_receipts", "binding_file_failure",
    "binding_fixture_read_failure", "fixture_read_diagnostic", "evaluate_request_binding",
    "request_binding_satisfied", "request_binding_coverage", "recompute_submitted_binding",
    "changed_manifest_inputs", "binding_review_details",
)


UNREQUESTED_BINDING = "request_binding_artifacts: case does not require binding"


def binding_comparison_failures(
    case: dict[str, Any], admission: dict[str, Any], *, review: _CaseReview | None = None,
) -> list[str]:
    """Check shared case obligations before inspecting any submission."""
    adapter = seams.request_binding_support()
    if case["request_binding"]["required_contract"] != adapter.binding.CONTRACT:
        return ["request_binding: UNSUPPORTED_BINDING_PROFILE"]
    try:
        role = "admission_request"
        path = resolve_artifact_path(case, role)
        read = review.read_fixture if review else lambda path: _inputs.strict_read(path, adapter)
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
    adapter = seams.request_binding_support()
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
        read = review.read_fixture if review else lambda path: _inputs.strict_read(path, adapter)
        request = read(path)
        if use_fixture:
            role = "admission_receipt"
            path = resolve_artifact_path(case, role)
            receipt = read(path)
            admission = binding.decode(receipt)
            adapter.validate_receipt_references(admission)
        else:
            admission, _, failure = (review.read_source("admission_receipt") if review
                                     else seams._read_case_source(case, "admission_receipt"))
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


def binding_fixture_read_failure(exc: OSError, role: str, manifest: Path | None = None) -> _SourceFailure:
    """Use the selected corpus role even if the OS supplied no filename."""
    if role == "request_binding_manifest" and manifest is not None and isinstance(exc.filename, str):
        path = Path(exc.filename)
        if path != manifest and path.parent == manifest.parent:
            role += f" member {path.name}"
    adapter = seams.request_binding_support()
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
        adapter = seams.request_binding_support()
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
        adapter = seams.request_binding_support()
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
    current = seams.evaluate_request_binding(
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

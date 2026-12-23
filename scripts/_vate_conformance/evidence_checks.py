"""Case evidence checks and linkage comparisons for fixtures and submitted pairs."""

from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from .json_codec import (
    b64url_decode_text, b64url_encode_bytes, canonical_bytes, digest_descriptor,
    digest_descriptors_match, get_path, has_path, json_semantic_equal, semantic_projection_failures,
    sha256_bytes, sha256_value, try_parse_time,
)
from .contracts import (
    CANONICAL_EVIDENCE_TYPES, PROFILE, VATE_A2A_EXTENSION_URI, is_string_enum, reason_code_order_failures,
)
from .receipt_rules import (
    LINKAGE_PATHS, actual_decision, actual_reason_codes, actual_should_execute,
    admission_decision_error, admission_executable_for_post_execution, admission_execution_blocker,
    admission_expectation_failures, admission_receipt_semantic_projection,
    admission_window_observation, append_unique, attenuation_failure_reason,
    attenuation_validation_failures, expected_linkage_violation, generated_link_relation_failures,
    linkage_check_contract_failures, linkage_constraint_input_error, linkage_hash_paths,
    linkage_paths, linkage_relation, observed_outcome, post_execution_linkage_failures,
    post_execution_policy_violation_token_failures, post_execution_receipt_semantic_projection,
    post_execution_side_effect_failures, receipt_projection_failures,
)
from .artifact_access import _CaseReview, case_artifacts, load_artifact, usable_path_text
from .sut_artifacts import (
    GENERATED_ARTIFACT_NAMES, context_evidence_type, generated_admission_needs_binding_reader,
    generated_receipt_names,
)

# The facade supplies a view restricted to this layer before module execution.
seams: Any

__all__ = (
    "STATUS_CONTEXT_VERSION", "JOSE_NAMED_CHECKS", "checked_linkage_kind",
    "explicit_digest_mismatch", "observe_linkage", "actual_linkage_reason_codes",
    "linkage_check_violation", "bool_for_named_check", "directly_dereferenced_artifact_failures",
    "evaluate_expected_check", "named_check_failures", "evaluate_integrity_checks",
    "evaluate_trust_checks", "evaluate_trust_check", "evaluate_jose_checks",
    "jose_fixture_digest_text", "jose_byte_observations", "evaluate_jose_check",
    "evaluate_linkage_checks", "evaluate_policy_snapshot_checks",
    "evaluate_artifact_reference_checks", "evaluate_attenuation_checks",
    "evaluate_al2_context_checks", "evaluate_runtime_context_results", "context_digest_matches",
    "evaluate_context_record_binding", "status_context_shape_failures",
    "evaluate_context_status_check", "evaluate_context_freshness_check",
    "evaluate_context_binding_check", "evaluate_context_replay_check",
    "generated_sut_artifact_failures",
)


STATUS_CONTEXT_VERSION = "vate-status-context-2026-09"
JOSE_NAMED_CHECKS = ("jose.protected_header", "jose.detached_payload_digest", "jose.signing_input")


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
            selected, error = seams.read_case_artifact(case, ref)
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
        source, error = seams.read_case_artifact(case, check["artifact"])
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
            kind, problem = seams.checked_linkage_kind(case, check, admission, post)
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
            artifact, artifact_failure = seams.read_case_artifact(case, artifact_name)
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
        artifact, artifact_failure = seams.read_case_artifact(case, artifact_name)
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
        bundle, artifact_failure = seams.read_case_artifact(case, bundle_name)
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
            artifact, artifact_failure = seams.read_case_artifact(case, artifact_name)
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
        results["jose.signing_input"] = signing_digest == sha256_bytes(signing_input)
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
        artifact, artifact_failure = seams.read_case_artifact(case, artifact_name)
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
    artifacts_by_name = {
        "admission_request": admission_request,
        "admission_receipt": admission,
        "post_execution_receipt": post_execution,
        "a2a_metadata": a2a_metadata,
    }
    for check in case.get("artifact_reference_checks", []):
        artifact_name = check["artifact"]
        artifact, artifact_failure = seams.read_case_artifact(case, artifact_name)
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
            source = artifacts_by_name.get(source_name)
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
        artifact, artifact_failure = seams.read_case_artifact(case, artifact_name)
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
        artifact, artifact_failure = seams.read_case_artifact(case, artifact_name)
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


def _is_fresh(observed: datetime, source_time: datetime, max_age_seconds: int) -> bool:
    delta = observed - source_time
    age_us = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
    return 0 <= age_us <= max_age_seconds * 1_000_000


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
            fresh = _is_fresh(observed, source_time, max_age)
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
            authority, error = seams.read_case_artifact(case, basis["artifact"])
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

    # Only legacy cases derive the submitted evidence references from context.
    if "sut_inputs" not in case:
        submitted_type = context_evidence_type(context, kind)
        if submitted_type != evidence_type:
            failures.append(
                f"{label}: {kind} requires {evidence_type} but context selects {submitted_type} for submission"
            )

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
    fresh = _is_fresh(checked_at, source_issued_at, max_age_seconds)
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


def _admission_reason_order_failures(receipt: dict[str, Any], label: str) -> list[str]:
    """Leave malformed decisions to the receipt shape checks."""
    decision = receipt.get("decision")
    if not isinstance(decision, dict):
        return []
    outcome, codes = decision.get("outcome"), decision.get("reason_codes")
    if (not is_string_enum(outcome, {"allow", "attenuate", "deny"})
            or not isinstance(codes, list) or not all(isinstance(code, str) and code for code in codes)):
        return []
    return reason_code_order_failures(codes, outcome, label=f"{label}.decision.reason_codes")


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
            generated_admission, _, load_failures = seams.load_sut_generated_artifact(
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
                failures.extend(_admission_reason_order_failures(generated_admission, label))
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
            generated_post, _, load_failures = seams.load_sut_generated_artifact(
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

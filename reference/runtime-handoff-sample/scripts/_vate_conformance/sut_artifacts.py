"""Submitted artifact requirements, normalization and generated receipt acquisition."""

from __future__ import annotations

import stat
from pathlib import Path
from typing import Any

from . import vate_inputs as _inputs
from .json_codec import (
    JsonDepthError, digest_descriptor, digest_descriptor_failures, digest_descriptors_match,
    get_path, sha256_bytes, try_parse_time,
)
from .contracts import PROFILE, is_string_enum
from .receipt_rules import actual_reason_codes, primary_reason_code
from .artifact_access import (
    _CaseReview, _SourceFailure, case_artifacts, record_read_error, usable_path_text,
)

# The facade supplies a view restricted to this layer before module execution.
seams: Any

__all__ = (
    "SUT_RESULTS_VERSION", "SUT_ARTIFACT_MODE_CORPUS", "SUT_ARTIFACT_MODE_GENERATED",
    "SUT_ARTIFACT_MODES", "GENERATED_ARTIFACT_NAMES", "MAX_GENERATED_ARTIFACT_BYTES",
    "required_sut_artifacts", "artifact_file_binding", "value_binding", "evidence_bindings",
    "context_evidence_type", "append_binding_once", "required_context_bindings",
    "sut_artifact_ref_failures", "sut_artifact_digest_match_failures",
    "sut_verification_context_failures", "context_binding_shape_failures",
    "validated_context_binding_key", "context_binding_match_failures",
    "sut_proof_artifact_failures", "sut_input_artifact_failures", "artifact_entries_by_logical_key",
    "sut_receipt_ref_failures", "sut_result_artifact_failures", "submitted_relative_path",
    "resolve_sut_generated_artifact_path", "load_sut_generated_artifact", "generated_receipt_names",
    "generated_admission_needs_binding_reader", "sut_result_envelope_failures",
    "effective_artifact_mode", "default_sut_artifact_mode", "normalize_sut_results",
    "effective_sut_artifact_mode_counts",
)


SUT_RESULTS_VERSION = "vate-sut-results-2026-09"
SUT_ARTIFACT_MODE_CORPUS = "corpus-fixture-validation"
SUT_ARTIFACT_MODE_GENERATED = "generated-receipts"
SUT_ARTIFACT_MODES = {
    SUT_ARTIFACT_MODE_CORPUS,
    SUT_ARTIFACT_MODE_GENERATED,
}
GENERATED_ARTIFACT_NAMES = {
    "admission_receipt",
    "post_execution_receipt",
}
MAX_GENERATED_ARTIFACT_BYTES = 8 * 1024 * 1024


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
                                 else seams._read_case_source(self.case, name))
            if failure:
                message = f"{name}: {failure.message}"
                if self.errors is None:
                    raise ValueError(message)
                self.errors.append(message)
                self._failures[name] = failure._replace(message=message)
            digest = sha256_bytes(raw) if raw is not None else None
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


def sut_artifact_ref_failures(value: Any, label: str, *, require_media_type: bool) -> list[str]:
    failures: list[str] = []
    if not isinstance(value, dict):
        return [f"{label}: expected artifact reference object"]
    uri = value.get("uri")
    if not isinstance(uri, str) or not uri:
        failures.append(f"{label}.uri: expected non-empty string")
    media_type = value.get("media_type")
    if (require_media_type or "media_type" in value) and (not isinstance(media_type, str) or not media_type):
        failures.append(f"{label}.media_type: expected non-empty string")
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


def sut_verification_context_failures(
    value: Any, label: str, *, check_duplicates: bool = True,
) -> list[str]:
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
            if key is None or not check_duplicates:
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


def _receipt_ref_shape_failures(ref: Any, label: str) -> list[str]:
    failures = sut_artifact_ref_failures(ref, label, require_media_type=True)
    if isinstance(ref, dict) and "local_path" in ref:
        failures.extend(non_empty_string_failure(ref["local_path"], f"{label}.local_path"))
    return failures


def sut_receipt_ref_failures(artifacts: Any, required: dict[str, Any]) -> list[str]:
    name = required["name"]
    label = f"artifacts.{name}"
    if not isinstance(artifacts, dict) or name not in artifacts:
        return [f"{label}: required for this case"]
    ref = artifacts[name]
    return (_receipt_ref_shape_failures(ref, label)
            + sut_artifact_digest_match_failures(ref, label, required.get("expected_digest")))


def _artifact_ref_failures(
    artifacts: Any, *, comparing: bool, authoritative_inputs: bool = False,
) -> list[str]:
    """Check supplied references. Duplicate binding keys affect grading only."""
    if not isinstance(artifacts, dict):
        return ["artifacts: expected object"]
    failures = []
    # The schema closes the object only when input_artifacts is present.
    # Scoring also rejects legacy fields when the case required that array.
    if comparing and not authoritative_inputs and "input_artifacts" in artifacts:
        failures.append(
            "artifacts.input_artifacts: not allowed when the case does not declare authoritative sut_inputs"
        )
    elif authoritative_inputs or "input_artifacts" in artifacts:
        condition = ("the case declares authoritative sut_inputs" if authoritative_inputs
                     else "input_artifacts is present")
        for key in sorted(set(artifacts) - {"input_artifacts"}):
            failures.append(f"artifacts.{key}: not allowed when {condition}")
    for name in ("admission_receipt", "post_execution_receipt"):
        if name in artifacts:
            failures.extend(_receipt_ref_shape_failures(artifacts[name], f"artifacts.{name}"))
    for name in ("input_artifacts", "verification_context", "proof_artifacts"):
        if name not in artifacts:
            continue
        entries = artifacts[name]
        if not isinstance(entries, list):
            failures.append(f"artifacts.{name}: expected array when present")
            continue
        if name == "input_artifacts" and not entries:
            failures.append("artifacts.input_artifacts: required non-empty array")
        for index, entry in enumerate(entries):
            label = f"artifacts.{name}[{index}]"
            if name == "input_artifacts":
                failures.extend(sut_input_artifact_failures(entry, label))
            elif name == "verification_context":
                failures.extend(sut_verification_context_failures(entry, label, check_duplicates=comparing))
            else:
                failures.extend(sut_proof_artifact_failures(entry, label))
    return failures


def sut_result_artifact_failures(result: dict[str, Any], requirements: dict[str, Any]) -> list[str]:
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
    if "artifacts" not in result and not (required_inputs or required_receipts or required_contexts or required_proofs):
        return []

    if not isinstance(artifacts, dict):
        return ["artifacts: expected object with required artifact references"]
    failures = _artifact_ref_failures(artifacts, comparing=True, authoritative_inputs=bool(required_inputs))

    if required_inputs:
        raw_inputs = artifacts.get("input_artifacts")
        if "input_artifacts" not in artifacts:
            failures.append("artifacts.input_artifacts: required non-empty array for this case")
        if not isinstance(raw_inputs, list):
            raw_inputs = []

        actual_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        duplicate_keys: set[tuple[str, str]] = set()
        for index, item in enumerate(raw_inputs):
            label = f"artifacts.input_artifacts[{index}]"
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

    # _artifact_ref_failures already checked the shape of every supplied
    # receipt. Only presence and the case-specific digest remain here.
    for required_receipt in required_receipts:
        name = required_receipt["name"]
        if name not in artifacts:
            failures.append(f"artifacts.{name}: required for this case")
        else:
            failures.extend(sut_artifact_digest_match_failures(
                artifacts[name], f"artifacts.{name}", required_receipt.get("expected_digest")))

    raw_contexts = artifacts.get("verification_context", [])
    if required_contexts and isinstance(raw_contexts, list) and not raw_contexts:
        failures.append("artifacts.verification_context: required non-empty array for this case")
    elif isinstance(raw_contexts, list):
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

    raw_proofs = artifacts.get("proof_artifacts", [])
    if required_proofs and isinstance(raw_proofs, list) and not raw_proofs:
        failures.append("artifacts.proof_artifacts: required non-empty array for this case")
    elif isinstance(raw_proofs, list):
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

    return failures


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
        artifact_root = _inputs.resolve(sut_results_path.parent)
        candidate = artifact_root / raw_path
        if reject_symlinks:
            component = artifact_root
            for part in raw_path.parts:
                component /= part
                try:
                    mode = _inputs.info(component, follow=False).st_mode
                except FileNotFoundError:
                    break
                if stat.S_ISLNK(mode):
                    return None, [f"{label}.local_path: symbolic links are not allowed"]
        resolved = _inputs.resolve(candidate)
        if not resolved.is_relative_to(artifact_root):
            return None, [f"{label}.local_path: resolved path escapes the SUT result directory"]
        # Path.is_file() can turn a permissions or device error into False.
        if require_file and not stat.S_ISREG(_inputs.info(candidate).st_mode):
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
    acquired = _inputs.ACTIVE.get()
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
        file_size = _inputs.info(path).st_size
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
            read = review.read_submitted if review else lambda path: _inputs.strict_read(path, seams.request_binding_support())
            raw_bytes = read(path)
        else:
            raw_bytes = _inputs.read(path, MAX_GENERATED_ARTIFACT_BYTES)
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
    actual_digest = sha256_bytes(raw_bytes)
    if submitted_digest != actual_digest:
        failures.append(
            f"{label}.digest.value: expected submitted artifact digest {submitted_digest} actual {actual_digest}"
        )

    try:
        if require_request_binding:
            artifact = seams.request_binding_support().binding.decode(raw_bytes)
        else:
            artifact = seams.strict_json_loads(raw_bytes.decode("utf-8"))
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


def non_empty_string_failure(value: Any, label: str) -> list[str]:
    if isinstance(value, str) and value:
        return []
    return [f"{label}: expected non-empty string"]


def string_array_contract_failures(value: Any, label: str) -> list[str]:
    if not isinstance(value, list):
        return [f"{label}: expected array"]
    failures: list[str] = []
    for index, item in enumerate(value):
        failures.extend(non_empty_string_failure(item, f"{label}[{index}]"))
    return failures


def _request_binding_ref_failures(result: dict[str, Any]) -> list[str]:
    """Validate the supplied reference without selecting or opening the manifest."""
    if "request_binding_artifacts" not in result:
        return []
    ref = result["request_binding_artifacts"]
    failures = _receipt_ref_shape_failures(ref, "request_binding_artifacts")
    media_type = ref.get("media_type") if isinstance(ref, dict) else None
    if isinstance(media_type, str) and media_type and media_type != "application/json":
        failures.append("request_binding_artifacts.media_type: expected application/json")
    return failures


def _normalize_sut_answer(
    result: dict[str, Any], failures: list[str],
) -> tuple[str, bool | None, list[str]]:
    """Check the required answer fields before projecting them into a report."""
    outcome = result.get("outcome")
    if not isinstance(outcome, str) or not outcome:
        failures.append("outcome: expected non-empty string")
        outcome = "missing"

    should_execute = result.get("should_execute")
    if not isinstance(should_execute, bool):
        failures.append("should_execute: expected boolean")
        should_execute = None

    raw_reason_codes = result.get("reason_codes")
    if not isinstance(raw_reason_codes, list):
        failures.append("reason_codes: expected array")
        return outcome, should_execute, []
    codes = [code for code in raw_reason_codes if isinstance(code, str) and code]
    if len(codes) != len(raw_reason_codes):
        failures.append("reason_codes: expected non-empty string entries")
    return outcome, should_execute, codes


def _sut_row_fields(result: dict[str, Any]) -> tuple[list[tuple[int, dict[str, Any]]], list[str]]:
    """Validate optional limitations and checks. Only compare grades required checks."""
    failures: list[str] = []
    if "limitations" in result:
        failures.extend(string_array_contract_failures(result["limitations"], "limitations"))
    checks = result.get("checks", [])
    if not isinstance(checks, list):
        return [], failures + ["checks: expected array"]
    named = []
    for index, check in enumerate(checks):
        label = f"checks[{index}]"
        if not isinstance(check, dict):
            failures.append(f"{label}: expected object")
            continue
        name = check.get("name")
        if isinstance(name, str) and name:
            named.append((index, check))
        else:
            failures.append(f"{label}.name: expected non-empty string")
        if not isinstance(check.get("pass"), bool):
            failures.append(f"{label}.pass: expected boolean")
        if "details" in check:
            failures.extend(non_empty_string_failure(check["details"], f"{label}.details"))
    return named, failures


def _sut_corpus_profile_failures(corpus: Any) -> list[str]:
    if not isinstance(corpus, dict):
        return ["sut_results.corpus: expected object"]
    if corpus.get("profile") != PROFILE:
        return [f"sut_results.corpus.profile: expected {PROFILE} actual {corpus.get('profile')}"]
    return []


def sut_result_envelope_failures(sut_results: dict[str, Any], *, include_rows: bool = True) -> list[str]:
    failures: list[str] = []
    if try_parse_time(sut_results.get("generated_at")) is None:
        failures.append("sut_results.generated_at: expected valid RFC3339 date-time")

    failures.extend(_sut_corpus_profile_failures(sut_results.get("corpus")))
    if "limitations" in sut_results:
        failures.extend(string_array_contract_failures(sut_results["limitations"], "sut_results.limitations"))

    results = sut_results.get("results")
    if not isinstance(results, list):
        failures.append("sut_results.results: expected array")
    elif include_rows:
        for index, result in enumerate(results):
            if not isinstance(result, dict):
                continue  # Reported by the separate row structure check.
            _, errors = _sut_row_fields(result)
            # A saved comparison can faithfully record a skipped or failed attempt.
            if not is_string_enum(result.get("status"), {"completed", "skipped", "error"}):
                errors.append("status: expected completed, skipped, or error")
            _normalize_sut_answer(result, errors)
            errors.extend(_request_binding_ref_failures(result))
            if "artifacts" in result:
                errors.extend(_artifact_ref_failures(result["artifacts"], comparing=False))
            failures.extend(f"sut_results.results[{index}].{error}" for error in errors)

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

            actual_outcome, actual_should_execute_value, actual_reason_codes = _normalize_sut_answer(
                result, field_failures)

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


def effective_sut_artifact_mode_counts(
    normalized_sut_results: dict[str, Any],
) -> dict[str, int]:
    return dict(normalized_sut_results["artifact_mode_counts"])

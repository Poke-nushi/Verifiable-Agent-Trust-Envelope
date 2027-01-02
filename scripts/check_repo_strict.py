#!/usr/bin/env python3
"""Strict JSON Schema validation for the public trust envelope draft repository.

This script is optional. It requires the third-party ``jsonschema`` package in
the local Python environment and validates the example payloads against their
schemas using Draft 2020-12.
"""

from __future__ import annotations

import importlib.util
from copy import deepcopy
import json
import subprocess
import sys
from pathlib import Path

from check_repo import (
    ATTENUATION_CONTROL, UNUSED_HANDOFF, attenuation_example_pairs,
    RECEIVER_SELECTION, check_receiver_summary, receiver_example_pairs, receiver_schemas,
    RECIPIENT_WORKFLOW, workflow_example_pairs, workflow_schemas,
    check_handoff_summary, handoff_example_pairs, handoff_schemas,
)
from vate_conformance import decode_json_pointer_segment, try_parse_time

ROOT = Path(__file__).resolve().parents[1]
JSON_ONLY_FILES = [
    "reference/a2a-metadata-adapter-demo/agent-card-extension.example.json",
    "examples/a2a/agent-card-v1-vate-extension.example.json",
]
EXAMPLE_PAIRS = [
    ("registries/evidence-vocabulary.v0.3.json", "schemas/evidence-vocabulary.schema.json"),
    ("examples/passport-credential.example.json", "schemas/passport-credential.schema.json"),
    ("examples/runtime-proof.example.json", "schemas/runtime-proof.schema.json"),
    ("examples/mission-permit.example.json", "schemas/mission-permit.schema.json"),
    ("examples/execution-receipt.example.json", "schemas/execution-receipt.schema.json"),
    ("examples/artifact-reference.example.json", "schemas/artifact-reference.schema.json"),
    ("examples/evidence-reference.example.json", "schemas/evidence-reference.schema.json"),
    ("examples/admission-request.example.json", "schemas/admission-request.schema.json"),
    ("examples/transport/mcp-oauth-admission-request.example.json", "schemas/admission-request.schema.json"),
    ("examples/transport/mcp-oauth-overscope-admission-request.example.json", "schemas/admission-request.schema.json"),
    ("examples/transport/mcp-oauth-upstream-denied-admission-request.example.json", "schemas/admission-request.schema.json"),
    ("examples/transport/mcp-oauth-token-passthrough-admission-request.example.json", "schemas/admission-request.schema.json"),
    ("examples/transport/mcp-oauth-resource-indicator-drift-admission-request.example.json", "schemas/admission-request.schema.json"),
    ("examples/transport/mcp-oauth-tool-class-mismatch-admission-request.example.json", "schemas/admission-request.schema.json"),
    ("examples/a2a/metadata-admission-requested.json", "schemas/a2a-vate-metadata.schema.json"),
    (
        "examples/a2a/metadata-admission-requested-with-signed-agent-card.json",
        "schemas/a2a-vate-metadata.schema.json",
    ),
    ("examples/a2a/metadata-admission-issued.json", "schemas/a2a-vate-metadata.schema.json"),
    ("examples/a2a/metadata-post-execution-issued.json", "schemas/a2a-vate-metadata.schema.json"),
    ("examples/receipts/admission-allow.example.json", "schemas/admission-receipt.schema.json"),
    ("examples/receipts/admission-attenuate-max-amount.example.json", "schemas/admission-receipt.schema.json"),
    ("examples/receipts/admission-deny-expired-permit.example.json", "schemas/admission-receipt.schema.json"),
    ("examples/receipts/admission-deny-audience-mismatch.example.json", "schemas/admission-receipt.schema.json"),
    ("examples/receipts/post-execution-success.example.json", "schemas/post-execution-receipt.schema.json"),
    ("examples/attenuation-tool-allowlist.example.json", "schemas/attenuation-effect.schema.json"),
    ("examples/attenuation-max-amount.example.json", "schemas/attenuation-effect.schema.json"),
    ("examples/attenuation-approval.example.json", "schemas/attenuation-effect.schema.json"),
    ("examples/status-bundle.example.json", "schemas/status-bundle.schema.json"),
    ("examples/status-entry.example.json", "schemas/status-entry.schema.json"),
    ("examples/status-event.example.json", "schemas/status-event.schema.json"),
    ("policies/al2-http-verifier.example.json", "schemas/verifier-policy.schema.json"),
    (
        "conformance/al2-http/positive/allow-active/expected-report.json",
        "conformance/al2-http/verification-report.schema.json",
    ),
    (
        "conformance/al2-http/positive/attenuate-tool-narrow/expected-report.json",
        "conformance/al2-http/verification-report.schema.json",
    ),
    (
        "conformance/al2-http/negative/deny-revoked/expected-report.json",
        "conformance/al2-http/verification-report.schema.json",
    ),
    (
        "conformance/al2-http/negative/deny-unknown-effect/expected-report.json",
        "conformance/al2-http/verification-report.schema.json",
    ),
    (
        "conformance/al2-vate-v0.3/cases/allow-valid-admission.json",
        "conformance/al2-vate-v0.3/conformance-case.schema.json",
    ),
    (
        "conformance/al2-vate-v0.3/cases/attenuate-max-amount.json",
        "conformance/al2-vate-v0.3/conformance-case.schema.json",
    ),
    (
        "conformance/al2-vate-v0.3/cases/deny-expired-permit.json",
        "conformance/al2-vate-v0.3/conformance-case.schema.json",
    ),
    (
        "conformance/al2-vate-v0.3/cases/deny-audience-mismatch.json",
        "conformance/al2-vate-v0.3/conformance-case.schema.json",
    ),
    (
        "conformance/al2-vate-v0.3/cases/post-execution-linkage-success.json",
        "conformance/al2-vate-v0.3/conformance-case.schema.json",
    ),
    ("examples/trust-bundle.example.json", "schemas/trust-bundle.schema.json"),
    ("examples/conformance-report.example.json", "schemas/conformance-report.schema.json"),
    ("examples/implementation-report.example.json", "schemas/implementation-report.schema.json"),
    ("examples/report-bundle-verification.example.json", "schemas/report-bundle-verification.schema.json"),
    ("examples/conformance/sut-results-pass.example.json", "schemas/sut-result.schema.json"),
    ("examples/external-sut-template/starter-sut-result.template.json", "schemas/sut-result.schema.json"),
    ("conformance/al2-vate-v0.3/corpus.json", "schemas/conformance-corpus.schema.json"),
    ("examples/policies/merchant-purchase-al2-policy-snapshot.example.json", "schemas/policy-snapshot.schema.json"),
    ("examples/policies/al2-repo-merge-policy-snapshot.example.json", "schemas/policy-snapshot.schema.json"),
]


def iter_example_pairs() -> list[tuple[str, str]]:
    pairs = list(EXAMPLE_PAIRS)
    pairs.extend(
        (str(path.relative_to(ROOT)), "schemas/admission-receipt.schema.json")
        for path in sorted((ROOT / "examples" / "receipts").glob("admission-*.example.json"))
    )
    pairs.extend(
        (str(path.relative_to(ROOT)), "schemas/post-execution-receipt.schema.json")
        for path in sorted((ROOT / "examples" / "receipts").glob("post-execution*.example.json"))
    )
    pairs.extend(
        (str(path.relative_to(ROOT)), "schemas/policy-snapshot.schema.json")
        for path in sorted((ROOT / "examples" / "policies").glob("*.example.json"))
    )
    pairs.extend(
        (str(path.relative_to(ROOT)), "schemas/jose-proof-fixture.schema.json")
        for path in sorted((ROOT / "examples" / "jose").glob("jose-*.example.json"))
    )
    pairs.extend(
        (str(path.relative_to(ROOT)), "schemas/admission-request.schema.json")
        for path in sorted((ROOT / "examples" / "transport").glob("*admission-request*.json"))
    )
    pairs.extend(
        (str(path.relative_to(ROOT)), "schemas/admission-request.schema.json")
        for path in sorted((ROOT / "examples" / "interop").glob("**/vate-admission-request*.json"))
    )
    pairs.extend(
        (str(path.relative_to(ROOT)), "schemas/admission-receipt.schema.json")
        for path in sorted((ROOT / "examples" / "interop").glob("**/vate-admission-receipt*.json"))
    )
    pairs.extend(
        (str(path.relative_to(ROOT)), "schemas/post-execution-receipt.schema.json")
        for path in sorted((ROOT / "examples" / "interop").glob("**/vate-post-execution-receipt*.json"))
    )
    pairs.extend(
        (str(path.relative_to(ROOT)), "conformance/al2-vate-v0.3/conformance-case.schema.json")
        for path in sorted((ROOT / "conformance" / "al2-vate-v0.3" / "cases").glob("*.json"))
    )
    pairs.extend(
        (str(path.relative_to(ROOT)), "schemas/status-context.schema.json")
        for path in sorted((ROOT / "conformance" / "al2-vate-v0.3" / "fixtures").glob("status-*-context.json"))
    )
    binding_root = "reference/request-binding"
    for directory in (ROOT / "conformance/request-binding-v1/fixtures", ROOT / "examples/conformance/request-binding"):
        for filename, schema in (
            ("original.json", f"{binding_root}/schemas/operation.schema.json"),
            ("effective.json", f"{binding_root}/schemas/operation.schema.json"),
            ("admission-request.json", "schemas/admission-request.schema.json"),
            ("admission-receipt.json", "schemas/admission-receipt.schema.json"),
            ("post-execution.json", "schemas/post-execution-receipt.schema.json"),
            ("binding-manifest.json", f"{binding_root}/schemas/artifact-manifest.schema.json"),
        ):
            pairs.extend((str(path.relative_to(ROOT)), schema) for path in directory.glob("*/" + filename))
    pairs.extend((str(path.relative_to(ROOT)), "schemas/sut-result.schema.json")
                 for path in (ROOT / "examples/conformance/request-binding").glob("sut-results-*.json"))
    pairs.extend((str(path.relative_to(ROOT)), "conformance/request-binding-v1/conformance-case.schema.json")
                 for path in (ROOT / "conformance/request-binding-v1/cases").glob("*.json"))
    pairs.append(("conformance/request-binding-v1/corpus.json", "schemas/conformance-corpus.schema.json"))
    return sorted(set(pairs))


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def minimal_linkage_case(linkage_checks: list[dict]) -> dict:
    return {
        "version": "vate-conformance-0.3",
        "profile": "VATE-AL2-Verifier-Admission-v0.3",
        "case_id": "negative-schema-linkage-contract",
        "title": "Negative schema linkage contract",
        "category": "linkage",
        "purpose": "Strict schema validation should reject incomplete or inconsistent linkage checks.",
        "artifacts": {},
        "expected": {
            "post_execution_outcome": "failed",
            "should_execute": False,
            "reason_codes": ["POST_EXEC_ADMISSION_DIGEST_MISMATCH"],
            "checks": [],
        },
        "linkage_checks": linkage_checks,
    }


def minimal_al2_context_case(al2_context_checks: list[dict]) -> dict:
    return {
        "version": "vate-conformance-0.3",
        "profile": "VATE-AL2-Verifier-Admission-v0.3",
        "case_id": "negative-schema-al2-context-contract",
        "title": "Negative schema AL2 context contract",
        "category": "positive",
        "purpose": "Strict schema validation should reject incomplete AL2 context checks.",
        "artifacts": {},
        "expected": {
            "admission_decision": "allow",
            "should_execute": True,
            "reason_codes": ["EVIDENCE_VERIFIED", "POLICY_MATCH"],
            "checks": [],
        },
        "al2_context_checks": al2_context_checks,
    }


def iter_negative_schema_cases() -> list[tuple[str, dict, str]]:
    hex_digest = "0" * 64
    empty_summary = {"total": 0, "passed": 0, "failed": 0, "skipped": 0}
    minimal_conformance_result = {
        "case_id": "x",
        "category": "positive",
        "expected_outcome": "allow",
        "actual_outcome": "allow",
        "expected_should_execute": True,
        "actual_should_execute": True,
        "expected_primary_reason_code": "EVIDENCE_VERIFIED",
        "actual_primary_reason_code": "EVIDENCE_VERIFIED",
        "expected_reason_codes": ["EVIDENCE_VERIFIED", "POLICY_MATCH"],
        "actual_reason_codes": ["EVIDENCE_VERIFIED", "POLICY_MATCH"],
        "pass": True,
        "failures": [],
    }
    minimal_conformance_corpus = {
        "name": "al2-vate-v0.3",
        "root": "conformance/al2-vate-v0.3",
        "artifact_count": 1,
        "digest": {"alg": "sha-256", "value": hex_digest},
    }
    minimal_admission_request = {
        "version": "vate-0.3",
        "profile": "VATE-AL2-Verifier-Admission-v0.3",
        "request_id": "areq-negative-hash-001",
        "transaction_id": "txn-negative-hash-001",
        "issued_at": "2026-07-01T00:00:00Z",
        "expires_at": "2026-07-01T00:10:00Z",
        "action": "commerce.purchase",
        "target": {"resource": "https://merchant.example/checkout", "audience": "https://verifier.example/a2a"},
        "actor": "did:web:agent.example",
        "principal": "did:web:user.example",
        "runtime": "spiffe://agent.example/workload/purchase-agent",
        "audience": "https://verifier.example/a2a",
        "input_hash": "sha-256:" + hex_digest,
        "evidence_refs": [
            {
                "type": "payment_authority",
                "uri": "https://wallet.example/payment-authorities/negative",
                "media_type": "application/json",
                "digest": {"alg": "sha-256", "value": hex_digest},
            }
        ],
    }
    minimal_admission_receipt = {
        "version": "vate-0.3",
        "profile": "VATE-AL2-Verifier-Admission-v0.3",
        "receipt_type": "admission",
        "receipt_id": "admrec-negative-hash-001",
        "issued_at": "2026-07-01T00:00:00Z",
        "expires_at": "2026-07-01T00:10:00Z",
        "verifier": {"id": "did:web:verifier.example"},
        "request": {
            "request_id": "areq-negative-hash-001",
            "transaction_id": "txn-negative-hash-001",
            "action": "commerce.purchase",
            "input_hash": "sha-256:" + hex_digest,
        },
        "subject": {
            "principal": "did:web:user.example",
            "actor": "did:web:agent.example",
            "runtime": "spiffe://agent.example/workload/purchase-agent",
        },
        "evidence": [
            {
                "type": "payment_authority",
                "uri": "https://wallet.example/payment-authorities/negative",
                "digest": {"alg": "sha-256", "value": hex_digest},
                "verification": {
                    "result": "verified",
                    "checked_at": "2026-07-01T00:00:01Z",
                    "method": "negative-test",
                },
            }
        ],
        "policy": {
            "policy_id": "merchant-purchase-al2",
            "policy_version": "2026-07-01.1",
            "policy_ref": "https://verifier.example/policies/merchant-purchase-al2/2026-07-01.1",
        },
        "decision": {"outcome": "allow", "reason_codes": ["EVIDENCE_VERIFIED", "POLICY_MATCH"]},
    }
    minimal_attenuation_effect = {
        "version": "app-effect-0.2",
        "mode": "narrow",
        "require_new_permit": False,
        "constraints": {
            "max_amount": {
                "currency": "USD",
                "value": "25.00",
            }
        },
    }
    minimal_post_execution_receipt = {
        "version": "vate-0.3",
        "profile": "VATE-AL2-Verifier-Admission-v0.3",
        "receipt_type": "post_execution",
        "receipt_id": "postrec-negative-hash-001",
        "issued_at": "2026-07-01T00:02:00Z",
        "issuer": {"id": "did:web:agent.example", "role": "runtime"},
        "admission": {
            "receipt_id": "admrec-negative-hash-001",
            "uri": "https://verifier.example/vate/admission-receipts/admrec-negative-hash-001",
            "digest": {"alg": "sha-256", "value": hex_digest},
            "decision": "allow",
        },
        "execution": {
            "transaction_id": "txn-negative-hash-001",
            "started_at": "2026-07-01T00:01:00Z",
            "finished_at": "2026-07-01T00:02:00Z",
            "effective_request_hash": "sha-256:" + hex_digest,
            "runtime": "spiffe://agent.example/workload/purchase-agent",
        },
        "result": {
            "outcome": "success",
            "output_hash": "sha-256:" + hex_digest,
            "side_effects": [],
            "policy_violations": [],
        },
    }
    return [
        (
            "A2A metadata unknown core field",
            {
                "profile": "VATE-AL2-Verifier-Admission-v0.3",
                "phase": "admission_requested",
                "transaction_id": "txn-negative-a2a-metadata",
                "assurance_level": "AL2",
                "admission_request": {
                    "type": "admission_request",
                    "uri": "https://verifier.example/vate/admission-requests/negative",
                    "media_type": "application/vate-admission-request+json",
                    "digest": {"alg": "sha-256", "value": hex_digest},
                },
                "issuer": "did:web:client.example",
                "issued_at": "2026-07-01T00:00:00Z",
                "unexpected_core_field": True,
            },
            "schemas/a2a-vate-metadata.schema.json",
        ),
        (
            "A2A metadata artifact URI is not absolute URI",
            {
                "profile": "VATE-AL2-Verifier-Admission-v0.3",
                "phase": "admission_requested",
                "transaction_id": "txn-negative-a2a-metadata-uri",
                "assurance_level": "AL2",
                "admission_request": {
                    "type": "admission_request",
                    "uri": "not-a-uri",
                    "media_type": "application/vate-admission-request+json",
                    "digest": {"alg": "sha-256", "value": hex_digest},
                },
                "issuer": "did:web:client.example",
                "issued_at": "2026-07-01T00:00:00Z",
            },
            "schemas/a2a-vate-metadata.schema.json",
        ),
        (
            "incomplete linkage check",
            minimal_linkage_case(
                [
                    {
                        "kind": "admission_digest",
                        "reason_code": "POST_EXEC_ADMISSION_DIGEST_MISMATCH",
                    }
                ]
            ),
            "conformance/al2-vate-v0.3/conformance-case.schema.json",
        ),
        (
            "linkage reason code does not match kind",
            minimal_linkage_case(
                [
                    {
                        "kind": "runtime",
                        "admission_path": "subject.runtime",
                        "post_execution_path": "execution.runtime",
                        "expect_match": False,
                        "reason_code": "POST_EXEC_TRANSACTION_MISMATCH",
                    }
                ]
            ),
            "conformance/al2-vate-v0.3/conformance-case.schema.json",
        ),
        (
            "unknown policy violation token",
            minimal_linkage_case(
                [
                    {
                        "kind": "policy_violation",
                        "value": "unknown_policy_violation",
                        "expect_present": True,
                        "reason_code": "POST_EXEC_LINKAGE_MISMATCH",
                    }
                ]
            ),
            "conformance/al2-vate-v0.3/conformance-case.schema.json",
        ),
        (
            "replay context check without explicit expectation",
            minimal_al2_context_case(
                [
                    {
                        "kind": "replay",
                        "artifact": "replay_context",
                    }
                ]
            ),
            "conformance/al2-vate-v0.3/conformance-case.schema.json",
        ),
        (
            "freshness context check without explicit expectation",
            minimal_al2_context_case(
                [
                    {
                        "kind": "freshness",
                        "artifact": "status_context",
                    }
                ]
            ),
            "conformance/al2-vate-v0.3/conformance-case.schema.json",
        ),
        (
            "binding context check without explicit expectation",
            minimal_al2_context_case(
                [
                    {
                        "kind": "binding",
                        "artifact": "runtime_context",
                    }
                ]
            ),
            "conformance/al2-vate-v0.3/conformance-case.schema.json",
        ),
        (
            "conformance report without corpus",
            {
                "version": "vate-conformance-report-2026-09",
                "profile": "VATE-AL2-Verifier-Admission-v0.3",
                "checked_at": "2026-07-01T00:00:00Z",
                "summary": empty_summary,
                "cases": [],
            },
            "schemas/conformance-report.schema.json",
        ),
        (
            "passing conformance case with recorded failure",
            {
                "version": "vate-conformance-report-2026-09",
                "profile": "VATE-AL2-Verifier-Admission-v0.3",
                "checked_at": "2026-07-01T00:00:00Z",
                "summary": {
                    "total": 1,
                    "passed": 1,
                    "failed": 0,
                    "skipped": 0,
                },
                "corpus": minimal_conformance_corpus,
                "cases": [
                    {
                        **minimal_conformance_result,
                        "failures": ["contradicts pass=true"],
                    }
                ],
            },
            "schemas/conformance-report.schema.json",
        ),
        (
            "failed conformance case without failure detail",
            {
                "version": "vate-conformance-report-2026-09",
                "profile": "VATE-AL2-Verifier-Admission-v0.3",
                "checked_at": "2026-07-01T00:00:00Z",
                "summary": {
                    "total": 1,
                    "passed": 0,
                    "failed": 1,
                    "skipped": 0,
                },
                "corpus": minimal_conformance_corpus,
                "cases": [
                    {
                        **minimal_conformance_result,
                        "pass": False,
                        "failures": [],
                    }
                ],
            },
            "schemas/conformance-report.schema.json",
        ),
        (
            "SUT conformance report case without effective artifact mode",
            {
                "version": "vate-conformance-report-2026-09",
                "profile": "VATE-AL2-Verifier-Admission-v0.3",
                "checked_at": "2026-07-01T00:00:00Z",
                "summary": {"total": 1, "passed": 1, "failed": 0, "skipped": 0},
                "corpus": {
                    "name": "al2-vate-v0.3",
                    "root": "conformance/al2-vate-v0.3",
                    "artifact_count": 1,
                    "digest": {"alg": "sha-256", "value": hex_digest},
                },
                "sut_results": {
                    "path": "sut-results.json",
                    "digest": {"alg": "sha-256", "value": hex_digest},
                    "digest_basis": "json-sorted-no-whitespace",
                    "artifact_mode": "corpus-fixture-validation",
                    "artifact_mode_counts": {
                        "corpus-fixture-validation": 1,
                        "generated-receipts": 0,
                    },
                    "implementation": {},
                },
                "cases": [
                    {
                        "case_id": "x",
                        "category": "positive",
                        "expected_outcome": "allow",
                        "actual_outcome": "allow",
                        "expected_should_execute": True,
                        "actual_should_execute": True,
                        "expected_primary_reason_code": "EVIDENCE_VERIFIED",
                        "actual_primary_reason_code": "EVIDENCE_VERIFIED",
                        "expected_reason_codes": ["EVIDENCE_VERIFIED", "POLICY_MATCH"],
                        "actual_reason_codes": ["EVIDENCE_VERIFIED", "POLICY_MATCH"],
                        "pass": True,
                    }
                ],
            },
            "schemas/conformance-report.schema.json",
        ),
        (
            "SUT corpus digest is not lowercase sha-256 hex",
            {
                "version": "vate-sut-results-2026-09",
                "profile": "VATE-AL2-Verifier-Admission-v0.3",
                "generated_at": "2026-07-01T00:00:00Z",
                "implementation": {"name": "x", "type": "x", "version": "x", "language": "x"},
                "corpus": {
                    "profile": "VATE-AL2-Verifier-Admission-v0.3",
                    "digest": {"alg": "sha-256", "value": "not-a-digest"},
                },
                "results": [],
            },
            "schemas/sut-result.schema.json",
        ),
        (
            "admission request input_hash is not a profile hash",
            {
                **minimal_admission_request,
                "input_hash": "sha-256:not-a-lowercase-hex-digest",
            },
            "schemas/admission-request.schema.json",
        ),
        (
            "admission request evidence_refs is empty",
            {
                **minimal_admission_request,
                "evidence_refs": [],
            },
            "schemas/admission-request.schema.json",
        ),
        (
            "admission receipt request input_hash is not a profile hash",
            {
                **minimal_admission_receipt,
                "request": {
                    **minimal_admission_receipt["request"],
                    "input_hash": "sha-256:not-a-lowercase-hex-digest",
                },
            },
            "schemas/admission-receipt.schema.json",
        ),
        (
            "admission receipt rejects attenuation on allow decisions",
            {
                **minimal_admission_receipt,
                "attenuation": {
                    "mode": "narrow",
                    "original_request_hash": "sha-256:" + "1" * 64,
                    "effective_request_hash": "sha-256:" + hex_digest,
                    "changes": [
                        {
                            "op": "replace",
                            "path": "/constraints/max_amount/value",
                            "reason_code": "LOCAL_POLICY_MAX_AMOUNT_NARROWED",
                        }
                    ],
                    "effective_constraints": {
                        "max_amount": {"currency": "USD", "value": "25.00"}
                    },
                    "require_new_permit": False,
                },
            },
            "schemas/admission-receipt.schema.json",
        ),
        (
            "admission receipt attenuation hashes are not profile hashes",
            {
                **minimal_admission_receipt,
                "decision": {"outcome": "attenuate", "reason_codes": ["LOCAL_POLICY_MAX_AMOUNT_NARROWED"]},
                "attenuation": {
                    "mode": "narrow",
                    "original_request_hash": "sha-256:not-a-lowercase-hex-digest",
                    "effective_request_hash": "sha-256:" + hex_digest,
                    "changes": [
                        {
                            "op": "replace",
                            "path": "/constraints/max_amount/value",
                            "reason_code": "LOCAL_POLICY_MAX_AMOUNT_NARROWED",
                        }
                    ],
                    "effective_constraints": {"max_amount": {"currency": "USD", "value": "25.00"}},
                    "require_new_permit": False,
                },
            },
            "schemas/admission-receipt.schema.json",
        ),
        (
            "admission receipt attenuation rejects unsupported mode",
            {
                **minimal_admission_receipt,
                "decision": {"outcome": "attenuate", "reason_codes": ["LOCAL_POLICY_MAX_AMOUNT_NARROWED"]},
                "attenuation": {
                    "mode": "unsupported",
                    "original_request_hash": "sha-256:" + "1" * 64,
                    "effective_request_hash": "sha-256:" + hex_digest,
                    "changes": [
                        {
                            "op": "replace",
                            "path": "/constraints/max_amount/value",
                            "reason_code": "LOCAL_POLICY_MAX_AMOUNT_NARROWED",
                        }
                    ],
                    "effective_constraints": {"max_amount": {"currency": "USD", "value": "25.00"}},
                    "require_new_permit": False,
                },
            },
            "schemas/admission-receipt.schema.json",
        ),
        (
            "admission receipt attenuation rejects legacy emitted aliases",
            {
                **minimal_admission_receipt,
                "decision": {"outcome": "attenuate", "reason_codes": ["LOCAL_POLICY_MAX_AMOUNT_NARROWED"]},
                "attenuation": {
                    "mode": "narrow",
                    "original_request_hash": "sha-256:" + "1" * 64,
                    "effective_request_hash": "sha-256:" + hex_digest,
                    "changes": [
                        {
                            "op": "replace",
                            "path": "/constraints/max_amount_usd",
                            "reason_code": "LOCAL_POLICY_MAX_AMOUNT_NARROWED",
                        }
                    ],
                    "effective_constraints": {
                        "max_amount_usd": 25,
                        "resource": "bucket:public/reports/*",
                    },
                    "require_new_permit": False,
                },
            },
            "schemas/admission-receipt.schema.json",
        ),
        (
            "admission receipt attenuation rejects string approval",
            {
                **minimal_admission_receipt,
                "decision": {"outcome": "attenuate", "reason_codes": ["NEW_PERMIT_REQUIRED"]},
                "attenuation": {
                    "mode": "require_new_permit",
                    "original_request_hash": "sha-256:" + "1" * 64,
                    "effective_request_hash": "sha-256:" + hex_digest,
                    "changes": [
                        {
                            "op": "replace",
                            "path": "/constraints/approval",
                            "reason_code": "NEW_PERMIT_REQUIRED",
                        }
                    ],
                    "effective_constraints": {"approval": "fresh_permit_required"},
                    "require_new_permit": True,
                },
            },
            "schemas/admission-receipt.schema.json",
        ),
        (
            "admission receipt attenuation rejects malformed money object",
            {
                **minimal_admission_receipt,
                "decision": {"outcome": "attenuate", "reason_codes": ["LOCAL_POLICY_MAX_AMOUNT_NARROWED"]},
                "attenuation": {
                    "mode": "narrow",
                    "original_request_hash": "sha-256:" + "1" * 64,
                    "effective_request_hash": "sha-256:" + hex_digest,
                    "changes": [
                        {
                            "op": "replace",
                            "path": "/constraints/max_amount/value",
                            "reason_code": "LOCAL_POLICY_MAX_AMOUNT_NARROWED",
                        }
                    ],
                    "effective_constraints": {
                        "max_amount": {
                            "currency": "12$",
                            "value": "01",
                        }
                    },
                    "require_new_permit": False,
                },
            },
            "schemas/admission-receipt.schema.json",
        ),
        (
            "admission receipt attenuation rejects empty effective constraints",
            {
                **minimal_admission_receipt,
                "decision": {"outcome": "attenuate", "reason_codes": ["LOCAL_POLICY_MAX_AMOUNT_NARROWED"]},
                "attenuation": {
                    "mode": "narrow",
                    "original_request_hash": "sha-256:" + "1" * 64,
                    "effective_request_hash": "sha-256:" + hex_digest,
                    "changes": [
                        {
                            "op": "replace",
                            "path": "/constraints/max_amount/value",
                            "reason_code": "LOCAL_POLICY_MAX_AMOUNT_NARROWED",
                        }
                    ],
                    "effective_constraints": {},
                    "require_new_permit": False,
                },
            },
            "schemas/admission-receipt.schema.json",
        ),
        (
            "admission receipt attenuation rejects empty changes",
            {
                **minimal_admission_receipt,
                "decision": {"outcome": "attenuate", "reason_codes": ["LOCAL_POLICY_MAX_AMOUNT_NARROWED"]},
                "attenuation": {
                    "mode": "narrow",
                    "original_request_hash": "sha-256:" + "1" * 64,
                    "effective_request_hash": "sha-256:" + hex_digest,
                    "changes": [],
                    "effective_constraints": {"max_amount": {"currency": "USD", "value": "25.00"}},
                    "require_new_permit": False,
                },
            },
            "schemas/admission-receipt.schema.json",
        ),
        (
            "admission receipt attenuation rejects incomplete changes",
            {
                **minimal_admission_receipt,
                "decision": {"outcome": "attenuate", "reason_codes": ["LOCAL_POLICY_MAX_AMOUNT_NARROWED"]},
                "attenuation": {
                    "mode": "narrow",
                    "original_request_hash": "sha-256:" + "1" * 64,
                    "effective_request_hash": "sha-256:" + hex_digest,
                    "changes": [
                        {
                            "op": "replace",
                            "path": "/constraints/max_amount/value",
                        }
                    ],
                    "effective_constraints": {"max_amount": {"currency": "USD", "value": "25.00"}},
                    "require_new_permit": False,
                },
            },
            "schemas/admission-receipt.schema.json",
        ),
        (
            "admission receipt attenuation rejects change paths outside safe roots",
            {
                **minimal_admission_receipt,
                "decision": {"outcome": "attenuate", "reason_codes": ["LOCAL_POLICY_MAX_AMOUNT_NARROWED"]},
                "attenuation": {
                    "mode": "narrow",
                    "original_request_hash": "sha-256:" + "1" * 64,
                    "effective_request_hash": "sha-256:" + hex_digest,
                    "changes": [
                        {
                            "op": "replace",
                            "path": "/policy/max_amount",
                            "reason_code": "LOCAL_POLICY_MAX_AMOUNT_NARROWED",
                        }
                    ],
                    "effective_constraints": {"max_amount": {"currency": "USD", "value": "25.00"}},
                    "require_new_permit": False,
                },
            },
            "schemas/admission-receipt.schema.json",
        ),
        (
            "attenuation effect rejects empty constraints",
            {
                **minimal_attenuation_effect,
                "constraints": {},
            },
            "schemas/attenuation-effect.schema.json",
        ),
        (
            "attenuation effect rejects admission effective constraints view",
            {
                **minimal_attenuation_effect,
                "effective_constraints": {"max_amount": {"currency": "USD", "value": "25.00"}},
            },
            "schemas/attenuation-effect.schema.json",
        ),
        (
            "post-execution effective_request_hash is not a profile hash",
            {
                **minimal_post_execution_receipt,
                "execution": {
                    **minimal_post_execution_receipt["execution"],
                    "effective_request_hash": "sha-256:not-a-lowercase-hex-digest",
                },
            },
            "schemas/post-execution-receipt.schema.json",
        ),
        (
            "post-execution output_hash is not a profile hash",
            {
                **minimal_post_execution_receipt,
                "result": {
                    **minimal_post_execution_receipt["result"],
                    "output_hash": "sha-256:not-a-lowercase-hex-digest",
                },
            },
            "schemas/post-execution-receipt.schema.json",
        ),
        (
            "admission request evidence digest is not lowercase sha-256 hex",
            {
                "version": "vate-0.3",
                "profile": "VATE-AL2-Verifier-Admission-v0.3",
                "request_id": "areq-negative-digest-001",
                "transaction_id": "txn-negative-digest-001",
                "issued_at": "2026-07-01T00:00:00Z",
                "expires_at": "2026-07-01T00:10:00Z",
                "action": "commerce.purchase",
                "target": {"resource": "https://merchant.example/checkout", "audience": "https://verifier.example/a2a"},
                "actor": "did:web:agent.example",
                "principal": "did:web:user.example",
                "runtime": "spiffe://agent.example/workload/purchase-agent",
                "audience": "https://verifier.example/a2a",
                "input_hash": "sha-256:" + hex_digest,
                "evidence_refs": [
                    {
                        "type": "payment_authority",
                        "uri": "https://wallet.example/payment-authorities/negative",
                        "media_type": "application/json",
                        "digest": {"alg": "md5", "value": "x"},
                    }
                ],
            },
            "schemas/admission-request.schema.json",
        ),
        (
            "admission receipt evidence digest is not lowercase sha-256 hex",
            {
                "version": "vate-0.3",
                "profile": "VATE-AL2-Verifier-Admission-v0.3",
                "receipt_type": "admission",
                "receipt_id": "admrec-negative-digest-001",
                "issued_at": "2026-07-01T00:00:00Z",
                "expires_at": "2026-07-01T00:10:00Z",
                "verifier": {"id": "did:web:verifier.example"},
                "request": {
                    "request_id": "areq-negative-digest-001",
                    "transaction_id": "txn-negative-digest-001",
                    "action": "commerce.purchase",
                    "input_hash": "sha-256:" + hex_digest,
                },
                "subject": {
                    "principal": "did:web:user.example",
                    "actor": "did:web:agent.example",
                    "runtime": "spiffe://agent.example/workload/purchase-agent",
                },
                "evidence": [
                    {
                        "type": "payment_authority",
                        "uri": "https://wallet.example/payment-authorities/negative",
                        "digest": {"alg": "md5", "value": "x"},
                        "verification": {
                            "result": "verified",
                            "checked_at": "2026-07-01T00:00:01Z",
                            "method": "negative-test",
                        },
                    }
                ],
                "policy": {
                    "policy_id": "merchant-purchase-al2",
                    "policy_version": "2026-07-01.1",
                    "policy_ref": "https://verifier.example/policies/merchant-purchase-al2/2026-07-01.1",
                    "policy_snapshot": {
                        "uri": "https://verifier.example/policies/merchant-purchase-al2/2026-07-01.1/snapshot",
                        "media_type": "application/json",
                        "digest": {"alg": "sha-256", "value": hex_digest},
                    },
                },
                "decision": {"outcome": "allow", "reason_codes": ["EVIDENCE_VERIFIED", "POLICY_MATCH"]},
            },
            "schemas/admission-receipt.schema.json",
        ),
        (
            "post-execution admission digest is not lowercase sha-256 hex",
            {
                "version": "vate-0.3",
                "profile": "VATE-AL2-Verifier-Admission-v0.3",
                "receipt_type": "post_execution",
                "receipt_id": "postrec-negative-digest-001",
                "issued_at": "2026-07-01T00:02:00Z",
                "issuer": {"id": "did:web:agent.example", "role": "runtime"},
                "admission": {
                    "receipt_id": "admrec-negative-digest-001",
                    "uri": "https://verifier.example/vate/admission-receipts/admrec-negative-digest-001",
                    "digest": {"alg": "md5", "value": "x"},
                    "decision": "allow",
                },
                "execution": {
                    "transaction_id": "txn-negative-digest-001",
                    "started_at": "2026-07-01T00:01:00Z",
                    "finished_at": "2026-07-01T00:02:00Z",
                    "effective_request_hash": "sha-256:" + hex_digest,
                    "runtime": "spiffe://agent.example/workload/purchase-agent",
                },
                "result": {
                    "outcome": "success",
                    "output_hash": "sha-256:" + hex_digest,
                    "side_effects": [],
                    "policy_violations": [],
                },
            },
            "schemas/post-execution-receipt.schema.json",
        ),
        (
            "implementation report without corpus manifest",
            {
                "version": "vate-implementation-report-2026-09",
                "profile": "VATE-AL2-Verifier-Admission-v0.3",
                "generated_at": "2026-07-01T00:00:00Z",
                "status": "pass",
                "implementation": {"name": "x", "type": "x", "version": "x", "language": "x"},
                "corpus": {
                    "name": "x",
                    "root": "x",
                    "case_count": 0,
                    "artifact_count": 0,
                    "digest": {"alg": "sha-256", "value": hex_digest},
                },
                "conformance_report": {
                    "uri": "x",
                    "media_type": "application/vate-conformance-report+json",
                    "digest": {"alg": "sha-256", "value": hex_digest},
                },
                "summary": empty_summary,
                "case_results": [],
            },
            "schemas/implementation-report.schema.json",
        ),
        (
            "implementation report case result without should_execute projection",
            {
                "version": "vate-implementation-report-2026-09",
                "profile": "VATE-AL2-Verifier-Admission-v0.3",
                "generated_at": "2026-07-01T00:00:00Z",
                "status": "pass",
                "implementation": {"name": "x", "type": "x", "version": "x", "language": "x"},
                "corpus": {
                    "name": "x",
                    "root": "x",
                    "case_count": 1,
                    "artifact_count": 1,
                    "digest": {"alg": "sha-256", "value": hex_digest},
                    "manifest": [{"path": "x", "sha256": hex_digest}],
                },
                "conformance_report": {
                    "uri": "x",
                    "media_type": "application/vate-conformance-report+json",
                    "digest": {"alg": "sha-256", "value": hex_digest},
                    "digest_basis": "json-sorted-no-whitespace",
                },
                "summary": {"total": 1, "passed": 1, "failed": 0, "skipped": 0},
                "case_results": [
                    {
                        "case_id": "x",
                        "expected_outcome": "allow",
                        "actual_outcome": "allow",
                        "pass": True,
                    }
                ],
            },
            "schemas/implementation-report.schema.json",
        ),
        (
            "implementation report mode counts without per-case artifact mode",
            {
                "version": "vate-implementation-report-2026-09",
                "profile": "VATE-AL2-Verifier-Admission-v0.3",
                "generated_at": "2026-07-01T00:00:00Z",
                "status": "pass",
                "implementation": {"name": "x", "type": "x", "version": "x", "language": "x"},
                "corpus": {
                    "name": "x",
                    "root": "x",
                    "case_count": 1,
                    "artifact_count": 1,
                    "digest": {"alg": "sha-256", "value": hex_digest},
                    "manifest": [{"path": "x", "sha256": hex_digest}],
                },
                "conformance_report": {
                    "uri": "x",
                    "media_type": "application/vate-conformance-report+json",
                    "digest": {"alg": "sha-256", "value": hex_digest},
                    "digest_basis": "json-sorted-no-whitespace",
                },
                "summary": {"total": 1, "passed": 1, "failed": 0, "skipped": 0},
                "artifact_mode_counts": {
                    "corpus-fixture-validation": 1,
                    "generated-receipts": 0,
                },
                "case_results": [
                    {
                        "case_id": "x",
                        "expected_outcome": "allow",
                        "actual_outcome": "allow",
                        "expected_should_execute": True,
                        "actual_should_execute": True,
                        "expected_primary_reason_code": "EVIDENCE_VERIFIED",
                        "actual_primary_reason_code": "EVIDENCE_VERIFIED",
                        "pass": True,
                    }
                ],
            },
            "schemas/implementation-report.schema.json",
        ),
        (
            "report bundle verification without status",
            {
                "version": "vate-report-bundle-verification-2026-09",
                "profile": "VATE-AL2-Verifier-Admission-v0.3",
                "checked_at": "2026-07-01T00:00:00Z",
                "summary": {"total": 0, "passed": 0, "failed": 0},
                "artifacts": {
                    "corpus": {
                        "root": "conformance/al2-vate-v0.3",
                        "digest": {"alg": "sha-256", "value": hex_digest},
                        "artifact_count": 0,
                    },
                    "conformance_report": {
                        "path": "reports/conformance.json",
                        "digest": {"alg": "sha-256", "value": hex_digest},
                        "digest_basis": "json-sorted-no-whitespace",
                    },
                    "implementation_report": {
                        "path": "reports/implementation.json",
                        "digest": {"alg": "sha-256", "value": hex_digest},
                        "digest_basis": "json-sorted-no-whitespace",
                    },
                },
                "checks": [],
            },
            "schemas/report-bundle-verification.schema.json",
        ),
    ]


def check_a2a_metadata_digest_values(validator) -> None:
    cases = (
        ("lowercase hex", "0123456789abcdef" * 4, True),
        ("short", "a" * 63, False),
        ("long", "a" * 65, False),
        ("trailing LF", "a" * 64 + "\n", False),
        ("trailing CR", "a" * 64 + "\r", False),
        ("trailing CRLF", "a" * 64 + "\r\n", False),
        ("trailing line separator", "a" * 64 + "\u2028", False),
        ("trailing paragraph separator", "a" * 64 + "\u2029", False),
        ("leading space", " " + "a" * 64, False),
        ("trailing space", "a" * 64 + " ", False),
        ("uppercase", "A" * 64, False),
        ("non-hex", "g" * 64, False),
        ("empty", "", False),
    )
    for kind in ("artifact", "evidence"):
        for label, value, accepted in cases:
            metadata = load_json(
                ROOT / "examples/a2a/metadata-admission-requested-with-signed-agent-card.json"
            )
            if kind == "artifact":
                reference = metadata["admission_request"]
                expected_path = ["admission_request", "digest", "value"]
            else:
                reference = metadata["evidence_refs"][0]
                expected_path = ["evidence_refs", 0, "digest", "value"]
            reference["digest"]["value"] = value
            errors = list(validator.iter_errors(metadata))
            if (not errors) != accepted:
                raise SystemExit(f"A2A {kind} digest {label}: unexpected schema acceptance")
            if any(list(error.path) != expected_path for error in errors):
                raise SystemExit(f"A2A {kind} digest {label}: rejected outside the digest value")


def check_exact_schema_tokens(validator_class) -> None:
    """Use the same token examples as Ajv, including terminal line separators."""
    cases = load_json(ROOT / "scripts/schema-token-cases.json")
    for case in cases["cases"]:
        node = load_json(ROOT / case["schema"])
        for component in case["pointer"].lstrip("/").split("/"):
            node = node[int(component)] if isinstance(node, list) else node[component]
        validator = validator_class(node)
        label = case["schema"] + case["pointer"]
        for value in cases["valid"][case["kind"]]:
            if not validator.is_valid(value):
                raise SystemExit(f"{label}: rejected valid token {value!r}")
            for suffix in cases["invalid_suffixes"]:
                if validator.is_valid(value + suffix):
                    raise SystemExit(f"{label}: accepted token suffix {suffix!r}")


def check_effect_summary(assessment, label):
    # Draft 2020-12 cannot express equality of arbitrary sibling arrays.
    execution = assessment["execution_effect_layer"]
    summary = assessment["deterministic_summary"]
    reported = execution["verified_effects"]
    if reported != summary["verified_effects"]:
        raise SystemExit(f"{label}: verified effects differ from the execution layer")
    for name, items in (
        ("verified_effects", reported),
        ("admitted_items", summary["admitted_items"]),
        ("missing_for_purpose", assessment["purpose_layer"]["missing_for_purpose"]),
    ):
        if items != sorted(items):
            raise SystemExit(f"{label}: {name} must be sorted")
    paths = [change["path"] for change in summary["narrowed_or_omitted"]]
    if len(paths) != len(set(paths)):
        raise SystemExit(f"{label}: duplicate change path")
    verified, admitted = set(reported), set(summary["admitted_items"])
    if summary["control_kind"] == "partial_scope_projection":
        prefix = "/target/requested_terms/"
        for path in paths:
            if path.startswith(prefix):
                segment = path.removeprefix(prefix)
                term = decode_json_pointer_segment(segment)
                if term is None or "/" in segment:
                    raise SystemExit(f"{label}: invalid term pointer {path!r}")
                if term in admitted or term in verified:
                    raise SystemExit(f"{label}: omitted term {term!r} is still admitted or verified")
    if not verified <= admitted:
        raise SystemExit(f"{label}: verified effects exceed the admitted scope")
    if execution["pass"] is True and execution["outcome"] == "success" and verified != admitted:
        raise SystemExit(f"{label}: success requires all admitted items")


def attenuation_boundary_assessments():
    """Generate assessments with the same issuer and assessor as the fixed bundles."""
    spec = importlib.util.spec_from_file_location("_attenuation_examples", ATTENUATION_CONTROL / "run_examples.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("attenuation examples unavailable")
    examples = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(examples)
    bundles = dict(examples.examples())

    def assess(bundle, **updates):
        selected = examples.ac.reference(examples.ac.encode(bundle["admission_request"]))
        return examples.assess({**bundle, **updates}, selected)

    order = bundles["guardrail-cap-narrow"]
    held = bundles["substantive-term-hold"]
    disclosure = bundles["partial-disclosure-accepted"]
    held_post = examples.post(held["admission_receipt"], held["effective"], [])
    yield "omitted inputs", assess(held, caller_policy=None, purpose_requirements=None)
    yield "invalid requirements", assess(order, purpose_requirements={"needed_terms": []})
    yield "invalid policy", assess(order, caller_policy={"accept_partial": 1})
    yield "closed gate", assess(held, post_execution_receipt=held_post, caller_policy=None)
    yield "both gates closed", assess(held, post_execution_receipt=held_post)
    yield "caller declined", assess(disclosure, caller_policy=bundles["partial-disclosure-declined"]["caller_policy"])
    for outcome in ("partial_success", "failed", "cancelled"):
        post = examples.post(order["admission_receipt"], order["effective"], [])
        post["result"]["outcome"] = outcome
        yield outcome, assess(order, post_execution_receipt=post)

    # Exercise all four envelope slots and a projection that also narrows the envelope.
    operation = examples.operation("commerce.order", {"fee/bearer~1": "buyer", "fee/bearer/": "seller"},
                                   max_amount=examples.usd("10"), tool_allowlist=["read", "buy"],
                                   target_resource="*", expires_at=examples.END)
    limits = {"max_amount": examples.usd("5"), "tool_allowlist": ["buy"],
              "target_resource": operation["target"]["resource"], "expires_at": examples.START}
    terms = ["fee/bearer~1", "fee/bearer/"]

    def limited(supported):
        return examples.bundle(operation, {"supported_terms": supported, "constraints": limits},
                               examples.CALLER, {"needed_terms": terms})

    yield "four limits", limited(terms)["assessment"]
    projected = limited(["fee/bearer/"])
    yield "escaped omission", projected["assessment"]
    policy = {"required_fields": ["sales"], "required_terms": terms}
    yield "all decline reasons", assess(projected, caller_policy=policy)


def assessment_contradictions(validator, rejected, generated):
    def assessment(name):
        return load_json(ATTENUATION_CONTROL / f"examples/{name}.json")["assessment"]

    # Swap entire well-formed layers to isolate cross-layer contradictions.
    denied = assessment("no-fields-denied")
    held = assessment("substantive-term-hold")
    allowed = assessment("permitted-fields-allow")
    narrowed = assessment("guardrail-cap-narrow")
    projected = assessment("partial-disclosure-accepted")
    declined = assessment("partial-disclosure-declined")
    unverified = assessment("unapplied-term-raw-echo-trap")
    unmet = assessment("partial-disclosure-purpose-split")["purpose_layer"]
    unchecked = rejected["purpose_layer"]

    def with_paths(report, *paths):
        summary = report["deterministic_summary"]
        changes = [dict(summary["narrowed_or_omitted"][0], path=path) for path in paths]
        return dict(report, deterministic_summary=dict(summary, narrowed_or_omitted=changes))

    # A hold can contain either kind of path, so only the path grammar rejects these.
    for path in ("/constraints/", "/constraints/approval", "/constraints/tool_allowlist/0",
                 "/constraints/max_amount/currency", "/constraints/expires_at\n", "/target/",
                 "/target/requested_fields/", "/target/requested_fields/-1", "/target/requested_terms/"):
        yield with_paths(held, path)
    validator.validate(with_paths(narrowed, "/constraints/max_amount/value"))
    validator.validate(with_paths(projected, "/target/requested_fields"))
    yield with_paths(narrowed, "/target/requested_fields/0")
    yield with_paths(projected, "/constraints/tool_allowlist")
    limits = generated["four limits"]["deterministic_summary"]["narrowed_or_omitted"]
    yield with_paths(narrowed, *(item["path"] for item in limits), "/constraints/max_amount/value")

    for report, codes in (
        (denied, ["CALLER_PARTIAL_SCOPE_DISALLOWED"]),
        (denied, ["ADMISSION_DENIED", "OTHER"]),
        (held, ["ADMISSION_DENIED"]),
        (held, ["FRESH_PERMIT_REQUIRED", "OTHER"]),
        (declined, []),
        (declined, ["CALLER_REQUIRED_FIELD_OMITTED", "OTHER"]),
    ):
        yield dict(report, caller_acceptance_layer=dict(report["caller_acceptance_layer"], reason_codes=codes))

    gate_code = "POST_EXEC_ADMISSION_NOT_EXECUTABLE"
    caller_code = "POST_EXEC_CALLER_ACCEPTANCE_VIOLATED"
    for report, codes in (
        (unverified, [gate_code]),
        (unverified, [caller_code]),
        (generated["closed gate"], ["OTHER"]),
        (generated["closed gate"], [gate_code, caller_code]),
        (generated["both gates closed"], [caller_code]),
        (generated["both gates closed"], [gate_code]),
        (generated["caller declined"], ["OTHER"]),
        (generated["caller declined"], [caller_code, gate_code]),
    ):
        yield dict(report, execution_effect_layer=dict(report["execution_effect_layer"], reason_codes=codes))

    for layer in ("caller_acceptance_layer", "execution_effect_layer", "purpose_layer"):
        yield {**rejected, layer: dict(rejected[layer], reason_codes=["UNEXPECTED"])}
    yield dict(rejected, purpose_layer=denied["purpose_layer"])

    for source in (denied, held, allowed, narrowed, projected):
        pending = dict(source, execution_effect_layer=held["execution_effect_layer"], purpose_layer=unchecked,
                       deterministic_summary=dict(source["deterministic_summary"], verified_effects=[]))
        validator.validate(pending)
        for other in (denied, held, allowed, narrowed, projected, declined):
            swapped = dict(pending, caller_acceptance_layer=other["caller_acceptance_layer"])
            if other is source or (other is declined and source["admission_layer"]["verifier_gate_open"]):
                validator.validate(swapped)
            else:
                yield swapped
        for caller in (rejected["caller_acceptance_layer"],
                       {"status": "invalid_policy", "pass": False, "caller_should_execute": False,
                        "reason_codes": ["INVALID_CALLER_POLICY"]}):
            validator.validate(dict(pending, caller_acceptance_layer=caller))

    for purpose in (allowed["purpose_layer"], unmet, unverified["purpose_layer"]):
        yield dict(declined, purpose_layer=purpose)
    for purpose in (allowed["purpose_layer"], unmet, denied["purpose_layer"], unchecked,
                    dict(unchecked, reason_codes=["OTHER"]),
                    dict(unchecked, reason_codes=["EXECUTION_UNVERIFIED", "OTHER"]),
                    {**unchecked, "status": "invalid_requirements", "pass": False, "reason_codes": ["INVALID"]}):
        yield dict(unverified, purpose_layer=purpose)
    for outcome in ("success", "partial_success", "failed", "cancelled"):
        effects = [] if outcome in ("failed", "cancelled") else allowed["execution_effect_layer"]["verified_effects"]
        checked = dict(allowed, execution_effect_layer=dict(allowed["execution_effect_layer"],
                                                           outcome=outcome, verified_effects=effects),
                       deterministic_summary=dict(allowed["deterministic_summary"], verified_effects=effects),
                       purpose_layer=unchecked)
        validator.validate(checked)
        yield dict(checked, purpose_layer=denied["purpose_layer"])
        yield dict(checked, purpose_layer=unverified["purpose_layer"])


def check_effect_summary_negatives(validator, assessment, projected):
    execution, summary = assessment["execution_effect_layer"], assessment["deterministic_summary"]
    subset = execution["verified_effects"][:1]
    partial = dict(assessment, execution_effect_layer=dict(execution, outcome="partial_success", verified_effects=subset),
                   deterministic_summary=dict(summary, verified_effects=subset))
    validator.validate(partial)
    check_effect_summary(partial, "valid partial report")

    def with_summary(report, **updates):
        return dict(report, deterministic_summary={**report["deterministic_summary"], **updates})

    def with_effects(report, items):
        return dict(report, execution_effect_layer=dict(report["execution_effect_layer"], verified_effects=items),
                    deterministic_summary=dict(report["deterministic_summary"], verified_effects=items))

    changes = projected["deterministic_summary"]["narrowed_or_omitted"]
    purpose = projected["purpose_layer"]
    omitted = "fee/bearer~1"
    restored = sorted([*projected["deterministic_summary"]["admitted_items"], omitted])
    cases = [
        ("verified effects differ", with_summary(assessment, verified_effects=subset)),
        ("exceed the admitted scope", with_effects(partial, ["outside"])),
        ("success requires all", with_effects(assessment, subset)),
        ("verified_effects must be sorted", with_effects(assessment, execution["verified_effects"][::-1])),
        ("admitted_items must be sorted", with_summary(assessment, admitted_items=summary["admitted_items"][::-1])),
        ("missing_for_purpose must be sorted", dict(projected, purpose_layer=dict(
            purpose, missing_for_purpose=purpose["missing_for_purpose"][::-1]))),
        ("duplicate change path", with_summary(
            projected, narrowed_or_omitted=[*changes, dict(changes[0], reason_code="OTHER")])),
        ("omitted term", with_summary(projected, admitted_items=restored)),
        ("omitted term", with_effects(dict(projected, execution_effect_layer=partial["execution_effect_layer"],
                                           purpose_layer=partial["purpose_layer"]), [omitted])),
    ]
    for segment in ("fee~2bearer", "fee/bearer"):
        invalid = dict(changes[0], path="/target/requested_terms/" + segment)
        cases.append(("invalid term pointer", with_summary(projected, narrowed_or_omitted=[invalid])))
    for expected, example in cases:
        validator.validate(example)
        try:
            check_effect_summary(example, "inconsistent effects")
        except SystemExit as exc:
            if expected not in str(exc):
                raise
        else:
            raise SystemExit(f"attenuation-control accepted contradictory effect summary: {expected}")
    return len(cases)


def check_lineage_comparison(validators):
    cli = ATTENUATION_CONTROL / "lineage_comparison.py"
    command = [sys.executable, "-I", "-B", "-S", str(cli)]
    subprocess.run([*command, "--check"], check=True)
    readers = json.loads(subprocess.check_output(command))
    validators["comparison-report"].validate(readers)
    cases = load_json(ATTENUATION_CONTROL / "comparisons/scenarios.json")["cases"]
    key = "C04"
    permit = cases[key]["permit"]
    ref = permit["resolves_hold_receipt_ref"]
    validators["permit"].validate({k: v for k, v in permit.items() if k != "approved_max_amount"})
    negatives = 0
    for edit in ({"extra": True}, {"principal": ""}, {"contract": "other"},
                 {"approved_operation_hash": permit["approved_operation_hash"] + "\n"},
                 {"issued_at": "2026-02-29T00:00:00Z"}, {"expires_at": "2026-12-26T10:05:00.0000001Z"},
                 {"approved_max_amount": {"value": "1.000000000", "currency": "USD"}},
                 {"approved_max_amount": {"value": True, "currency": "USD"}},
                 {"resolves_hold_receipt_ref": {**ref, "extra": None}},
                 {"resolves_hold_receipt_ref": {**ref, "digest": {**ref["digest"], "extra": 1}}}):
        if validators["permit"].is_valid({**permit, **edit}):
            raise SystemExit(f"permit schema accepted invalid {next(iter(edit))}")
        negatives += 1
    for field in sorted(permit.keys() - {"approved_max_amount"}):
        if validators["permit"].is_valid({k: v for k, v in permit.items() if k != field}):
            raise SystemExit(f"permit schema accepted missing {field}")
        negatives += 1

    report = load_json(ATTENUATION_CONTROL / "comparisons/expected-comparison.json")
    # Exercise both submission shapes against the actual reader selection.
    inputs = json.loads(subprocess.check_output([*command, "--inputs"]))["cases"]
    if inputs.keys() != cases.keys():
        raise SystemExit("lineage input case set differs from scenarios")
    lineage_fields = {"permit_bytes", "authorized_permit_ref", "prior_admission_receipt_bytes",
                      "prior_artifacts", "prior_expected_admission_request_ref", "prior_attempt_state"}
    sample = readers["cases"][key]["lineage_layer"]
    for name, fields in inputs.items():
        linked = bool(lineage_fields & fields.keys())
        for source in (readers, report):
            negative = deepcopy(source)
            row = negative["cases"][name]
            reader = row.get("vate", row)
            if isinstance(reader["lineage_layer"], dict) != linked:
                raise SystemExit(f"{name}: lineage layer disagrees with inputs")
            reader["lineage_layer"] = None if linked else sample
            if validators["comparison-report"].is_valid(negative):
                raise SystemExit(f"{name}: comparison schema accepted inconsistent lineage")
            negatives += 1
    # A valid partial projection cannot be the successor that resolves a hold.
    partial = readers["cases"]["C01"]["assessment"]
    negative = deepcopy(readers)
    negative["cases"][key]["assessment"] = partial
    if validators["comparison-report"].is_valid(negative):
        raise SystemExit("reader schema accepted a partial projection as a resolved hold")
    negatives += 1
    for path, value in (
        (("extra",), True), (("cases", "extra"), report["cases"][key]),
        (("cases", key, "plain_ledger_full", "should_execute"), 1),
        (("cases", key, "plain_ledger_conventional", "should_execute"), False),
        (("cases", "C05", "decision", "should_execute"), True),
        (("cases", "C14", "decision", "should_execute"), True),
        (("cases", key, "vate", "assessment"), partial),
        (("cases", "C13", "decision", "purpose_satisfied"), False),
        (("summary", "plain_ledger_conventional", "false_rejections"), -1),
        (("cases", key, "plain_ledger_conventional", "required_additional_observation"), []),
        (("cases", key, "vate", "lineage_layer", "reason_codes"), ["NOT_A_HOLD"]),
        (("cases", key, "vate", "lineage_layer", "pass"), False),
        (("cases", key, "vate", "lineage_layer", "lineage_status"), "unknown"),
        (("cases", key, "vate", "assessment", "admission_layer", "verifier_gate_open"), False),
    ):
        negative = deepcopy(report)
        parent = negative
        for field in path[:-1]:
            parent = parent[field]
        parent[path[-1]] = value
        if validators["comparison-report"].is_valid(negative):
            raise SystemExit(f"comparison schema accepted invalid {'.'.join(path)}")
        negatives += 1
    print(f"lineage comparison: {len(cases)} reader results, {negatives} permit and report schema negatives")


def check_attenuation_control(validator_class, format_checker) -> None:
    # Byte equality covers generated and stored bundles, including intentional
    # effect mismatches whose AL2 records must still be structurally valid.
    subprocess.run([sys.executable, "-I", "-B", "-S", str(ATTENUATION_CONTROL / "run_examples.py"), "--check"],
                   check=True)
    validators = {}
    for path in sorted((ATTENUATION_CONTROL / "schemas").glob("*.schema.json")):
        schema = load_json(path)
        validator_class.check_schema(schema)
        validators[path.name.split(".")[0]] = validator_class(schema, format_checker=format_checker)
        for key in ("change", "decision"):
            if key in schema.get("$defs", {}):
                validators[key] = validator_class(schema["$defs"][key], format_checker=format_checker)
    count = 0
    for label, value, schema in attenuation_example_pairs():
        error = next(validator_class(schema, format_checker=format_checker).iter_errors(value), None)
        if error:
            raise SystemExit(f"{label} failed strict validation at {error.json_path}: {error.message}")
        if label.endswith("/assessment"):
            check_effect_summary(value, label)
        count += 1

    generated = dict(attenuation_boundary_assessments())
    for label, report in generated.items():
        if not report["admission_layer"]["pass"]:
            raise SystemExit(f"{label}: generated admission failed")
        validators["assessment"].validate(report)
        check_effect_summary(report, label)

    cap = load_json(ATTENUATION_CONTROL / "examples/guardrail-cap-narrow.json")
    fields = load_json(ATTENUATION_CONTROL / "examples/partial-disclosure-accepted.json")["original"]
    original = cap["original"]
    binding = cap["admission_receipt"]["attenuation_control"]
    assessment = cap["assessment"]
    held = load_json(ATTENUATION_CONTROL / "examples/substantive-term-hold.json")["assessment"]
    declined = load_json(ATTENUATION_CONTROL / "examples/partial-disclosure-declined.json")["assessment"]
    summary = assessment["deterministic_summary"]
    execution = assessment["execution_effect_layer"]
    unchecked = {"status": "not_checked", "pass": None, "reason_codes": []}
    negatives = [
        ("operation", dict(original, unexpected=True)),
        ("operation", dict(original, action="information.disclose")),
        ("operation", dict(original, target=dict(original["target"], resource="*"))),
        ("operation", dict(original, constraints={"tool_allowlist": ["a", "a"]})),
        ("operation", dict(original, constraints={"tool_allowlist": ["a"], "expires_at": "2026-12-31"})),
        ("binding", dict(binding, control_kind="denied")),
        ("binding", {k: v for k, v in binding.items() if k != "effective_ref"}),
        ("binding", dict(binding, original_ref=dict(binding["original_ref"], uri=binding["original_ref"]["uri"] + "\n"))),
        ("caller-policy", {"accept_partial": 1}),
        ("caller-policy", {"required_terms": ["date", "date"]}),
        ("caller-policy", {"required_fields": [""]}),
        ("caller-policy", {"ignore_omitted": True}),
        ("assessment", dict(assessment, admission_layer=dict(assessment["admission_layer"], verifier_gate_open=False))),
        ("assessment", dict(assessment, deterministic_summary=dict(
            assessment["deterministic_summary"], human_summary_authoritative=True))),
        ("assessment", dict(assessment, caller_acceptance_layer=dict(
            assessment["caller_acceptance_layer"], caller_should_execute=False))),
        ("assessment", dict(held, caller_acceptance_layer=assessment["caller_acceptance_layer"])),
        ("assessment", dict(held, caller_acceptance_layer=dict(unchecked, caller_should_execute=None),
            execution_effect_layer=execution, deterministic_summary=dict(
                held["deterministic_summary"], verified_effects=execution["verified_effects"]))),
        ("assessment", dict(assessment, caller_acceptance_layer=declined["caller_acceptance_layer"])),
        ("assessment", dict(held, deterministic_summary=dict(
            held["deterministic_summary"], verified_effects=["quantity"]))),
    ]
    for outcome in ("failed", "cancelled"):
        negatives.append(("assessment", dict(assessment, execution_effect_layer=dict(execution, outcome=outcome))))
    for key, value in (("outcome", "deny"), ("control_kind", "partial_scope_projection"),
                       ("gate_status", "closed"), ("verified_effects", [])):
        negatives.append(("assessment", dict(assessment, deterministic_summary={**summary, key: value})))
    rejected = dict(held,
                    admission_layer={**held["admission_layer"], "pass": False, "reason_codes": ["SCHEMA_INVALID"],
                                     "control_kind": None, "outcome": None},
                    caller_acceptance_layer=dict(unchecked, caller_should_execute=None),
                    purpose_layer=dict(unchecked, purpose_status="not_checked", missing_for_purpose=[]),
                    deterministic_summary=dict(summary, control_kind=None, outcome=None, gate_status="not_checked",
                                               admitted_items=[], narrowed_or_omitted=[], verified_effects=[]))
    validators["assessment"].validate(rejected)
    negatives.extend(("assessment", report)
                     for report in assessment_contradictions(validators["assessment"], rejected, generated))
    for layer, value in (
        ("caller_acceptance_layer", held["caller_acceptance_layer"]),
        ("purpose_layer", held["purpose_layer"]),
        ("execution_effect_layer", {"pass": False, "reason_codes": ["SCHEMA_INVALID"],
                                    "verified_effects": [], "status": "checked"}),
        ("deterministic_summary", dict(rejected["deterministic_summary"], gate_status="closed")),
        ("deterministic_summary", dict(rejected["deterministic_summary"], outcome="deny")),
    ):
        negatives.append(("assessment", {**rejected, layer: value}))
    edit = cap["admission_receipt"]["attenuation"]["changes"][0]
    for invalid in (dict(edit, extra=True), dict(edit, op="remove"), dict(edit, reason_visibility="withheld"),
                    dict(edit, reason_withheld=True), {key: value for key, value in edit.items() if key != "to"}):
        negatives.append(("change", invalid))
    for code in ("A\n", "_A", "0CODE", "free text", "A-B"):
        change = dict(summary["narrowed_or_omitted"][0], reason_code=code)
        negatives.extend([("change", dict(edit, reason_code=code)), ("decision", {"reason_codes": [code]}),
                          ("assessment", dict(assessment, deterministic_summary=dict(
                              summary, narrowed_or_omitted=[change])))])
    for values in ([], ["x", "x"], [str(n) for n in range(65)]):
        negatives.append(("operation", dict(fields, target=dict(fields["target"], requested_fields=values))))
    for terms in ({}, {"quantity": True}, {"flag": 9007199254740992}, {"x": []}, {str(i): i for i in range(33)},
                  {"amount": 25}, {"amount": "25"}, {"amount": True}, {"deadline": "tomorrow"},
                  {"deadline": ""}, {"expires_at": ""}):
        negatives.append(("operation", dict(original, target=dict(original["target"], requested_terms=terms))))
    for scope in ("store:*", "**", "*/record", "store:42/*/record", "store:42/**", "*\n", "store:42/*\n"):
        negatives.append(("operation", dict(original, constraints=dict(original["constraints"], target_resource=scope))))
    negatives.append(("operation", dict(original, constraints=dict(original["constraints"], expires_at=""))))
    for scope in ("*", "store:42/*", original["target"]["resource"]):
        validators["operation"].validate(dict(original, constraints=dict(original["constraints"], target_resource=scope)))
    for value in (1, "-1", "00", "1e2", "1\n", "1.000000001", "1000000000000000000"):
        cap_value = {"currency": "USD", "value": value}
        negatives.append(("operation", dict(original, constraints=dict(original["constraints"], max_amount=cap_value))))
    for index, (name, invalid) in enumerate(negatives):
        if validators[name].is_valid(invalid):
            raise SystemExit(f"attenuation-control {name} accepted negative example {index}")
    permitted = load_json(ATTENUATION_CONTROL / "examples/permitted-fields-allow.json")["assessment"]
    semantic = check_effect_summary_negatives(validators["assessment"], permitted, generated["escaped omission"])
    check_lineage_comparison(validators)
    print(f"attenuation-control: {count} schema checks, {len(generated)} generated assessments, "
          f"{len(negatives)} schema negatives, {semantic} semantic negatives")


def check_unused_expiry_handoff(validator_class, format_checker):
    validators = {}
    for name, schema in handoff_schemas().items():
        validator_class.check_schema(schema)
        validators[name] = validator_class(schema, format_checker=format_checker)
    positive = negative = 0

    def accept(name, obj):
        nonlocal positive
        validators[name].validate(obj)
        positive += 1

    def reject(name, obj, label):
        nonlocal negative
        if validators[name].is_valid(obj):
            raise SystemExit(f"handoff {name} accepted negative example: {label}")
        negative += 1

    for _, obj, name in handoff_example_pairs():
        accept(name, obj)
    command = [sys.executable, "-I", "-B", "-S"]
    cli = command + [str(UNUSED_HANDOFF / "handoff_comparison.py")]
    subprocess.run([*command, str(UNUSED_HANDOFF / "run_examples.py"), "--check"], check=True)
    subprocess.run([*cli, "--check"], check=True)
    external = json.loads(subprocess.check_output(cli))
    accept("external-reader-results", external)

    # The generator also exercises the semantic reader on every mutation.
    vectors = json.loads(subprocess.check_output([*command, str(UNUSED_HANDOFF / "parity_vectors.py")]))
    for row in vectors["valid"] + vectors["matrix"]:
        accept("scenario-input", row["input"])
        accept("assessment", row["expected"])
    for row in vectors["invalid"]:
        # Key uniqueness across distinct objects and cross-references need a reader.
        if row["name"] in ("duplicate-attempt", "duplicate-route", "bad-target"):
            continue
        reject("scenario-input", row["input"], row["name"])

    root = UNUSED_HANDOFF / "comparisons"
    cases = load_json(root / "scenarios.json")["cases"]
    report = load_json(root / "expected-comparison.json")
    for name, obj in (("scenario-input", cases["U01"]), ("assessment", report["cases"]["U01"]["VATE"]),
                      ("comparison-report", report), ("external-reader-results", external)):
        reject(name, {**obj, "extra": False}, "unknown field")
        for field in obj:
            reject(name, {k: v for k, v in obj.items() if k != field}, "missing " + field)
    for key, changes in (
        ("U01", {"decision": "proceed_transfer"}), ("U01", {"should_dispatch": False}),
        ("U01", {"scope_note": "global"}), ("U02", {"reason_codes": []}),
        ("U02", {"recommended_next_step": "dispatch"}), ("U08", {"transition_kind": "transfer_to_operator_b"}),
        ("U07", {"reason_codes": ["PRIOR_SLOT_OUTCOME_UNKNOWN\n"]}),
        ("U08", {"attempt_assessments": []}),
    ):
        reject("assessment", {**report["cases"][key]["VATE"], **changes}, str(changes))
    for key, changes in (
        ("U01", {"cleared_for_successor": False}), ("U02", {"authority_state": "active_unclaimed"}),
        ("U02", {"reason_codes": []}), ("U05", {"cleared_for_successor": True}),
        ("U07", {"effective_expires_at": "2027-02-30T10:00:00Z"}), ("U08", {"extra": 0}),
        ("U08", {"authority_state": "clock_unconfirmed", "reason_codes": ["CLOCK_OBSERVATION_NOT_FENCED"]}),
    ):
        altered = deepcopy(report)
        altered["cases"][key]["VATE"]["attempt_assessments"][0].update(changes)
        reject("assessment", altered["cases"][key]["VATE"], str(changes))
        reject("comparison-report", altered, str(changes))
    for name, obj in (("comparison-report", report), ("external-reader-results", external)):
        bad = deepcopy(obj)
        del bad["cases"]["U16"]
        reject(name, bad, "missing case")
        bad["cases"]["U17"] = obj["cases"]["U16"]
        reject(name, bad, "wrong case ID")
    for changes in ({"decision": True}, {"decision": "proceed"}, {"extra": True},
                    {"reason_codes": ["A", "A"]}, {"reason_codes": ["OTHER\n"]}):
        bad = deepcopy(external)
        bad["cases"]["U08"].update(changes)
        reject("external-reader-results", bad, str(changes))
    recovery = deepcopy(report["cases"]["U08"]["VATE"])
    conflict = deepcopy(report["cases"]["U06"]["VATE"]["attempt_assessments"][0])
    recovery["attempt_assessments"].append({**conflict, "attempt_id": "earlier"})
    reject("assessment", recovery, "recovery with a second claimed slot")
    for count in (True, -1, 17, 0.5):
        bad = deepcopy(report)
        bad["summary"]["L-Full"]["match_count"] = count
        reject("comparison-report", bad, f"match_count={count}")
    for reader in report["summary"]:
        bad = deepcopy(report)
        bad["summary"][reader]["match_count"] -= 1
        try:
            check_handoff_summary(bad)
        except RuntimeError:
            negative += 1
        else:
            raise SystemExit(f"handoff accepted incorrect {reader} totals")
    print(f"unused-expiry-handoff: {positive} positive checks, {negative} negative checks, "
          f"{len(vectors['valid'])} live assessments plus {len(vectors['matrix'])} combinations")


def check_workflow_requirement_rows(assessment):
    selected = [r["requirement_id"] for r in assessment["selection_snapshot"]["requirements"]]
    emitted = [r["requirement_id"] for r in assessment["requirements"]]
    if emitted != selected or len(set(selected)) != len(selected):
        raise RuntimeError(f"workflow requirement IDs differ or repeat: selected={selected}, emitted={emitted}")


def check_recipient_workflow(validator_class, format_checker):
    validators = {}
    for name, schema in workflow_schemas().items():
        validator_class.check_schema(schema)
        validators[name] = validator_class(schema, format_checker=format_checker)
    receipts = {kind: validator_class(load_json(ROOT / "schemas" / (kind + "-receipt.schema.json")),
                                      format_checker=format_checker)
                for kind in ("admission", "post-execution")}
    positive = negative = 0
    samples = {}
    for label, obj, name in workflow_example_pairs():
        validators[name].validate(obj)
        positive += 1
        samples[name, label] = obj
        if name == "assessment":
            check_workflow_requirement_rows(obj)
        elif name == "scenario":
            for saved in obj["prior_saved_reports"]:
                check_workflow_requirement_rows(saved)
            for event in obj["deliveries"]:
                receipt = json.loads(obj["objects"][event["payload_sha256"]])
                receipts[event["record_kind"].replace("_", "-")].validate(receipt)
                positive += 1
        elif name == "comparison-report":
            for case in obj["cases"].values():
                check_workflow_requirement_rows(case["VATE"])

    def reject(name, obj):
        nonlocal negative
        if validators[name].is_valid(obj):
            raise SystemExit(f"workflow {name} accepted a negative mutation")
        negative += 1

    scenario = samples["scenario", "W01"]
    for key, value in (("inventory_state", "assumed"), ("included_delivery_count", True),
                       ("verifier_capabilities", {"enabled_algorithms": ["none"]}), ("revision_basis_digest", "0"*64)):
        reject("scenario", dict(scenario, current_revision={**scenario["current_revision"], key: value}))
    for extra in ({"jwk_akp_pub": "A"*2603}, {"alg": "unknown"}):
        bad = deepcopy(scenario)
        bad["current_revision"]["authority_policy"]["verification_keys"][0].update(extra)
        reject("scenario", bad)
    bad = deepcopy(samples["scenario", "W15"])
    bad["current_revision"]["revision_basis_digest"] = None
    reject("scenario", bad)
    bad = deepcopy(samples["scenario", "W15"])
    del bad["prior_saved_reports"][0]["selection_snapshot"]["revision_basis_digest"]
    reject("scenario", bad)
    bad = deepcopy(samples["assessment", "W01"])
    bad.update(archive_integrity=dict(ok=False, reason="HISTORICAL_REPORT_TAMPERED"),
               review_disposition="historical_integrity_failed")
    validators["assessment"].validate(bad)
    positive += 1
    del bad["selection_snapshot"]["revision_basis_digest"]
    reject("assessment", bad)

    report = samples["comparison-report", "expected-workflow-comparison.json"]

    def reject_assessment(label, changed):
        reject("assessment", changed)
        reject("scenario", dict(samples["scenario", "W15"], prior_saved_reports=[changed]))
        embedded = deepcopy(report)
        embedded["cases"][label]["VATE"] = changed
        reject("comparison-report", embedded)

    # Keep the decisive row so that JSON Schema still accepts each mutation.
    for label, indices in (("W04", [1]), ("W13", [1]), ("W02", [0, 2, 3]), ("W01", [1, 0]), ("W01", [0, 0])):
        original = samples["assessment", label]
        bad = dict(original, requirements=[original["requirements"][i] for i in indices])
        validators["assessment"].validate(bad)
        try:
            check_workflow_requirement_rows(bad)
        except RuntimeError:
            negative += 1
        else:
            raise SystemExit(f"workflow {label} accepted requirement rows {indices}")

    # W04 has a source and an unassessed proof. Model the preceding stop
    # before mutating one nullable field at a time at each verification stage.
    missing_proof = deepcopy(samples["assessment", "W04"])
    row = missing_proof["requirements"][1]
    row["primary_reason"] = "MISSING_PROOF"
    row["signature"].update(reason="MISSING_PROOF", proof_sha256=None, claimed_alg=None, key_sha256=None)
    validators["assessment"].validate(missing_proof)
    positive += 1
    for label, original in (("W13", samples["assessment", "W13"]), ("W04", missing_proof),
                            ("W04", samples["assessment", "W04"])):
        for field in ("source_sha256", "proof_sha256", "claimed_alg", "key_sha256",
                      "canonical_sha256", "signing_input_sha256"):
            bad = deepcopy(original)
            signature = bad["requirements"][1]["signature"]
            signature[field] = None if signature[field] is not None else ("ES256" if field == "claimed_alg" else "0"*64)
            reject_assessment(label, bad)
    for field, value in (("evaluator_changed_from_previous", True), ("policy_changed_from_previous", True),
                         ("previous_disposition", "awaiting_records")):
        bad = deepcopy(samples["assessment", "W01"])
        bad["history_summary"][field] = value
        reject_assessment("W01", bad)

    tiers = validators["assessment"].schema["$defs"]["disposition"]["enum"]
    for label, expected in zip(("W16", "W08", "W10", "W04", "W12", "W13", "W01"), tiers, strict=True):
        original = samples["assessment", label]
        if original["review_disposition"] != expected:
            raise SystemExit(f"workflow {label} no longer covers {expected}")
        for wrong in tiers:
            if wrong != expected:
                reject("assessment", dict(original, review_disposition=wrong))
        wrong = tiers[(tiers.index(expected) + 1) % len(tiers)]
        reject_assessment(label, dict(original, review_disposition=wrong))

    for label, index, field, value in (
        ("W01", 0, "linkage_reason", "UNKNOWN_REASON"),
        ("W01", 0, "receipt_linkage", "not_assessed"),
        ("W02", 0, "receipt_linkage", "mismatch"),
        ("W02", 1, "coverage_reason", "UNKNOWN_ARRIVAL_TIME"),
        ("W02", 1, "event_id", "new-event"),
        ("W01", 0, "event_id", None),
        ("W01", 1, "coverage_reason", "REQUIRED_RECORD_MISSING"),
        ("W01", 0, "primary_reason", "ADMISSION_HELD_FOR_NEW_PERMIT"),
        ("W01", 0, "primary_reason", "UNKNOWN_REASON"),
        ("W03", 1, "primary_reason", "NO_MATCHING_GRANT"),
        ("W03", 1, "signature.claimed_alg", "ML-DSA-65"),
        ("W04", 1, "signature.status", "invalid"),
        ("W04", 1, "primary_reason", "MISSING_PROOF"),
        ("W05", 0, "issuer_authority.reason", "AUTHORIZED_GRANT"),
        ("W08", 2, "primary_reason", "PREDECESSOR_ALREADY_ACCEPTED"),
        ("W10", 1, "receipt_linkage", "matched"),
        ("W12", 2, "primary_reason", "DUE_TIME_NOT_PASSED"),
        ("W13", 1, "timeliness", "missing"),
        ("W14", 1, "primary_reason", "LINKAGE_MATCHED"),
    ):
        changed = deepcopy(samples["assessment", label])
        target = changed["requirements"][index]
        if "." in field:
            parent, field = field.split(".")
            target = target[parent]
        target[field] = value
        reject_assessment(label, changed)
    bad = deepcopy(samples["external-results", "external"])
    bad["cases"]["W01"]["requirement_reasons"]["A-admission"] = "UNKNOWN_REASON"
    reject("external-results", bad)
    for name, item in (("scenario", scenario), ("assessment", original), ("comparison-report", report),
                       ("external-results", samples["external-results", "external"])):
        reject(name, dict(item, unexpected=True))
    external = samples["external-results", "external"]
    for field in ("report_sha256", "requirement_reasons"):
        for case in external["cases"].values():
            del case[field]
        validators["external-results"].validate(external)
        positive += 1
    for change in (dict(report_sha256="bad"), dict(requirement_reasons={}), dict(review_disposition="ok")):
        bad = deepcopy(external)
        bad["cases"]["W01"].update(change)
        reject("external-results", bad)
    del external["cases"]["W16"]
    reject("external-results", external)
    for script in ("run_workflow_examples.py", "workflow_comparison.py"):
        subprocess.run([sys.executable, "-I", "-B", "-S", str(RECIPIENT_WORKFLOW / script), "--check"], check=True)
    print(f"recipient-workflow: {positive} positive checks, {negative} negative checks")


def check_receiver_selection(validator_class, format_checker):
    validators = {}
    for name, schema in receiver_schemas().items():
        validator_class.check_schema(schema)
        validators[name] = validator_class(schema, format_checker=format_checker)
    positive = negative = 0

    def accept(name, value):
        nonlocal positive
        validators[name].validate(value)
        positive += 1

    def reject(name, value, label):
        nonlocal negative
        if validators[name].is_valid(value):
            raise SystemExit(f"receiver {name} accepted {label}")
        negative += 1

    for _, obj, name in receiver_example_pairs():
        accept(name, obj)
    command = [sys.executable, "-I", "-B", "-S"]
    cli = command + [str(RECEIVER_SELECTION / "selection_comparison.py")]
    subprocess.run([*command, str(RECEIVER_SELECTION / "run_examples.py"), "--check"], check=True)
    subprocess.run([*cli, "--check"], check=True)
    external = json.loads(subprocess.check_output(cli))
    accept("external-reader-results", external)
    vectors = json.loads(subprocess.check_output([*command, str(RECEIVER_SELECTION / "parity_vectors.py")]))
    for row in vectors["valid"]:
        # The reader also diagnoses incomplete revision bases and inconsistent saved summaries.
        if row["name"] in ("basis", "basis-omitted", "saved-count"):
            reject("scenario-input", row["input"], row["name"])
        else:
            accept("scenario-input", row["input"])
        accept("assessment", row["expected"])
    for row in vectors["invalid"]:
        if row["schema"]:
            reject("scenario-input", row["input"], row["name"])

    folder = RECEIVER_SELECTION / "comparisons"
    cases = load_json(folder / "scenarios.json")["cases"]
    report = load_json(folder / "expected-comparison.json")
    rows = report["cases"]
    assessments = {row["name"]: row["expected"] for row in vectors["valid"]}
    for name, wrong in (("waived-parent-unsigned", "all_selected_checks_satisfied"),
                        ("waived-parent-ungranted", "missing_or_ambiguous_records"),
                        ("unsigned-inverted", "signature_or_authority_unsatisfied"),
                        ("evaluation-regression", "all_selected_checks_satisfied"),
                        ("prefix-regression", "missing_or_ambiguous_records")):
        sample = {**assessments[name], "review_disposition": wrong}
        reject("assessment", sample, name)
        changed = deepcopy(report)
        changed["cases"]["R01"]["VATE"] = sample
        reject("comparison-report", changed, name)
    for name, obj in (("scenario-input", cases["R01"]), ("assessment", rows["R01"]["VATE"]),
                      ("comparison-report", report), ("external-reader-results", external)):
        reject(name, {**obj, "extra": True}, "unknown field")
        for key in obj:
            reject(name, {k: v for k, v in obj.items() if k != key}, "missing " + key)
    for key, changes in (
        ("R01", {"review_disposition": "awaiting_records"}), ("R01", {"selection_sha256": "0"*64+"\n"}),
        ("R01", {"requirements": []}), ("R01", {"archive_integrity": {"ok": True, "reason": "REQUIREMENT_REMOVED"}}),
        ("R04", {"review_disposition": "awaiting_records"}), ("R05", {"review_disposition": "missing_or_ambiguous_records"}),
        ("R06", {"review_disposition": "all_selected_checks_satisfied"}),
        ("R09", {"review_disposition": "signature_or_authority_unsatisfied"}),
        ("R15", {"review_disposition": "all_selected_checks_satisfied"}),
    ):
        reject("assessment", {**rows[key]["VATE"], **changes}, str(changes))

    # A failed replay still requires a structurally valid revision-one selection.
    failed = deepcopy(rows["R01"]["VATE"])
    failed["archive_integrity"] = {"ok": False, "reason": "HISTORICAL_REPORT_TAMPERED"}
    failed["review_disposition"] = "historical_archive_integrity_failed"
    accept("assessment", failed)
    del failed["selection_snapshot"]["revision_basis_digest"]
    reject("assessment", failed, "revision 1 without revision_basis_digest after failed replay")
    failed["selection_snapshot"]["revision_basis_digest"] = "a" * 64
    reject("assessment", failed, "revision 1 with non-null revision_basis_digest after failed replay")

    for key, path, value in (
        ("R01", "requirements.0.record_coverage", "pending"), ("R01", "requirements.0.event_id", None),
        ("R01", "requirements.0.timeliness", "late"), ("R01", "requirements.0.signature.status", "invalid"),
        ("R01", "requirements.0.signature.canonical_sha256", None), ("R01", "requirements.0.signature.extra", False),
        ("R01", "requirements.0.issuer_authority.status", "denied"), ("R01", "history_summary.preserved_report_count", True),
        ("R01", "history_summary.evaluator_changed_from_previous", True), ("R01", "selection_snapshot.revision", False),
        ("R01", "selection_snapshot.included_delivery_count", True),
        ("R01", "selection_snapshot.included_delivery_count", -1),
        ("R01", "selection_snapshot.included_delivery_count", 257),
        ("R01", "delivery_prefix_sha256", "0"*63),
        ("R01", "requirements.0.linkage_reason", "UNVERIFIED_ADMISSION_FOR_LINKAGE"),
        ("R01", "requirements.0.linkage_reason", "INVALID_RECEIPT_WINDOW"),
        ("R01", "requirements.0.receipt_linkage", "mismatch"), ("R03", "requirements.2.timeliness", "pending"),
        ("R06", "requirements.0.issuer_authority.reason", "GRANT_MATCHED"),
        ("R08", "requirements.1.issuer_authority", {"status": "authorized_under_policy", "reason": "GRANT_MATCHED"}),
        ("R10", "requirements.1.event_id", "first"), ("R11", "history_summary.previous_disposition", None),
        ("R12", "requirements.3.timeliness", "on_time"), ("R14", "requirements.1.linkage_reason", "LINKAGE_MATCHED"),
        ("R15", "archive_integrity.ok", True),
    ):
        changed = deepcopy(report)
        sample = changed["cases"][key]["VATE"]
        target = sample
        parts = path.split(".")
        for field in parts[:-1]:
            target = target[int(field) if field.isdigit() else field]
        target[parts[-1]] = value
        reject("assessment", sample, key + "/" + path)
        reject("comparison-report", changed, key + "/" + path)
    for name, obj in (("comparison-report", report), ("external-reader-results", external)):
        changed = deepcopy(obj)
        del changed["cases"]["R16"]
        reject(name, changed, "missing scenario")
        changed["cases"]["R17"] = obj["cases"]["R16"]
        reject(name, changed, "wrong scenario")
    for changes in ({"review_disposition": "ok"}, {"extra": True}, {"report_sha256": "a"*64+"\n"}):
        changed = deepcopy(external)
        changed["cases"]["R01"].update(changes)
        reject("external-reader-results", changed, str(changes))
    for count in (False, -1, 17, 1.5):
        changed = deepcopy(report)
        changed["summary"]["VATE"]["match_count"] = count
        reject("comparison-report", changed, str(count))
    for reader in report["summary"]:
        changed = deepcopy(report)
        changed["summary"][reader]["match_count"] -= 1
        try:
            check_receiver_summary(changed)
        except RuntimeError:
            negative += 1
        else:
            raise SystemExit(f"receiver accepted incorrect {reader} totals")
    print(f"receiver-authority-selection: {positive} positive checks, {negative} negative checks, "
          f"{len(vectors['valid'])} live assessments, {len(vectors['invalid'])} rejected inputs, "
          f"{len(vectors['crypto'])} detached proof checks")


def main() -> int:
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError as exc:
        raise SystemExit(
            "jsonschema is not installed in this environment. "
            "Install it locally if you want strict schema validation."
        ) from exc

    format_checker = FormatChecker()
    check_exact_schema_tokens(Draft202012Validator)

    # jsonschema's URI checker is optional. Register the same dependency-free
    # syntax check as the request adapter so missing extras cannot skip it.
    sys.path.insert(0, str(ROOT / "reference/runtime-support"))
    from vate_uri import is_absolute_uri

    @format_checker.checks("uri")
    def is_supported_uri(value: object) -> bool:
        return not isinstance(value, str) or is_absolute_uri(value)

    for case in load_json(ROOT / "reference/a2a-metadata-adapter-demo/uri-test-vectors.json"):
        if format_checker.conforms(case["uri"], "uri") != case["valid"]:
            raise SystemExit(f"strict URI checker disagrees with shared vector {case!r}")

    @format_checker.checks("date-time")
    def is_supported_rfc3339_date_time(value: object) -> bool:
        return try_parse_time(value) is not None

    for accepted in (
        "2026-07-01T00:00:00Z",
        "2026-07-01T00:00:00.1z",
        "2026-07-01T00:00:00.123456+00:00",
    ):
        if not format_checker.conforms(accepted, "date-time"):
            raise SystemExit(
                f"strict date-time checker rejected supported RFC3339 timestamp {accepted}"
            )
    for rejected in (
        "2026-07-01T00:00:00.1234567Z",
        "2026-07-01T00:00:00.0000001+00:00",
        "2026-07-01T24:00:00Z",
        "2026-W27-3T12:00:00Z",
    ):
        if format_checker.conforms(rejected, "date-time"):
            raise SystemExit(
                f"strict date-time checker accepted unsupported timestamp {rejected}"
            )

    for example_rel, schema_rel in iter_example_pairs():
        example_path = ROOT / example_rel
        schema_path = ROOT / schema_rel
        example = load_json(example_path)
        schema = load_json(schema_path)
        validator = Draft202012Validator(schema, format_checker=format_checker)
        errors = sorted(validator.iter_errors(example), key=lambda item: list(item.path))
        if errors:
            first = errors[0]
            path = ".".join(str(part) for part in first.path) or "root"
            raise SystemExit(f"{example_rel} failed strict validation at {path}: {first.message}")

    check_a2a_metadata_digest_values(Draft202012Validator(
        load_json(ROOT / "schemas/a2a-vate-metadata.schema.json"),
        format_checker=format_checker,
    ))

    check_attenuation_control(Draft202012Validator, format_checker)
    check_unused_expiry_handoff(Draft202012Validator, format_checker)
    check_receiver_selection(Draft202012Validator, format_checker)
    check_recipient_workflow(Draft202012Validator, format_checker)
    binding_root = ROOT / "reference/request-binding"
    binding_example = binding_root / "examples/purchase-cap"
    for name, schema_path in (
        ("original.json", binding_root / "schemas/operation.schema.json"),
        ("effective.json", binding_root / "schemas/operation.schema.json"),
        ("admission-request.json", ROOT / "schemas/admission-request.schema.json"),
        ("admission-receipt.json", ROOT / "schemas/admission-receipt.schema.json"),
        ("post-execution.json", ROOT / "schemas/post-execution-receipt.schema.json"),
        ("assessment.json", binding_root / "schemas/assessment.schema.json"),
    ):
        schema = load_json(schema_path)
        Draft202012Validator.check_schema(schema)
        Draft202012Validator(schema, format_checker=format_checker).validate(load_json(binding_example / name))
    binding_schema = load_json(binding_root / "schemas/binding.schema.json")
    Draft202012Validator.check_schema(binding_schema)
    Draft202012Validator(binding_schema).validate(
        load_json(binding_example / "admission-receipt.json")["request_binding"])
    for path in (ROOT / "conformance/request-binding-v1/fixtures").glob("*/admission-receipt.json"):
        Draft202012Validator(binding_schema).validate(load_json(path)["request_binding"])
    # Avoid a remote resolver while retaining the full assessment schema.
    assessment_schema = load_json(binding_root / "schemas/assessment.schema.json")
    embedded_assessment = {key: value for key, value in assessment_schema.items() if key not in ("$schema", "$id")}
    report_schema = load_json(ROOT / "schemas/conformance-report.schema.json")
    if report_schema["$defs"]["requestBindingAssessment"] != embedded_assessment:
        raise SystemExit("conformance report request-binding assessment schema drift")
    from vate_conformance import run_corpus, compare_sut_results
    corpus = ROOT / "conformance/request-binding-v1"
    reports = [run_corpus(corpus)] + [compare_sut_results(corpus, ROOT / "examples/conformance/request-binding" / filename)
        for filename in ("sut-results-fixtures.json", "sut-results-generated.json")]
    for report in reports:
        if report.get("fatal_errors") or report["summary"]["failed"]:
            raise SystemExit("request-binding runner sample failed")
        Draft202012Validator(report_schema, format_checker=format_checker).validate(report)
    # These are new-profile restrictions, not changes to legacy schemas.
    operation_validator = Draft202012Validator(load_json(binding_root / "schemas/operation.schema.json"))
    for bad_amount in (True, 25, "25.00\n", "01.00"):
        operation = load_json(binding_example / "original.json")
        operation["payload"]["amount"]["value"] = bad_amount
        if operation_validator.is_valid(operation):
            raise SystemExit("request-binding operation schema accepted an invalid amount")
    operation = load_json(binding_example / "original.json")
    operation["constraints"]["unknown_limit"] = True
    if operation_validator.is_valid(operation):
        raise SystemExit("request-binding operation schema accepted an unknown constraint")
    for field in ("uri", "digest"):
        binding = load_json(binding_example / "admission-receipt.json")["request_binding"]
        if field == "uri":
            binding["original_ref"]["uri"] += "\n"
        else:
            binding["original_ref"]["digest"]["value"] += "\n"
        if Draft202012Validator(binding_schema).is_valid(binding):
            raise SystemExit("request-binding schema accepted a line-terminated reference")

    sut_result_schema = load_json(ROOT / "schemas/sut-result.schema.json")
    sut_result_validator = Draft202012Validator(
        sut_result_schema,
        format_checker=format_checker,
    )
    historical_sut_result = load_json(
        ROOT / "examples/external-sut-pulse-starter/pulse-sut-result.template.json"
    )
    historical_sut_errors = list(
        sut_result_validator.iter_errors(historical_sut_result)
    )
    if not any(
        list(error.path) == ["version"]
        and error.validator == "const"
        and error.validator_value == "vate-sut-results-2026-09"
        for error in historical_sut_errors
    ):
        raise SystemExit(
            "historical 2026-07 Pulse SUT result unexpectedly passed the current 2026-09 schema"
        )
    sut_result_with_allowed_extensions = json.loads(
        json.dumps(
            load_json(
                ROOT / "examples/conformance/sut-results-pass.example.json"
            )
        )
    )
    sut_result_with_allowed_extensions["extension_object"] = {
        "review": "preserved"
    }
    sut_result_with_allowed_extensions["extension_string"] = "preserved"
    extension_binding = None
    for result in sut_result_with_allowed_extensions["results"]:
        artifacts = result.get("artifacts")
        if not isinstance(artifacts, dict):
            continue
        for context in artifacts.get("verification_context", []):
            if not isinstance(context, dict):
                continue
            for binding in context.get("context_bindings", []):
                if (
                    isinstance(binding, dict)
                    and binding.get("role") == "admission_receipt"
                ):
                    extension_binding = binding
                    break
            if extension_binding is not None:
                break
        if extension_binding is not None:
            break
    if extension_binding is None:
        raise SystemExit(
            "passing SUT example lacks admission_receipt context binding"
        )
    extension_binding["extension_object"] = {"review": "preserved"}
    extension_binding["extension_string"] = "preserved"
    allowed_extension_errors = list(
        sut_result_validator.iter_errors(sut_result_with_allowed_extensions)
    )
    if allowed_extension_errors:
        first = allowed_extension_errors[0]
        path = ".".join(str(part) for part in first.path) or "root"
        raise SystemExit(
            "valid SUT/context binding extension metadata unexpectedly failed "
            f"strict validation at {path}: {first.message}"
        )
    sut_result_with_input_digest_extension = json.loads(
        json.dumps(load_json(ROOT / "examples/conformance/sut-results-pass.example.json"))
    )
    explicit_result = next(
        result
        for result in sut_result_with_input_digest_extension["results"]
        if result.get("artifacts", {}).get("input_artifacts")
    )
    explicit_result["artifacts"]["input_artifacts"][0]["digest"][
        "expected_receipt"
    ] = "must-not-be-an-input"
    input_digest_errors = list(
        sut_result_validator.iter_errors(sut_result_with_input_digest_extension)
    )
    if not any(
        list(error.path)[-1:] == ["digest"]
        and "Additional properties are not allowed" in error.message
        for error in input_digest_errors
    ):
        raise SystemExit(
            "SUT input digest extension unexpectedly passed strict validation"
        )

    sut_result_with_empty_inputs = json.loads(
        json.dumps(load_json(ROOT / "examples/conformance/sut-results-pass.example.json"))
    )
    explicit_result_with_empty_inputs = next(
        result
        for result in sut_result_with_empty_inputs["results"]
        if result.get("artifacts", {}).get("input_artifacts")
    )
    explicit_result_with_empty_inputs["artifacts"]["input_artifacts"] = []
    empty_input_errors = list(
        sut_result_validator.iter_errors(sut_result_with_empty_inputs)
    )
    if not any(
        list(error.path)[-1:] == ["input_artifacts"]
        and error.validator == "minItems"
        for error in empty_input_errors
    ):
        raise SystemExit("empty SUT input_artifacts unexpectedly passed strict validation")

    case_schema = load_json(ROOT / "conformance/al2-vate-v0.3/conformance-case.schema.json")
    case_validator = Draft202012Validator(
        case_schema,
        format_checker=format_checker,
    )
    canonical_integrity_case = load_json(
        ROOT
        / "conformance/al2-vate-v0.3/cases/deny-digest-mismatch-before-policy.json"
    )
    for label, malformed_integrity_checks in (
        ("object", {}),
        ("null", None),
        ("scalar", "invalid"),
        ("null item", [None]),
        ("empty object item", [{}]),
    ):
        malformed_integrity_case = json.loads(
            json.dumps(canonical_integrity_case)
        )
        malformed_integrity_case["integrity_checks"] = (
            malformed_integrity_checks
        )
        integrity_errors = list(
            case_validator.iter_errors(malformed_integrity_case)
        )
        if not any(
            list(error.path)[:1] == ["integrity_checks"]
            for error in integrity_errors
        ):
            raise SystemExit(
                f"integrity_checks {label} unexpectedly passed strict validation"
            )
    case_with_input_extension = json.loads(
        json.dumps(
            load_json(
                ROOT
                / "conformance/al2-vate-v0.3/cases/deny-status-revoked.json"
            )
        )
    )
    case_with_input_extension["sut_inputs"][0][
        "expected_failure_reason"
    ] = "STATUS_REVOKED"
    case_input_errors = list(case_validator.iter_errors(case_with_input_extension))
    if not any(
        list(error.path)[-1:] == [0]
        and "Additional properties are not allowed" in error.message
        for error in case_input_errors
    ):
        raise SystemExit("case sut_inputs extension unexpectedly passed strict validation")

    status_case_paths = sorted(
        (ROOT / "conformance/al2-vate-v0.3/cases").glob("*.json")
    )
    status_case_count = 0
    for status_case_path in status_case_paths:
        status_case = load_json(status_case_path)
        if not any(
            isinstance(check, dict) and check.get("kind") == "status"
            for check in status_case.get("al2_context_checks", [])
        ):
            continue
        status_case_count += 1
        status_without_inputs = json.loads(json.dumps(status_case))
        status_without_inputs.pop("sut_inputs", None)
        missing_input_errors = list(case_validator.iter_errors(status_without_inputs))
        if not any(
            error.validator == "required" and "sut_inputs" in error.message
            for error in missing_input_errors
        ):
            raise SystemExit(
                f"{status_case_path.name}: status case without sut_inputs unexpectedly passed"
            )

        status_without_status_role = json.loads(json.dumps(status_case))
        for item in status_without_status_role["sut_inputs"]:
            item["role"] = "context_evidence"
        missing_role_errors = list(
            case_validator.iter_errors(status_without_status_role)
        )
        if not any(error.validator == "contains" for error in missing_role_errors):
            raise SystemExit(
                f"{status_case_path.name}: status case without status_evidence input unexpectedly passed"
            )
    if status_case_count != 6:
        raise SystemExit(
            f"expected 6 explicit status-input cases, found {status_case_count}"
        )

    revoked_without_reason = json.loads(
        json.dumps(
            load_json(
                ROOT / "conformance/al2-vate-v0.3/cases/deny-status-revoked.json"
            )
        )
    )
    revoked_check = next(
        check
        for check in revoked_without_reason["al2_context_checks"]
        if check.get("kind") == "status"
    )
    revoked_check.pop("expected_failure_reason", None)
    revoked_missing_reason_errors = list(case_validator.iter_errors(revoked_without_reason))
    if not any(
        error.validator == "required"
        and "expected_failure_reason" in error.message
        for error in revoked_missing_reason_errors
    ):
        raise SystemExit("revoked status check without STATUS_REVOKED unexpectedly passed")

    revoked_with_wrong_reason = json.loads(json.dumps(revoked_without_reason))
    revoked_wrong_check = next(
        check
        for check in revoked_with_wrong_reason["al2_context_checks"]
        if check.get("kind") == "status"
    )
    revoked_wrong_check["expected_failure_reason"] = "STATUS_UNAVAILABLE"
    revoked_wrong_reason_errors = list(
        case_validator.iter_errors(revoked_with_wrong_reason)
    )
    if not any(
        error.validator == "const" and error.validator_value == "STATUS_REVOKED"
        for error in revoked_wrong_reason_errors
    ):
        raise SystemExit("revoked status check with the wrong failure reason unexpectedly passed")

    unavailable_without_reason = json.loads(
        json.dumps(
            load_json(
                ROOT
                / "conformance/al2-vate-v0.3/cases/deny-status-unavailable-fail-closed.json"
            )
        )
    )
    unavailable_check = next(
        check
        for check in unavailable_without_reason["al2_context_checks"]
        if check.get("kind") == "status"
    )
    unavailable_check.pop("expected_failure_reason", None)
    unavailable_missing_reason_errors = list(
        case_validator.iter_errors(unavailable_without_reason)
    )
    if not any(
        error.validator == "required"
        and "expected_failure_reason" in error.message
        for error in unavailable_missing_reason_errors
    ):
        raise SystemExit(
            "required unavailable status check without STATUS_UNAVAILABLE unexpectedly passed"
        )

    active_with_reason = json.loads(
        json.dumps(
            load_json(
                ROOT / "conformance/al2-vate-v0.3/cases/allow-valid-with-status-fresh.json"
            )
        )
    )
    active_check = next(
        check
        for check in active_with_reason["al2_context_checks"]
        if check.get("kind") == "status"
    )
    active_check["expected_failure_reason"] = "STATUS_REVOKED"
    active_reason_errors = list(case_validator.iter_errors(active_with_reason))
    if not any(error.validator == "not" for error in active_reason_errors):
        raise SystemExit("active status check with a failure reason unexpectedly passed")

    status_context_schema = load_json(ROOT / "schemas/status-context.schema.json")
    status_context_validator = Draft202012Validator(
        status_context_schema,
        format_checker=format_checker,
    )
    optional_unavailable_status = {
        "version": "vate-status-context-2026-09",
        "source": "status_bundle",
        "required": False,
        "availability": "unavailable",
        "checked_at": "2026-07-01T00:09:05Z",
    }
    optional_unavailable_errors = list(
        status_context_validator.iter_errors(optional_unavailable_status)
    )
    if optional_unavailable_errors:
        first = optional_unavailable_errors[0]
        path = ".".join(str(part) for part in first.path) or "root"
        raise SystemExit(
            "required=false unavailable status context unexpectedly failed "
            f"strict validation at {path}: {first.message}"
        )
    lowercase_utc_status = json.loads(
        json.dumps(
            load_json(
                ROOT
                / "conformance/al2-vate-v0.3/fixtures/status-revoked-context.json"
            )
        )
    )
    for field in ("source_issued_at", "checked_at"):
        lowercase_utc_status[field] = lowercase_utc_status[field][:-1] + "z"
    if list(status_context_validator.iter_errors(lowercase_utc_status)):
        raise SystemExit("lowercase RFC3339 UTC status context unexpectedly failed schema validation")

    offset_utc_status = json.loads(
        json.dumps(
            load_json(
                ROOT
                / "conformance/al2-vate-v0.3/fixtures/status-revoked-context.json"
            )
        )
    )
    for field in ("source_issued_at", "checked_at"):
        offset_utc_status[field] = offset_utc_status[field][:-1] + "+00:00"
    if list(status_context_validator.iter_errors(offset_utc_status)):
        raise SystemExit("RFC3339 +00:00 status context unexpectedly failed schema validation")

    for invalid_timestamp in (
        "2026-07-01T24:00:00Z",
        "2026-W27-3T12:00:00Z",
        "2026-02-30T12:00:00Z",
        "not-a-time",
    ):
        invalid_status = json.loads(json.dumps(offset_utc_status))
        invalid_status["checked_at"] = invalid_timestamp
        invalid_errors = list(status_context_validator.iter_errors(invalid_status))
        if not any(
            list(error.path)[-1:] == ["checked_at"]
            and error.validator == "format"
            for error in invalid_errors
        ):
            raise SystemExit(
                f"invalid RFC3339 status timestamp unexpectedly passed: {invalid_timestamp}"
            )

    for json_rel in JSON_ONLY_FILES:
        load_json(ROOT / json_rel)

    for label, example, schema_rel in iter_negative_schema_cases():
        schema = load_json(ROOT / schema_rel)
        validator = Draft202012Validator(schema, format_checker=format_checker)
        errors = sorted(validator.iter_errors(example), key=lambda item: list(item.path))
        if not errors:
            raise SystemExit(f"{label} unexpectedly passed strict validation against {schema_rel}")

    print("app draft strict schema validation: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

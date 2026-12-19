# VATE Reason Codes

## Status

This registry is the canonical reason-code vocabulary for the active `VATE AL2 Admission Interop Profile 2026-09`.

Reason codes are stable machine-readable tokens.
Human-readable explanations belong in receipts, reports, or logs, not in the code value.

## Naming

Reason codes use `SCREAMING_SNAKE_CASE`.

Implementations MUST preserve exact spelling in conformance reports.
Implementations MAY include additional profile-specific reason codes, but the canonical codes below should be preferred when they fit.

## Reason Visibility

Reason codes are still required for machine-readable comparison, but a portable
receipt does not always need to disclose the concrete policy or evidence basis.
Some regulated or sensitive verifier profiles may need to report an opaque or
withheld basis while keeping the detailed rationale in verifier-controlled audit
material, policy evidence, or protected logs.

Receipts and attenuation changes may use `reason_visibility` values:

- `disclosed` - the receipt can disclose the relevant reason basis
- `opaque` - the receipt exposes only a profile-defined opaque token or category
- `withheld` - the receipt intentionally withholds the concrete basis

When the basis is withheld, the verifier should still emit a stable
machine-readable reason code, such as `REASON_BASIS_WITHHELD`, alongside the
primary decision code. This preserves comparable admission and receipt behavior
without forcing sensitive basis details into portable receipt bytes.

Withholding the concrete basis does not make the portable receipt an opaque
assertion. The disclosed receipt surface should remain digest-bound and
recomputable under its stated digest basis. Hidden policy or evidence basis
material is not proven by the portable receipt bytes unless a profile also
supplies a protected audit reference, policy snapshot reference, or another
digest-bound commitment to that hidden material.

## Canonical Codes

### Success And Policy Match

- `EVIDENCE_VERIFIED` - required evidence was resolved and verified
- `POLICY_MATCH` - local verifier policy allowed the requested action
- `STATUS_FRESH` - status evidence met the freshness requirement
- `POLICY_SNAPSHOT_MATCH` - a policy snapshot reference and digest matched the decision basis
- `ADMISSION_RECEIPT_LINKED` - post-execution evidence linked to the admission receipt
- `EFFECTIVE_REQUEST_HASH_MATCH` - post-execution evidence matched the admitted effective request hash
- `NO_POLICY_VIOLATIONS` - post-execution evidence reported no policy violations

For `category: linkage`, the [reference runner](../scripts/vate_conformance.py)
reports the first two linkage successes together. The admission must permit
execution. Its receipt ID, decision and computed JSON digest must match the
post-execution record. Both effective request hashes must be valid and equal.
The [admission decision](../reference/vate-verifier-core/LINKAGE.md#decision-and-constraint-basis)
selects the hash to compare with `execution.effective_request_hash`. An
`allow` uses `request.input_hash`. An `attenuate` uses
`attenuation.effective_request_hash`, even if the original request would
also cover the reported amount.

The runner adds `NO_POLICY_VIOLATIONS` only for an explicit empty
`result.policy_violations` array. Read the [case checks](conformance/corpus-format.md#linkage-checks)
to see whether the case also tested transaction, runtime, time window or
amount limits. These reasons describe the supplied records. They cannot
establish what an external system checked or executed.

### Attenuation

- `PAYMENT_TOKEN_LIMIT` - payment authority narrowed the allowed amount or payment scope
- `LOCAL_POLICY_MAX_AMOUNT_NARROWED` - local policy lowered the requested amount
- `TARGET_SCOPE_NARROWED` - local policy narrowed the target resource or audience
- `NEW_PERMIT_REQUIRED` - the requested action requires a fresh or narrower permit before execution

### Reason Disclosure

- `REASON_BASIS_WITHHELD` - the verifier emitted a machine-readable outcome but withheld the concrete policy or evidence basis because the applicable profile, regulation, or local policy does not allow disclosure

### Schema, Digest, And Proof

- `SCHEMA_INVALID` - an artifact failed required shape validation
- `DIGEST_MISMATCH` - a digest-bound reference did not match the artifact
- `SIGNATURE_INVALID` - signed evidence failed proof validation
- `UNKNOWN_TRUST_ANCHOR` - the signer or issuer was not in the accepted trust bundle
- `ISSUER_NOT_AUTHORIZED` - the issuer was known but not authorized for the evidence type
- `ALG_NOT_ALLOWED` - the presented proof algorithm was not allowed for the matched trust anchor
- `TRUST_ANCHOR_EXPIRED` - the matched trust anchor was outside its accepted validity window
- `TRUST_ANCHOR_NOT_YET_VALID` - the matched trust anchor was not yet valid at verification time
- `TRUST_ANCHOR_REVOKED` - the matched trust anchor was revoked, disabled, or suspended

### Binding And Audience

- `AUDIENCE_MISMATCH` - request audience did not match the relying party or target resource
- `ACTOR_MISMATCH` - actor binding failed
- `PRINCIPAL_MISMATCH` - principal binding failed
- `RUNTIME_MISMATCH` - runtime binding failed
- `RUNTIME_PROOF_STALE` - runtime proof was outside the accepted freshness window

### Permit, Status, And Replay

- `PERMIT_EXPIRED` - task-scoped authority expired before admission
- `PERMIT_NOT_YET_VALID` - task-scoped authority was not valid at admission time
- `PERMIT_REVOKED` - current status revoked the permit
- `STATUS_REVOKED` - current status revoked, suspended, or quarantined required evidence
- `STATUS_STALE` - status evidence was too old for the profile policy
- `STATUS_UNAVAILABLE` - a profile-required status source was unavailable at admission time
- `REPLAY_DETECTED` - an admission request or receipt nonce was reused when one-time use was required

### Policy And Execution

- `ACTION_NOT_PERMITTED` - requested action exceeded the permit, upstream authorization evidence, or local policy
- `TARGET_NOT_PERMITTED` - target resource exceeded the permit, upstream authorization evidence, or local policy
- `TOKEN_AUTHORITY_INSUFFICIENT` - token presence did not provide matching verifier-consumed authority for the requested action
- `RESOURCE_INDICATOR_MISMATCH` - OAuth resource or protected-resource indicator did not match the requested target resource
- `TOOL_CLASS_MISMATCH` - upstream tool evidence authorized a different tool class than the requested side-effecting action
- `POLICY_DENIED` - local verifier policy denied the request
- `POLICY_SNAPSHOT_MISMATCH` - policy snapshot digest did not match the referenced policy basis
- `POST_EXEC_LINKAGE_MISMATCH` - a receipt linkage requirement failed without a more specific reason
- `POST_EXEC_ADMISSION_DIGEST_MISMATCH` - the reported admission digest could not be matched to the supplied admission receipt
- `POST_EXEC_ADMISSION_DENIED` - a non-executable decision or a requirement for a new permit prevented linkage
- `POST_EXEC_ADMISSION_EXPIRED` - the reported start and finish could not be placed in order within the admission window
- `POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED` - the reported effects violated the admitted effective constraints
- `POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH` - the verifier could not match the reported effective request hash to the hash selected by the admission decision
- `POST_EXEC_RUNTIME_MISMATCH` - the reported runtime could not be matched to the admission's runtime
- `POST_EXEC_TRANSACTION_MISMATCH` - the reported transaction ID could not be matched to the admission's transaction ID

In the [direct linkage API](../reference/vate-verifier-core/LINKAGE.md#failure-handling-and-result-meaning),
the hash reason covers a missing or malformed value on either receipt as well
as two well-formed values that differ. The transaction, runtime and admission
digest codes likewise cover missing, invalid and mismatched values.
The time reason also covers missing or invalid timestamps, a start before
issuance and a finish before the start. These codes alone cannot establish
which values were compared or which request a runtime actually executed.

The direct API also uses `POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED` for
reported policy violations. The AL2 corpus maps individual
[policy violation tokens](#post-execution-policy-violation-tokens) to their specific codes.

### Fail Closed

- `FAIL_CLOSED` - the verifier denied execution because required evidence or status could not be trusted

## Conformance Rule

When a conformance fixture specifies `expected.reason_codes`, an implementation report MUST include the same codes in the same order unless the fixture explicitly allows a superset.

Reason-code order is part of the machine-readable decision surface:

- the first non-terminal code is the primary reason for the outcome
- supporting codes follow in verifier evaluation order
- duplicate codes MUST NOT appear in one decision
- `POLICY_MATCH` is a terminal success marker; it MUST only appear on `allow` outcomes and MUST be last
- `FAIL_CLOSED` is a terminal denial marker; it MUST only appear on `deny` outcomes, MUST be last, and MUST follow a primary denial reason

The v0.3 conformance runner enforces the terminal-marker rules above for both repository fixture checks and external SUT comparison reports.

Conformance reports expose derived `expected_primary_reason_code` and
`actual_primary_reason_code` fields. Corpus indexes expose
`expected_primary_reason_code` for each case. These fields are the first
non-terminal reason code after excluding `POLICY_MATCH` and `FAIL_CLOSED`.
They are report and index projections; they do not relax the ordered
`reason_codes` comparison in the v0.3 corpus.

## Post-Execution Policy Violation Tokens

Post-execution receipts also carry `result.policy_violations[]`.
These are not top-level verifier reason codes. They are lowercase tokens inside
the observed post-execution result, and the conformance runner maps them to the
canonical post-execution reason code for the linkage check that failed.

For the AL2 v0.3 conformance corpus, the canonical tokens are:

| Token | Mapped reason code |
| --- | --- |
| `admission_digest_mismatch` | `POST_EXEC_ADMISSION_DIGEST_MISMATCH` |
| `admission_expired_before_execution` | `POST_EXEC_ADMISSION_EXPIRED` |
| `admission_was_denied` | `POST_EXEC_ADMISSION_DENIED` |
| `effective_constraints_exceeded` | `POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED` |
| `effective_request_hash_mismatch` | `POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH` |
| `runtime_mismatch` | `POST_EXEC_RUNTIME_MISMATCH` |
| `transaction_id_mismatch` | `POST_EXEC_TRANSACTION_MISMATCH` |

The receipt schema allows lowercase policy-violation tokens so deployments can
define local policy vocabulary. The AL2 v0.3 conformance cases are stricter:
`linkage_checks[].value` MUST use one of the canonical tokens above, and the
case's `reason_code` MUST match the mapped reason code.

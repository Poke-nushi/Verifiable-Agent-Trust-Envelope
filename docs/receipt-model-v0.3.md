# Receipt Model v0.3
## Admission receipts and post-execution receipts

## Status

This document defines the v0.3 receipt model for the AL2 verifier admission profile.
It does not remove the existing `schemas/execution-receipt.schema.json` v0.1 AER schema.

The generic v0.1 AER schema remains available as a legacy artifact. The v0.3
profile does not define field, phase, structural, or signature compatibility
between that schema and the two v0.3 receipt schemas. They are not
interchangeable unless a profile supplies explicit mapping and proof
transformation rules.

The profile adds two narrower schemas:

- `schemas/admission-receipt.schema.json`
- `schemas/post-execution-receipt.schema.json`

## Why Split Receipts

Admission and execution evidence answer different questions.

An admission receipt answers:

> Why did the verifier allow, narrow, or deny this request before execution?

A post-execution receipt answers:

> What happened after the admitted request ran?

Combining both phases into one loose object makes signer semantics and audit expectations unclear.
The split keeps the phase, issuer role, evidence, and required fields clear.

## Admission Receipt

An admission receipt is normally issued by the verifier before execution.

It records:

- the declared request basis being evaluated
- actor, principal, and runtime binding
- evidence references and verification results
- policy id and policy version
- optional digest-bound policy snapshot reference for audit-heavy deployments
- decision outcome
- reason codes
- expiration
- attenuation details when the verifier narrowed the request

Allowed decision outcomes:

- `allow`
- `attenuate`
- `deny`

An admission receipt with `deny` is still useful.
It records why execution did not proceed.
If a referenced policy snapshot digest does not match the policy artifact used as the decision basis, the verifier should deny or fail closed with `POLICY_SNAPSHOT_MISMATCH`.

When an admission receipt uses `reason_visibility: withheld`, the portable
receipt should still be a digest-bound record over the fields it discloses. The
hidden policy or evidence basis can remain in verifier-controlled audit
material, protected logs, or a digest-bound policy snapshot reference, but it is
not automatically proven by the portable receipt unless a profile defines that
commitment.

## Admission-To-Handoff

The admission receipt records a verifier decision; it does not invoke the
target or command a production runtime. Immediate handoff depends on the
decision and on an implementation-owned execution gate:

- a profile-valid `allow` receipt makes the unchanged request identified by
  `request.input_hash` a handoff candidate, subject to remaining validity,
  freshness, replay, status, target-side, and implementation checks
- a profile-valid `attenuate` receipt with
  `attenuation.require_new_permit: false` makes only the narrowed request
  identified by the declared `attenuation.effective_request_hash` and described
  by `attenuation.changes` and `attenuation.effective_constraints` a handoff
  candidate, subject to the same remaining checks
- an `attenuate` receipt with `attenuation.require_new_permit: true`, a `deny`
  receipt, or an invalid required admission check leaves no request eligible for
  immediate handoff

`should_execute` is the conformance-corpus and external-SUT result projection
of that immediate eligibility. It is not an admission-receipt field, a
production command, or proof that the implementation-owned gate passed its
remaining checks.

The v0.3 profile does not define or validate a portable predecessor/successor
relationship from a `require_new_permit: true` receipt to a fresh authority,
follow-on request, or later admission receipt. Any such re-admission lineage is
implementation-defined in the current profile.

## Post-Execution Receipt

A post-execution receipt is issued after execution, cancellation, or failure.
It may be issued by the runtime, agent, verifier, or broker depending on deployment.

It records:

- the linked admission receipt
- the effective request hash
- execution timing
- runtime id
- result outcome
- output digest
- side effects
- policy violations
- error details when execution failed

A post-execution receipt must not silently change the admitted request.
Its `execution.effective_request_hash` must equal `request.input_hash` for an
`allow` admission or the declared `attenuation.effective_request_hash` for an
`attenuate` admission.
For the AL2 v0.3 profile, `input_hash`, `output_hash`,
`original_request_hash`, and `effective_request_hash` use the same profile hash
grammar: `sha-256:` followed by a lowercase 64-character hexadecimal digest.
For the AL2 conformance corpus, post-execution linkage also binds the admission
receipt id and digest, admission decision, transaction id, runtime id, admission
window, and effective constraints. A mismatch on any of those fields is
reported with the most specific applicable post-execution reason code, such as
`POST_EXEC_ADMISSION_DIGEST_MISMATCH`,
`POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH`, `POST_EXEC_RUNTIME_MISMATCH`, or
`POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED`. `POST_EXEC_LINKAGE_MISMATCH` remains
a generic fallback for older or underspecified fixtures.

`execution.runtime` names the reported executor. To accept the receipt as that
runtime's own signed report, the receiver checks that `issuer` identifies the
runtime, verifies the receipt signature with a key it independently trusts for
that issuer, and checks the issuer's authority to report this result. The
receiver separately checks linkage to the runtime's admission and effective
request.

In the [handoff sample](../reference/runtime-handoff-sample/CONTRACT.md#time-evidence-and-linkage),
the runtime signs its attempt. A local observer derives the unsigned
post-execution receipt from the provider's execution record. [Discussion in #153](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/issues/153).

## Request-to-Admission-to-Effect Binding Invariant

A post-execution artifact belongs to an admission only when the selected
profile verifies its linkage to both the specific admission receipt and the
declared admitted-request basis. When attenuation changes the request, the
admission receipt records `original_request_hash`, `effective_request_hash`,
the applied `changes`, and `effective_constraints`.

This records a phase-specific linkage chain rather than one shared digest across
every phase:

`declared original request basis -> attenuation decision, changes, and effective constraints -> declared effective request basis -> specific admission receipt -> post-execution artifact`

For the admission-receipt content edge, the verifier must recompute the receipt
digest under the applicable profile basis rather than trust the declared digest
value. Identifiers and other linkage fields, including the admission receipt id,
decision, transaction, runtime, and effective request hash, must be compared
under the applicable profile. The validity window, replay state, and effective
constraints must be validated separately.

For cases without an opt-in request-binding requirement, the reference runner
validates the required attenuation structure, checks that the declared original
and effective hashes use the profile hash
grammar and differ, and carries the declared `effective_request_hash` into
post-execution equality checks. It does not verify that
`original_request_hash` equals the admission receipt's `request.input_hash`,
receive or reconstruct the original and effective request preimages, apply
`changes` to produce an effective request, or recompute
`effective_request_hash` from such an object. The recorded hashes, changes, and
constraints therefore describe the verifier's narrowing decision; they are not,
by themselves, proof that the transformation was executed.

Under the [request-binding extension contract](../reference/request-binding/CONTRACT.md),
the Python issuer calls `VateVerifier.admit(admission_request, original=original)`
with the bytes of the admission request and the original operation. The old
dictionary-only call is rejected. An `allow` or `attenuate` decision
produces an effective operation. A `deny`
decision produces none. Python and TypeScript receivers check the receipt
against the independently selected admission request, the original operation,
and, for `allow` or `attenuate`, the effective operation.
The purchase-cap profile defines
`input_hash = original_request_hash = H(original operation)` and reconstructs
one maximum-amount reduction before checking the effective operation hash.
The [reproducible example](../reference/request-binding/README.md) includes
the preimages and a separate assessment. Ordinary `run`, `compare` and
`verify-bundle` perform these checks for cases that explicitly require the new
contract, as in the separate `conformance/request-binding-v1` corpus. The
existing 76-case corpus retains its prior coverage. These checks do not observe
actual execution.

A matching digest establishes content linkage, not current authority by itself.
The verifier still evaluates status or revocation, freshness, and the remaining
admission and post-execution conditions before accepting the artifact set.

The admission receipt top-level `issued_at` and `expires_at` are the authoritative
post-execution linkage window in the v0.3 corpus: execution must start no earlier
than `issued_at` and must finish no later than `expires_at`. If an attenuation
object also carries `effective_constraints.expires_at`, it documents the admitted
constraint basis but does not broaden the top-level admission window.

For an `attenuate` decision, the post-execution constraint basis is
`attenuation.effective_constraints`. For an `allow` decision, the original
request constraints remain effective when the admission receipt records them
under `request.constraints`.
The emitted AL2 admission receipt uses the canonical effective constraint names
defined in `docs/attenuation-semantics.md`: `max_amount`, `tool_allowlist`,
`target_resource`, `approval`, and `expires_at`. Legacy or status-input aliases
such as `max_amount_usd`, bare `resource`, or string-valued `approval` may be
accepted before admission evaluation only if they are normalized before receipt
emission.

Within that constraint basis, `max_amount` is interpreted as an aggregate cap
for the admitted execution, not a per-side-effect cap. Post-execution verifiers
sum all `result.side_effects[].amount` entries in the admitted currency and
reject when the total exceeds `max_amount`. Side effects without an `amount` do
not contribute to the amount total; an amount in a different currency fails the
constraint check. For this corpus, only `side_effects[].amount` is
amount-bearing; other monetary-looking fields are ignored unless a future
profile registers them. If a future profile needs both total and per-effect
caps, it should add a separate field such as `max_amount_per_side_effect`
rather than changing `max_amount`.

`result.policy_violations[]` is an observed declaration in the post-execution
artifact, not proof that the admitted constraints were evaluated correctly. A
post-execution verifier or auditor may apply profile-registered derived checks
even when that list is empty, and then compare any declared violation tokens
with the derived result. In the current v0.3 runner, that independent
side-effect-derived check is the `max_amount` aggregate described above. The
`post-execution-effective-constraints-aggregate-exceeded` case intentionally
uses two individually permitted amounts whose sum exceeds `max_amount` while
the receipt declares an empty `policy_violations` list. This distinguishes the
registered aggregate check from merely echoing the receipt. It does not claim
that the runner independently derives or exhaustively checks `tool_allowlist`,
`target_resource`, `approval`, or every admitted constraint from side effects.

An attenuated admission receipt can still be non-executable. In particular,
`attenuation.require_new_permit: true` closes immediate handoff under that
receipt. The current profile does not establish that a later permit exists or
bind it to a successor request or admission.

## Attenuation

When the decision is `attenuate`, the admission receipt should include a machine-readable attenuation object.

The object should include:

- `mode`
- `original_request_hash`
- `effective_request_hash`
- `changes`
- `effective_constraints`
- `require_new_permit`

Each change should identify:

- operation
- target path
- original value
- applied value
- reason code
- source evidence or status reference when available

This is stricter than a human note such as "restricted".
It lets another verifier, auditor, or runtime see exactly which authority was narrowed.

An agent may request authority to transfer up to USD 10000. The verifier can
lower the limit to USD 500, require human approval above USD 100, and set a 10-minute
execution window. The receipt's original request hash identifies the requested
authority. Its effective request hash identifies the narrower authority admitted.

## Proof And Packaging

The semantic receipt schemas do not define a new signature scheme.

A receipt may be packaged as:

- detached JWS
- JWT
- VC proof
- external proof reference
- HTTPS dereferenceable artifact with digest binding

Profiles and deployments decide which packaging forms they accept.
For AL2, signed or digest-bound receipts are strongly recommended.
Digest-basis terminology for receipts, embedded evidence objects, and report
bundles is defined in `docs/conformance/digest-basis.md`.
For a reviewer-facing path through admission receipts, post-execution receipts,
policy snapshots, and implementation report bundles, see
`docs/receipt-audit-walkthrough-v0.3.1.md`.

## Evidence Results

Evidence should record more than a boolean.

A useful evidence result includes:

- evidence type
- reference URI
- digest
- verification result
- checked time
- status result
- method or verifier component
- failure reason when verification failed

This keeps receipts useful for audit and debugging without requiring VATE to redefine the evidence artifact itself.

## Example Files

- `examples/receipts/admission-allow.example.json`
- `examples/receipts/admission-attenuate-max-amount.example.json`
- `examples/receipts/admission-deny-expired-permit.example.json`
- `examples/receipts/post-execution-success.example.json`

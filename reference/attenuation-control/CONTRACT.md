# Attenuation control v1

`vate-attenuation-control-v1` binds an AL2 admission to one selected request
and checks a reported result against the effective operation. Its rules apply
to this [reference package](README.md). The underlying
[AL2 attenuation rules](../../docs/attenuation-semantics.md) still apply.

## Inputs and identity

The target service's **verifier** issues the admission receipt. An
**assessor** checks that receipt against an independently selected request.
Let A be the admission request, O0 the requested operation and O1 the
effective operation or held proposal. The assessor obtains the expected
reference to A before reading the receipt. The bundle alone cannot
establish which request the assessor intended to check.

```python
from attenuation_control import assess_attenuation_control, reference

selected = reference(saved_request_bytes)
report = assess_attenuation_control(
    admission_receipt_bytes, artifacts,
    expected_admission_request_ref=selected,
    caller_policy=caller_policy,
    post_execution_receipt=post_receipt_bytes,
    purpose_requirements=purpose_requirements,
)
```

`artifacts` maps content URIs to the exact bytes of A, O0 and, when
present, O1. A reference uses `urn:sha256:<lowercase hex>`,
`media_type: application/json` and a matching SHA-256 digest descriptor
over those bytes. The assessor never dereferences network locations. In the
[fixed bundles](examples/), use `attenuation_control.encode` on each named
JSON member separately to recover its canonical bytes. The outer file's
indentation is immaterial.

The [bounded reader](../request-binding/request_binding.py) accepts UTF-8
JSON of at most 2 MiB and depth 64. It rejects duplicate keys, unpaired
surrogates, floating-point tokens, nonfinite values and integers outside
±9007199254740991. The canonical form `vate-v0.3-fixture-json` uses
`json.dumps(value, allow_nan=False, ensure_ascii=True, sort_keys=True, separators=(",", ":"))`
encoded as UTF-8. H(X) denotes `sha-256:` followed by the lowercase hex
digest of that form. Object comparisons distinguish booleans from integers.

## Admission and issuance

The [operation schema](schemas/operation.schema.json) defines
`vate-attenuation-control-operation-v1`. Every operation binds an ID,
action, resource, audience and nonempty unique tool list.
`information.disclose` names 1–64 distinct fields. `commerce.order` and
`reservation.modify` bind 1–32 named terms. Values are nonempty strings,
integers, booleans or money objects. Quantity is a nonnegative integer.
`deadline` and `expires_at` terms require supported RFC 3339 timestamps.
The supported form permits up to six fractional digits and excludes leap seconds.
Money has a three-letter uppercase currency and a decimal string matching
`^(0|[1-9][0-9]{0,17})(\.[0-9]{1,8})?$` across the entire value.

A uses the [AL2 request shape](../../schemas/admission-request.schema.json).
This contract requires exactly 15 top-level members in A. They are
`version`, `profile`, `request_id`, `transaction_id`, `issued_at`, `expires_at`,
`action`, `target`, `actor`, `principal`, `runtime`, `audience`, `input_hash`,
`constraints` and `evidence_refs`. Its transaction ID equals the operation
ID. Action, the full target, audience and constraints must agree with O0.
Both A and the admission receipt carry `input_hash = H(O0)`. The receipt
preserves request ID, transaction ID, action, constraints, principal, actor
and runtime. Each evidence reference corresponds to exactly one receipt item
by type and URI, with the same digest and protocol hint. Any repeated media
type must agree. The verifier's evidence claims remain unauthenticated.

`issue_admission(A_bytes, O0_bytes, *, receiver_policy, issued_at, receipt_id, verifier_id)`
returns receipt bytes and either O1 bytes or `None`. The `receiver_policy`
argument specifies the target service's verifier policy. It supplies
`policy_id`, `policy_version`, `policy_ref` and an explicit list of
`allowed_fields` or `supported_terms`. The latter names terms the verifier
will apply. Optional `constraints` may repeat or narrow existing limits.
Each `term_replacements` key must be in `supported_terms`. The verifier
validates every replacement value and applies the revision rules only to
terms requested in O0. It checks the policy even when no item survives.
`withheld` and `opaque` list omitted names whose detailed basis stays
private. An assessor cannot infer undisclosed service capabilities from a
receipt.

The [binding](schemas/binding.schema.json) in `attenuation_control` declares
the contract, preimage profile, canonicalization, control kind, reference
to A and reference to O0. Every non-denial includes `effective_ref` to O1
and `request.action_binding`. Its four members are `type`
(`profile_defined_digest`), `preimage_profile`, `canonicalization` and
`digest` (the canonical digest of O1). If present, the post-execution
`execution.action_binding` must equal this object.

| Control kind | Decision and mode | Verifier gate |
| --- | --- | --- |
| `unattenuated_allow` | `allow` with O1 equal to O0 | Open |
| `envelope_narrowing` | `attenuate` with `narrow` | Open |
| `partial_scope_projection` | `attenuate` with `deny_if_not_accepted` | Open for caller acceptance |
| `substantive_term_hold` | `attenuate` with `require_new_permit` | Closed |
| `denied` | `deny` without O1, attenuation or action binding | Closed |

The verifier MUST account for every bound field or term. It may issue `allow`
only if it can release all requested fields or apply all requested terms
unchanged. An empty remaining scope requires denial. Invalid input or
unsupported edits raise `Invalid`. A fresh-permit requirement without a
changed candidate results in denial. If the original or proposed operation
exceeds its own cap, the verifier issues `deny` with `POLICY_DENIED`.
An assessor rejects an issued `allow` or `attenuate` that exceeds either
applicable cap with `PAYLOAD_EXCEEDS_CONSTRAINTS`.

## Replay and monotonicity

The six members of `receipt.attenuation` are `mode`,
`original_request_hash`, `effective_request_hash`, `changes`,
`effective_constraints` and `require_new_permit`. Each `changes[]` object
requires `op`, `path`, `from` and `reason_code`. The only other members
permitted are `to`, `reason_visibility` and `reason_withheld`.

For attenuation, the assessor applies `changes` in array order to a copy of
O0. Replay preserves the receipt, including every intermediate `to` value.
Each safe JSON Pointer identifies an existing value equal to `from`.
A replacement requires `to`. A removal omits it. Each change has a
reason code listed in `decision.reason_codes`. Codes must match
`^[A-Z][A-Z0-9_]*$` across the entire string. Visibility defaults to
`disclosed`. For a hidden basis, set `reason_visibility` to `opaque` or
`withheld` and `reason_withheld` to `true` on that same
`attenuation.changes[]` object. For a disclosed basis, omit
`reason_withheld` or set it to `false`. The code can remain generic.

- Envelope edits replace only existing limits under `/constraints`. A
  monetary cap must decrease in the same currency, either by replacing
  `max_amount` or its `value`. The sum of money terms must fit both the
  original and effective caps in their respective operations. A capped
  `amount` term must use the money shape. Tools must form a nonempty proper
  subset. Expiry must move earlier within A's window. Resource identifiers
  are literal strings. A scope of `*` or a terminal `/*` prefix can narrow
  to a covered prefix or exact resource that still covers the target.
- Projection replaces `/target/requested_fields` with a nonempty proper
  subset or removes individual array entries by current index. The verifier
  removes entries in descending order. It removes unsupported terms at
  `/target/requested_terms/<escaped key>`. Projected items retain their values.
- A term replacement always requires a fresh permit. Numbers and monetary
  values must decrease without becoming negative. Currency cannot change.
  Timestamp terms `deadline` and `expires_at` must shorten. Other strings
  and booleans are alternative commitments of the same type, including
  delivery dates and fee assignments. The proposal carries no authority to
  execute the revision.

Additions, repeated paths, no-op edits and empty change sets fail. A term
revision or a verifier requirement for a fresh permit takes precedence over
projection and envelope edits. The policy flag `require_new_permit` and
approval modes `require_new_permit` and `fresh_permit_required` can require
a hold. Only the hold uses `require_new_permit: true`. Otherwise projection
takes precedence over envelope edits. The caller must accept each applicable
restriction.

The receipt records H(O0) and H(O1) as `original_request_hash` and
`effective_request_hash`. Replay must produce exactly O1. The effective
constraints equal O1's constraints, extended for projections and holds by
`admitted_fields` or `admitted_terms` copied from its target.

For `allow` and `attenuate`, the receipt window must fit A's window
and end no later than O1's expiry. A denial grants no execution time.
The assessor checks that the denial's `issued_at` and `expires_at` are valid
and ordered, without requiring containment in A's window. The reference
verifier issues denials within A's window and uses A's expiry.

## Caller acceptance

The [caller policy](schemas/caller-policy.schema.json) is a local input.
After a valid admission check, a malformed policy yields `invalid_policy`
and `caller_should_execute: false` even for a denial or hold.
Both opt-ins default to false. Denial and a hold always block execution.
Otherwise `allow_envelope_narrowing` permits reduced limits and
`accept_partial` permits omissions. The caller checks all `required_fields`
and `required_terms` against the full O1 target, even for `allow` or a
change confined to the envelope. A missing name yields `decline_attenuation`
with `CALLER_REQUIRED_FIELD_OMITTED` or `CALLER_REQUIRED_TERM_OMITTED`.
The caller can stop even with an open verifier gate. Without a policy the
caller result is `not_checked` and `caller_should_execute` is null.

## Reported effects

A [post-execution receipt](../../schemas/post-execution-receipt.schema.json)
against a closed gate fails with `POST_EXEC_ADMISSION_NOT_EXECUTABLE`.
A report after caller refusal fails with `POST_EXEC_CALLER_ACCEPTANCE_VIOLATED`.
The assessor checks the admission ID, canonical digest of the entire
admission receipt, decision, transaction, runtime and H(O1). It requires
`issued_at <= started_at <= finished_at <= expires_at` using the admission
window. A passing effect check means the report is consistent with the
admitted scope. Read `outcome` to determine whether the operation succeeded.

`result.policy_violations` must be an array of strings matching
`^[a-z][a-z0-9_]*$` across each token. A malformed array or token yields
`POST_EXEC_SCHEMA_INVALID`. Any nonempty valid array, including local
tokens, yields `POST_EXEC_POLICY_VIOLATION`.

Each `result.side_effects[]` object permits only `effect_type`, the payload
for that type and an optional `amount`. The following payloads are required.

- For disclosure, each effect has `effect_type: field_disclosure` and
  `disclosed_fields`. The union must stay within O1. Success requires the
  full admitted set. A partial result contributes only the observed fields.
- For terms, each effect has `effect_type: state_transition` and a nonempty
  `transitions` map. Unadmitted or repeated keys fail. Each transition
  has exactly `before` and `after`, or exactly `before`, `after_if_met`,
  `after_if_unmet`, `condition_id` and `oracle`. The oracle contains only
  the matching `condition_id` and a boolean `met` that selects the branch.
  All uses of the same `condition_id` in one report must agree on `met`,
  including uses in separate effects.

```json
{
  "delivery_date": {
    "before": "2026-12-26",
    "condition_id": "slot-available",
    "after_if_met": "2027-01-15",
    "after_if_unmet": "2026-12-26",
    "oracle": {"condition_id": "slot-available", "met": true}
  },
  "credit_amount": {"before": 0, "after": 5000}
}
```

A copied ledger row without `effect_type: state_transition` and a
`transitions` map fails with `POST_EXEC_UNVERIFIED_RAW_EFFECT`. The same
code covers malformed transitions, conflicting oracle values and unsupported
numeric tokens in the post-execution receipt. For every outcome, each
non-null value, including `before` and the unselected branch,
must match the admitted term's type and domain. Quantity must be a
nonnegative integer. Booleans and integers are distinct. Timestamp terms
must use the same supported RFC 3339 form. Money values require the money shape.

A null `before` indicates that the prior value was absent. For `success`
and `partial_success`, a null realized value fails with
`POST_EXEC_EFFECTIVE_TERM_UNFULFILLED`. For `failed` and `cancelled`, both
values may be null if the operation never created the item. Every reported
money value in these two outcomes must use its admitted currency.

For a completed term, the realized value must equal the target and differ
from `before`. Compare money by currency and exact decimal value. Compare
`deadline` and `expires_at` by the instant they represent. Formatting changes alone
leave these values unchanged. Hashes retain the original JSON spelling.

| Reported outcome | Effect check and credit toward purpose |
| --- | --- |
| `success` | Require every admitted field or term. A missing, unchanged or off-target term fails with `POST_EXEC_EFFECTIVE_TERM_UNFULFILLED`. |
| `partial_success` | Check each reported transition for fulfillment and each disclosure for scope. Count only the reported, verified items. The set may be empty. |
| `failed` or `cancelled` | An empty list is valid. Check the form and boundaries of any reported effects without requiring fulfillment. Credit no items toward purpose. |

### Charges

Sum all side-effect `amount` values exactly by currency. An omitted charge
counts as zero. A `max_amount` requires its currency and bounds the aggregate
for every outcome. The two operation shapes have distinct charging rules.

- **Field disclosure** (`disclose_fields`, identified by `target.requested_fields`).
  A metered disclosure may charge up to `max_amount`. Without that cap,
  any positive charge fails with `POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED`.
- **Term commitment** (`commit_terms`, identified by `target.requested_terms`).
  Only money-valued terms retained in O1 authorize charges. If O1 has none,
  including when projection removed all of them, any positive charge fails
  with `POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED` for every outcome, even
  when a cap remains. For `success`, charges must equal the sum of all
  admitted money terms per currency, including shipping and other fees.
  For `partial_success`, use only the money terms completed in that report.
  A mismatch fails with `POST_EXEC_EFFECTIVE_TERM_UNFULFILLED`. For `failed`
  or `cancelled`, the admitted money totals remain upper bounds.

These checks cannot authenticate an oracle, observe the underlying resource
or detect a fabricated but internally consistent history.

## Purpose and summary

The [assessment](schemas/assessment.schema.json) keeps four independent
questions. A passing admission check can describe a denial. Missing optional
inputs leave their own layers `not_checked`. Failed admission leaves all
dependent layers `not_checked` with empty reason lists. A failed effect
check leaves purpose `not_checked` with the sole reason `EXECUTION_UNVERIFIED`,
even when purpose requirements are absent or malformed. No aggregate result
authorizes dispatch.

Supply `needed_fields` or `needed_terms` as lists of names in a separate
purpose object. The assessor compares them with verified effects. It returns
`satisfied` or `unmet_despite_valid_execution` with the missing names.
For a valid failure or cancellation report, all required names remain
missing and the purpose is `unmet_despite_valid_execution`.
`not_executed` means no execution was submitted for this assessment. It
cannot establish that no external action occurred.

Sort `admitted_items`, `verified_effects` and `missing_for_purpose` by
Unicode code point. The deterministic summary repeats the execution layer's
`verified_effects` exactly. It records the admission decision, verifier gate
and distinct change paths in replay order with their codes and visibility.
For a projection, a removed term must be absent from both `admitted_items`
and `verified_effects` after decoding its JSON Pointer segment.
A held candidate lists proposed items with a closed gate.
Free text carries no decision weight. The AL2 digest still covers the whole
receipt, so a changed summary requires a new digest link in a paired report.

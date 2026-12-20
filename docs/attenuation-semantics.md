# VATE Attenuation Semantics

## Status

This note defines the machine-readable attenuation surface for
`VATE-AL2-Verifier-Admission-v0.3` on the active `2026-09` artifact line
([`VATE AL2 Admission Interop Profile 2026-09`](profiles/vate-al2-admission-interop-profile-2026-09.md)).

Attenuation (`attenuate`) is a verifier-side admission decision recorded by the
party responsible for the target change.

## Short Walk-Through

An agent requests to write an object under `bucket:ops/staging/` while presenting
broader requested authority:

```text
write or delete objects under bucket:ops/* until 2026-05-09T01:00:00Z
```

Verifier decision:

```text
attenuate (mode: "narrow", require_new_permit: false)
```

Effective constraints:

```json
{
  "target_resource": "bucket:ops/staging/*",
  "tool_allowlist": ["files/write"],
  "expires_at": "2026-05-09T00:10:00Z"
}
```

The admission receipt records `original_request_hash`, `effective_request_hash`,
the structured `changes`, `effective_constraints`, `require_new_permit`,
evidence references, policy identifiers (with an optional policy snapshot
digest), and ordered reason codes. Target scope, permitted tools (dropping
`delete`), and expiry all narrow the requested authority without adding
permissions. Because `require_new_permit` is `false`, only the narrowed staging
write becomes a handoff candidate, and a later post-execution receipt must link
back to `effective_request_hash` rather than the broader original request. Had
the narrowed action required fresh human or principal approval
(`require_new_permit: true`), the receipt would close the execution gate
instead.

## Required Shape

When an admission decision is `attenuate`, the admission receipt MUST include an `attenuation` object with:

- `mode`
- `original_request_hash`
- `effective_request_hash`
- `changes`
- `effective_constraints`
- `require_new_permit`

The `changes` array MUST identify what the verifier narrowed.

Each change MUST include:

- `op`
- `path`
- `reason_code`

Each change SHOULD also include:

- `from` and `to` where applicable
- `reason_visibility` when the concrete basis is opaque or withheld
- `source_evidence_ref` when the narrowing came from a specific evidence item

The `reason_code` remains machine-readable even when the verifier cannot safely
disclose the full basis for a change. Regulated or sensitive verifier profiles
may emit a generic code such as `REASON_BASIS_WITHHELD` and mark
`reason_visibility` as `opaque` or `withheld`, while keeping the detailed basis
in verifier-controlled audit material, policy evidence, or protected logs.
Portable receipts should not force sanctions, abuse, fraud, or other sensitive
screening details into signed bytes when the applicable profile forbids
disclosure.

## Interpretation

`original_request_hash` identifies the requested authority before narrowing.

`effective_request_hash` identifies the authority the verifier admitted after narrowing.

For the current AL2 v0.3 corpus, both fields use the profile hash string grammar:
`sha-256:` followed by a lowercase 64-character hexadecimal digest.
Issuers normalize any input aliases their profile accepts before hashing.
Retained raw input belongs in a separate evidence artifact or annotation.

Without a request-binding requirement, the AL2 conformance checks verify that
the declared original and effective hashes are well-formed and differ, validate
the structured changes, effective constraints, and execution-gate rules, and
use `attenuation.effective_request_hash` as the admitted hash for post-execution
linkage. The runner accepts a `request.input_hash` that differs from
`attenuation.original_request_hash`. The receipt alone cannot establish the
preimage bytes of either operation.

Under the separate `vate-request-binding-v1` purchase-cap contract (exercised by
the standalone [purchase-cap bundle](../reference/request-binding/examples/purchase-cap/)
and the [four-case `request-binding-v1` corpus](../conformance/request-binding-v1/corpus.json)),
the receiver hashes the canonical original purchase operation and checks it
against `request.input_hash`. For attenuated purchases, it also requires
`attenuation.original_request_hash` to match that hash, applies the single
recorded spending-limit reduction, and checks the effective operation bytes
against `attenuation.effective_request_hash`. General preimage reconstruction
for other domains is outside that contract.
See the [receipt binding rules](receipt-model-v0.3.md#request-to-admission-to-effect-binding-invariant).

The post-execution receipt MUST link to the admitted effective request hash.
Before reporting linkage success, the reference runner checks the admission
receipt ID, executable admission decision, admission receipt digest, and the
comparison between `execution.effective_request_hash` and the hash selected by
the admission decision (`attenuation.effective_request_hash` for `attenuate`).
If a custom success fixture lists `linkage_checks` without explicitly naming the
admission-digest or effective-request-hash check, the runner still performs the
direct comparison and warns on a match rather than reporting an unverified
match.

When post-execution evidence references `original_request_hash` or another
different hash, the verifier or auditor SHOULD return
`POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH`—for example, when a USD 24.50
execution report fits numerically under both a requested USD 120.00 limit and
an attenuated USD 25.00 limit, but still cites the original USD 120.00 request.
In the [direct linkage API](../reference/vate-verifier-core/LINKAGE.md#failure-handling-and-result-meaning),
`POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH` covers a missing or malformed
compared hash (`request.input_hash` for `allow` or
`attenuation.effective_request_hash` for `attenuate`, checked against
`execution.effective_request_hash`) as well as two well-formed compared hashes
that differ; recipient-facing tools such as the
[Receipt Linkage Example](../reference/receipt-linkage-example/README.md)
report missing or unreadable inputs separately as `not_assessed`.

## Canonical Effective Constraints

The emitted AL2 admission receipt uses canonical effective constraint names.
Adjacent protocols, status inputs, or legacy candidate objects may use different
field names before admission evaluation, but a verifier must normalize any
accepted aliases before emitting an admission receipt.

The current canonical fields are:

| Field | Shape | Meaning |
| --- | --- | --- |
| `max_amount` | object with `currency` and `value` | Aggregate monetary cap for the admitted execution. |
| `tool_allowlist` | array of non-empty strings | Tools that remain allowed after narrowing. |
| `target_resource` | non-empty string | Target resource admitted after narrowing. |
| `approval` | object with `mode` and optional `policy_ref` | Approval constraint or escalation requirement. |
| `expires_at` | RFC3339 timestamp | Constraint-specific expiry that must not broaden the top-level admission window. |

`max_amount.currency` is a three-letter uppercase currency code. Emitted
examples should use a decimal string for `max_amount.value`, such as `"25.00"`,
to avoid JSON number rounding ambiguity. A verifier may accept a numeric input
amount before normalization, but the emitted receipt should preserve a stable
decimal representation.

`effective_constraints.max_amount` is an aggregate amount admitted for the
execution. Multiple side effects are summed; each side effect does not get a
fresh `max_amount` allowance. Future per-side-effect limits should use a
distinct field such as `max_amount_per_side_effect`.

`resource`, `max_amount_usd`, and string-valued `approval` are not canonical
emitted AL2 `effective_constraints` fields. If an implementation accepts them as
legacy or status-input aliases, it must normalize them before receipt emission:

```json
{
  "max_amount_usd": 25,
  "resource": "bucket:public/reports/*",
  "approval": "fresh_permit_required"
}
```

becomes:

```json
{
  "max_amount": {
    "currency": "USD",
    "value": "25.00"
  },
  "target_resource": "bucket:public/reports/*",
  "approval": {
    "mode": "fresh_permit_required"
  }
}
```

`changes[].path` may still point at the source request path that was narrowed,
such as `/target/resource` or `/constraints/max_amount/value`. That path records
where the verifier found the requested authority. It does not change the
canonical field names used in emitted `effective_constraints`.

## Common Modes

- `narrow` - the verifier reduced amount, scope, target, tool set, or time window
- `require_new_permit` - execution may not proceed until a fresh or narrower permit is issued
- `deny_if_not_accepted` - the verifier can proceed only if the runtime accepts the effective constraints

Either a true `require_new_permit` flag or the `require_new_permit` mode
closes the execution gate. A receipt with that mode and a false flag fails
attenuation validation. Its fixture `run` reports `actual_should_execute: false`.
A missing or non-boolean flag or an unrecognized mode also closes the gate.

`approval.mode` describes the approval constraint that remains in the admitted
authority. If that constraint calls for a fresh permit, the issuer must set
`attenuation.require_new_permit: true` (the reference runner validates `approval`
structure and explicit `attenuation.mode` / `require_new_permit` consistency,
not domain-specific `approval.mode` meanings).

The current profile distinguishes two execution-gate outcomes.

For `narrow` or `deny_if_not_accepted` with `require_new_permit: false`,
one admission receipt records both profile hashes, the machine-readable changes,
and the effective constraints. When
execution proceeds, the v0.3 linkage checks bind the post-execution receipt to
the specific admission receipt digest and the admitted effective request hash.

For `require_new_permit: true`, the admission receipt records the narrowing
decision, both request hashes, the changes, the effective constraints, and the
closed execution gate. Standardized predecessor/successor lineage linking that
receipt to a later re-issued permit or follow-on admission receipt is outside
the v0.3 profile.

## Conformance Expectations

The runnable conformance corpus checks that an attenuated receipt includes:

- both request hashes
- at least one machine-readable change
- effective constraints
- an explicit `require_new_permit` boolean
- change paths inside the AL2 attenuation boundary: request constraints, target,
  runtime, tools, or approval state
- a canonical money object with a finite, non-negative amount value when
  `effective_constraints.max_amount` is present

Candidate attenuation objects that attempt to mutate verifier policy state or
emit legacy aliases, string-valued approval constraints, malformed money
objects, or non-finite / negative amount values must fail closed across schema
and verifier semantic checks (including cross-field rules such as rejecting
`mode: "require_new_permit"` paired with `require_new_permit: false`, which the
verifier and reference runner enforce beyond basic JSON Schema types).

Conformance does not require a global policy language.
The verifier only needs to produce comparable admission and receipt semantics for the fixture.

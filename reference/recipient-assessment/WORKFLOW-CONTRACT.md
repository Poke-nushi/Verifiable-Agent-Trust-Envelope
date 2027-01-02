# Recipient workflow v2

`vate-recipient-workflow-v2` defines an offline review of VATE v0.3
admission and post-execution receipts. The receiver selects the operation
list, expected context, clock observations, keys, grants and saved history.
Authenticate these inputs independently of the sender. A result describes
the selected records. Permission to execute, retry or transfer stays with
the operator.

The [scenario](schemas/workflow-scenario.schema.json) and
[assessment](schemas/workflow-assessment.schema.json) schemas use JSON
Schema Draft 2020-12. The [comparison](COMPARISON.md) defines the other
two exchange formats. The Python entry point is
`RecipientAssessor.assess_workflow` under [API v2](CONTRACT.md#workflow-api-v2).
The [TypeScript reader](../../packages/vate-core-ts/src/recipient-workflow.ts)
returns the same native assessment.

The scenario's `current_revision` and every saved `selection_snapshot`
name an `evaluator_profile`. Both `vate-recipient-workflow-eval-v1` and
`vate-recipient-workflow-eval-v2` apply every rule below, including
effect rules. Changing the label changes the selection digest and the
history summary. It never enables an algorithm or relaxes a check.

## Inputs and byte identity

Use UTF-8 JSON without a BOM, duplicate decoded names, lone surrogates or
Unicode noncharacters. Allow at most 64 nested containers. Numbers are
integer tokens in the range −9007199254740991 through 9007199254740991.
Integer `-0` denotes zero. The wire limit is 2 MiB per scenario. Pass
original bytes to detect duplicate names and number spellings.

Identifiers match `[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}` in full.
Timestamps use RFC 3339 years 0001–9999, Gregorian dates, seconds 00–59,
an optional one to six fractional digits and Z or a numeric UTC offset up
to 23:59. Lowercase t and z are accepted. Compare UTC microseconds, treating
both zero offsets as UTC. All clock observations must share this time scale.

Use lowercase hex for every SHA-256 result. A profile hash prefixes the
64 hex characters with `sha-256:`. A digest descriptor has `alg` equal to
`sha-256` and the bare digest in `value`.

For [v0.3 fixture bytes](../../docs/conformance/digest-basis.md), encode
`json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)`
in ASCII without a newline. Sort names by Unicode code point, preserve
array order and escape non-ASCII characters and DEL with lowercase hex.
Use two UTF-16 escapes for each supplementary character.

| Digest | Exact input to SHA-256 |
| --- | --- |
| `payload_sha256`, `proof_sha256` and every key in `objects` | UTF-8 of the exact corresponding string after decoding the enclosing JSON |
| Post `admission.digest.value` | Fixture bytes of the complete decoded admission object, including extensions |
| `selection_sha256` | Fixture bytes of the entire plan under evaluation, copied unchanged into `selection_snapshot` |
| `delivery_prefix_sha256` | Fixture bytes of the array `deliveries[0:included_delivery_count]` |
| `inventory_sha256` | Fixture bytes of that array after removing only dated events later than `assessment_cutoff`, preserving undated events, duplicates and order |
| `report_sha256` and a successor's `previous_report_sha256` | Fixture bytes of the complete native assessment, excluding the API wrapper, case ID and ledger results |

Keep the report digest outside the assessment. The signature uses a
separate JCS signing input described below.

### Validate before selecting records

Each delivery identifies a receiver-assigned `operation_id`, `record_kind`,
`entry_id`, unique `event_id`, `received_at` or null, `payload_sha256` and
`proof_sha256` or null. The last two address receipt and compact JWS texts.
Check every object address, even unused ones. Resolve every delivery,
including events outside the current selection. An entry and kind always
bind the same operation, payload and proof.

During scenario validation, return `SCHEMA_INVALID` if any decoded string
in `objects` referenced by a delivery's `payload_sha256` exceeds 1,048,576
UTF-8 bytes.

Check every delivered payload against the JSON domain above and the
[admission](../../schemas/admission-receipt.schema.json) or
[post-execution](../../schemas/post-execution-receipt.schema.json)
field definitions for `version` `vate-0.3` and `profile`
`VATE-AL2-Verifier-Admission-v0.3`. Its `receipt_type` must match the
delivery kind. The Python and TypeScript readers and L-Full reject
malformed receipt fields during scenario validation with `SCHEMA_INVALID`.
They emit no assessment in that case. Extensions outside the defined
checks confer no authority.

- Require issuance by any dated arrival. Admission issuance must precede
  or equal expiry. Execution start must precede or equal finish, and
  finish must precede or equal post issuance.
- Check each evidence type and any `protocol_hint` against the 27 types
  and their allowed hints in the [v0.3 registry](../../registries/evidence-vocabulary.v0.3.json).
  Verify the shape of digest descriptors, verification records, policy
  snapshots, action bindings and optional proof metadata. A receipt's
  `proof` member cannot substitute for its detached proof.
- Only `attenuate` requires and permits `attenuation`. Its effective
  and original hashes must differ. Mode `require_new_permit` requires
  `require_new_permit: true`. Each change must cite a decision reason
  code. `from` and `to` accept any value in the JSON domain.
- Each `attenuation.changes[].path` must be an RFC 6901 JSON Pointer
  rooted at `/approval`, `/constraints`, `/runtime`, `/target` or `/tools`.
  The root may stand alone. Each additional segment starts with `/` and
  must be nonempty. Each `~` must be followed immediately by `0` or `1`.
  Reject segments equal to `.`, `..`, `__proto__`, `prototype` or
  `constructor`, and any segment containing U+0000–U+001F, U+007F,
  U+2028 or U+2029. Invalid paths yield `SCHEMA_INVALID`.
- For decisions and changes, `reason_visibility` may be `disclosed`,
  `opaque` or `withheld`. A true `reason_withheld` requires `opaque` or
  `withheld`. Require a boolean when supplied and nonempty strings for
  supplied summaries, source status references and source evidence references.
- Require a nonempty `effective_constraints` object. For both that object
  and optional `request.constraints`, reject `resource` and `max_amount_usd`.
  Validate `expires_at`, nonempty `target_resource`, nonempty strings in
  `tool_allowlist`, and `approval` with a nonempty `mode` and any supplied
  nonempty `policy_ref`. A `max_amount` requires a three-letter uppercase
  ASCII currency and a nonnegative safe integer or a string matching
  `(0|[1-9][0-9]*)(\.[0-9]+)?` in full.
- Require objects for side effects and for any `result.error`. Every
  supplied `tool`, `tool_id` and `name` on an effect must be a nonempty
  string. Each policy violation matches `[a-z][a-z0-9_]*` in full.

## Detached proofs and issuer grants

The `vate-jcs-detached-proof-v2` verifier takes up to 1,048,576 receipt
bytes and 16,384 proof bytes. Use `protected..signature` with canonical
unpadded base64url segments. The protected JSON object contains only
`alg` (nonempty printable ASCII), `kid` and `typ`. The `kid` is the
64-character lowercase hex SHA-256 of the complete SPKI DER. Select
`urn:vate:jcs-detached-v2:admission` or
`urn:vate:jcs-detached-v2:post_execution` from the required record kind.
Sign the ASCII bytes of `protected + "." + base64url(JCS(receipt))`.
Preserve the original protected segment. RFC 8785 JCS sorts names by
UTF-16 code units and emits UTF-8.

| Algorithm | Canonical public key in `spki_der_base64` | Raw signature |
| --- | --- | --- |
| ES256 | 91-byte P-256 SPKI with uncompressed on-curve point | 64 bytes, two 32-byte big-endian scalars r and s in order, each in range 1 through n−1 |
| ML-DSA-65 | 1,974-byte SPKI with 1,952-byte public key | 3,309 bytes, pure FIPS 204 with empty context |

Register 1–16 distinct keys. Each entry binds `alg`, canonical standard
base64 DER including required padding, and `key_sha256` equal to `kid`.
An optional `jwk_akp_pub` must exactly encode the ML-DSA-65 raw key in
unpadded base64url, corresponding to the [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964)
AKP `pub` member. ES256 entries exclude it. Reject inconsistent
registrations as `SCHEMA_INVALID`. No key lookup uses a sender URL.
Choose a duplicate-free subset of the two algorithms in
`verifier_capabilities.enabled_algorithms`. An empty array disables both.

### Signature result

Apply these steps in order and stop at the first matching condition.
The standalone verifier can receive arbitrary bytes. In a workflow,
malformed receipt JSON has already stopped scenario validation.

| Step | Condition | `status` | `reason` |
| --- | --- | --- | --- |
| 1 | Source is null | `not_assessed` | `MISSING_RECEIPT` |
| 1 | Supplied value is not bytes or its buffer is detached | `invalid` | `INVALID_BYTES` |
| 1 | Byte length exceeds the corresponding limit | `invalid` | `INPUT_TOO_LARGE` |
| 2 | Proof is null | `not_assessed` | `MISSING_PROOF` |
| 2 | Wrong compact form, bad segment encoding, invalid header JSON or missing or malformed required header members | `invalid` | `INVALID_DETACHED_JWS` |
| 3 | Additional protected members | `not_assessed` | `UNSUPPORTED_PROTECTED_HEADER` |
| 3 | `alg` is `none` | `invalid` | `ALG_NONE_FORBIDDEN` |
| 3 | Algorithm unknown or disabled | `not_assessed` | `UNSUPPORTED_ALGORITHM` |
| 4 | `typ` differs from the expected string | `invalid` | `RECEIPT_TYPE_MISMATCH` |
| 4 | Wrong decoded signature length for this algorithm | `invalid` | `INVALID_DETACHED_JWS` |
| 4 | No registered key with this `kid` | `not_assessed` | `UNKNOWN_KEY` |
| 4 | Registered key specifies a different algorithm | `invalid` | `KEY_ALGORITHM_MISMATCH` |
| 5 | Invalid UTF-8, BOM, malformed JSON, duplicate decoded keys, lone surrogates or Unicode noncharacters | `invalid` | `JCS_INVALID_JSON` |
| 5 | More than 64 nested arrays or objects | `invalid` | `JCS_EXCEEDS_MAX_DEPTH` |
| 5 | Fraction, exponent, non-finite token or integer outside the safe range | `invalid` | `JCS_UNSAFE_NUMBER` |
| 5 | Signature verification fails | `invalid` | `SIGNATURE_MISMATCH` |
| 5 | Signature verifies | `verified` | `SIGNATURE_VERIFIED` |

In step 1 check type, size and copyability for the source first, then
the proof. In step 2 both outer segments must be nonempty and the middle
segment must be empty. Apply the same JSON domain to the protected
header, with all header parsing failures mapped to `INVALID_DETACHED_JWS`.
A well-formed `typ` is a string. Compare its value only at step 4.

Step 5 ranks defects across the **whole** source, independent of token
order. Validate syntax, names and strings first, even beyond depth 64.
Exclude U+FDD0–FDEF and the last two code points of each of the 17 planes.
Count the root container as depth one. Treat `NaN`, `Infinity` and
`-Infinity` in value positions as number defects. A later syntax error
still wins. After valid syntax, depth wins over every number defect.

Emit `signature` with `profile` equal to `vate-jcs-detached-proof-v2`,
`status`, `reason` and all six fields below. Initialize the six to null.
Preserve values already set on any later failure.

| When | Fields to set |
| --- | --- |
| Step 1 passes | `source_sha256` of the original source bytes |
| A proof is supplied after step 1 | `proof_sha256` of the original proof bytes |
| Step 2 passes | `claimed_alg` and `key_sha256` copied from protected `alg` and `kid` |
| JCS succeeds in step 5 | `canonical_sha256` of the JCS bytes and `signing_input_sha256` of the ASCII signing input |

### Issuer authority

Each revision selects `authority_policy.algorithm_cutover`. Compare the
signed issuance time to `admission_pq_required_from` or
`post_execution_pq_required_from` for that kind. Null disables that cutoff.
Independent evidence of issuance time must come from another source.

| First applicable condition | `status` | `reason` |
| --- | --- | --- |
| Signature status differs from `verified` | `not_assessed` | `SIGNATURE_NOT_VERIFIED` |
| ES256 issued at or after the applicable cutover | `denied` | `ALG_NOT_ALLOWED` |
| First matching grant in array order | `authorized_under_policy` | `AUTHORIZED_GRANT` |
| No matching grant | `denied` | `NO_MATCHING_GRANT` |

Emit `issuer_authority` with `status` and `reason`. Include `grant_id`
only for a matching grant. Match key digest, algorithm, operation,
kind, issuer and role. Admission uses `verifier.id` and role `verifier`.
Post-execution uses `issuer.id` and `issuer.role`. Each grant's
`allowed_algorithms` contains only its key's algorithm. Require
`valid_from <= issued_at <= evaluation_time < valid_until`.

## Collection and linkage

Each plan selects 1–64 requirements with distinct IDs, operation/kind
pairs and kind/transaction/runtime triples. Use the first
`included_delivery_count` events of the append-only log (maximum 256).
Require `assessment_cutoff <= evaluation_time`. Build the visible array
as specified for `inventory_sha256`.

For each operation and kind, group visible deliveries by `entry_id`.
Keep the earliest dated event per entry, breaking ties by log order.
An undated observation counts as unknown only if its entry has no dated
event in that group. Select an event exactly when there is one dated
entry and no unknown entry. This selection also applies to undetermined
obligations and partial or unavailable inventories.

### Coverage and timeliness

Apply the first matching row. A required obligation has a `due_at`.
For a selected event, “timed” means `on_time` if `received_at <= due_at`,
otherwise `late`. Use its `event_id` or null if there is no selection.

| Condition | `record_coverage` | `coverage_reason` | `timeliness` |
| --- | --- | --- | --- |
| Receiver waiver with `waiver_digest` | `waived_by_receiver` | `RECEIVER_WAIVER` | `not_applicable` |
| Obligation undetermined | `unresolved` | `OBLIGATION_UNDETERMINED` | `not_assessed` |
| More than one dated entry | `unresolved` | `AMBIGUOUS_CANDIDATES` | `not_assessed` |
| Any unknown entry | `unresolved` | `UNKNOWN_ARRIVAL_TIME` | `not_assessed` |
| Inventory partial or unavailable | `unresolved` | `INVENTORY_NOT_CLOSED` | Timed if selected, else `not_assessed` |
| Selected event in closed inventory | `present` | `RECORD_PRESENT` | Timed |
| No selection and `assessment_cutoff <= due_at` | `pending` | `DUE_TIME_NOT_PASSED` | `pending` |
| No selection after the deadline | `missing` | `REQUIRED_RECORD_MISSING` | `missing` |

`waived_by_receiver` suppresses the row's collection and
`handoff_predecessor` checks. Still emit the waiver row with null
`event_id`, `MISSING_RECEIPT`, `SIGNATURE_NOT_VERIFIED`,
`NO_SELECTED_RECORD` and primary reason `RECEIVER_WAIVER`. A waiver
does not erase any delivery. Retain each declared admission's context
and separately check its unique selected candidate for use as a parent
or held proposal, even under a waiver.

### Linkage order

Record the row's signature and issuer authority independently. Run linkage
on a selected receipt even if **that receipt's** signature or grant fails.
A post also needs a trusted admission. Use the first applicable result
in the following tables. Every non-waived row checks its own
`expected_context.handoff_predecessor` whenever present, even without a
selected event.

The only valid values for `handoff_predecessor.slot_state` are
`unclaimed`, `claimed_in_progress`, `completed_executed` and `outcome_unknown`.

| Condition, in order | `receipt_linkage` | `linkage_reason` |
| --- | --- | --- |
| Own fence has any `slot_state` other than `unclaimed` | `mismatch` | `PREDECESSOR_ALREADY_ACCEPTED` |
| Own fence fails the exclusion test below | `mismatch` | `UNSAFE_PREDECESSOR_HANDOFF` |
| No selected event, including a waiver | `not_assessed` | `NO_SELECTED_RECORD` |
| Post lacks a declared admission with a unique selected event for this operation | `not_assessed` | `MISSING_ADMISSION_FOR_LINKAGE` |
| Post's non-waived parent has a claimed, completed or unknown slot | `mismatch` | `PREDECESSOR_ALREADY_ACCEPTED` |
| Post's non-waived parent fails the exclusion test | `mismatch` | `UNSAFE_PREDECESSOR_HANDOFF` |
| Row lineage or, for a post, parent lineage fails | `mismatch` | `INVALID_REAUTHORIZATION_LINEAGE` |
| Post's parent lacks a verified signature or authority under policy | `not_assessed` | `UNVERIFIED_ADMISSION_FOR_LINKAGE` |

A configured fence requires `all_intake_routes_closed_or_governed` true
and `unmanaged_external_route_possible` false. Require either
`explicit_generation_excluded` true or both `clock_write_committed` true
and a non-null `persisted_clock_high` strictly after `effective_expires_at`.
Equality still permits execution. The operator supplies the observation
and enforces the fence at intake.

For each `reauthorization_lineage`, use the selected admission for the
current operation. For a post, check its own lineage first, then the
admission's lineage, even when admission collection is waived.

1. Build directed edges from operation to `held_operation_id` for all
   declared lineages in the plan, including both kinds and waived rows.
   Reject self-links and any path from the operation that reaches a cycle.
2. Require a declared admission for the held operation and a unique dated
   selection that is `verified` and `authorized_under_policy` under the
   current plan. Reject **any** visible post for that operation, including
   undated, ambiguous, unsigned and waived entries.
3. Match the held receipt to its own admission context on transaction,
   runtime, action and both original hash checks below. The decision must
   be `attenuate` with `attenuation.require_new_permit` true. This is the
   held state `ADMISSION_HELD_FOR_NEW_PERMIT`. It must have been issued
   no later than the current admission.
4. The held admission must have no `mission_permit` with `digest.value`
   equal to `fresh_permit_digest`. The current admission must have at
   least one such entry with `verification.result` equal to `verified`
   and `verification.checked_at <= issued_at` of that admission.

These checks cover signed references. The receiver supplies the permit
selection and any independent permit validation.

### Admission context and decision

For an admission, use its own context. For a post, first run the table
against the parent admission and its own context. Then run it against
that admission with the post context overlaid by field name, retaining
omitted parent fields. Stop at the first failure in either pass.
A successful post pass continues to the next table.

| First applicable condition | `receipt_linkage` | `linkage_reason` |
| --- | --- | --- |
| `request.transaction_id` differs from `transaction_id` | `mismatch` | `TRANSACTION_ID_MISMATCH` |
| `subject.runtime` differs from `runtime` | `mismatch` | `RUNTIME_MISMATCH` |
| `request.action` differs from `action` | `mismatch` | `ACTION_MISMATCH` |
| `request.input_hash` or a supplied `attenuation.original_request_hash` differs from `original_request_hash` | `mismatch` | `ORIGINAL_REQUEST_HASH_MISMATCH` |
| Admission row with `deny` | `mismatch` | `ADMISSION_DENIED` |
| Post against `deny` or `require_new_permit: true` | `mismatch` | `POST_EXEC_ADMISSION_DENIED` |
| Held admission and `expected_admission_outcome` is `hold_for_new_permit` | `matched` | `ADMISSION_HELD_FOR_NEW_PERMIT` |
| Unexpected hold, or an expected hold on an executable admission | `mismatch` | `ADMISSION_OUTCOME_MISMATCH` |
| Mode `deny_if_not_accepted` without `caller_accepted_effective_request_hash` equal to the effective hash | `mismatch` | `CALLER_ACCEPTANCE_MISSING` |
| Admission row passes all checks | `matched` | `LINKAGE_MATCHED` |

An omitted `expected_admission_outcome` means `executable`. A held
admission requires a new permit, regardless of its attenuation mode.

### Post-execution receipt

For `allow`, use `request.input_hash` and `request.constraints` (empty
if absent). For `attenuate`, use `attenuation.effective_request_hash`
and `attenuation.effective_constraints`.

| First applicable condition | `receipt_linkage` | `linkage_reason` |
| --- | --- | --- |
| `admission.receipt_id` differs from parent `receipt_id` | `mismatch` | `POST_EXEC_ADMISSION_ID_MISMATCH` |
| `admission.digest.value` differs from the parent fixture digest | `mismatch` | `POST_EXEC_ADMISSION_DIGEST_MISMATCH` |
| `admission.decision` differs from parent `decision.outcome` | `mismatch` | `POST_EXEC_ADMISSION_DECISION_MISMATCH` |
| `execution.transaction_id` differs from parent `request.transaction_id` | `mismatch` | `POST_EXEC_TRANSACTION_MISMATCH` |
| `execution.runtime` differs from parent `subject.runtime` | `mismatch` | `POST_EXEC_RUNTIME_MISMATCH` |
| `execution.effective_request_hash` differs from the selected hash | `mismatch` | `POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH` |
| `execution.started_at` precedes admission issuance | `mismatch` | `POST_EXEC_OUTSIDE_ADMISSION_WINDOW` |
| `execution.finished_at` exceeds admission expiry or constraint expiry | `mismatch` | `POST_EXEC_ADMISSION_EXPIRED` |
| `result.policy_violations` is nonempty | `mismatch` | `POST_EXEC_POLICY_VIOLATIONS` |
| Amount or tool check fails | `mismatch` | `POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED` |
| Any selected transition rule fails | `mismatch` | `POST_EXEC_DERIVED_EFFECT_UNSATISFIED` |
| All checks pass | `matched` | `LINKAGE_MATCHED` |

Both ends of the execution window are inclusive. With a cap, each supplied
side-effect `amount` must have the cap currency and a valid `value` in the
same numeric domain as the cap. Sum those amounts exactly and compare the
total to the cap. With an allowlist, check each supplied `tool`, `tool_id`
and `name`. Omitted amounts and tool names contribute no observations.

Apply `expected_effect_rules` from both requirements. Each selected
`required_state_transitions` list contains 1–64 triples of nonempty
strings `target`, `before`, `after` with different before and after states.
Require each triple somewhere in `result.side_effects[].state_transitions[]`.
When rules apply, each supplied transition list must be an array of objects
with all three strings. A raw echo supplies no transition. A linked receipt
can report a failed operation.

## Saved reports and disposition

Save the complete native report and retain its digest independently.
Append the report to `prior_saved_reports` (up to 63). Each new revision
supplies the last report's digest as `previous_report_sha256` and the
receiver's reason for revising the plan as `revision_basis_digest`.
Revision one requires both fields with null values for a valid chain.

Start with zero preserved reports and no previous report. For each saved
report in order, check its frozen `selection_snapshot` against the last
preserved report. Evaluate it against its own prefix, cutoff, capabilities,
policy and evaluator label. Require byte equality of the two full reports
on the fixture basis. Only then advance the count and previous report.
Stop on the first fault. If no fault was found, check the current plan
against the last preserved report. Always evaluate the current rows.
Appending later deliveries cannot change a frozen prefix, even for
backdated arrivals. Detecting wholesale replacement requires a separately
retained reference.

| First failed check per revision | `archive_integrity.reason` |
| --- | --- |
| Revision differs from preserved count plus one, previous digest is wrong, or review set or namespace changes | `PREVIOUS_REPORT_CHAIN_BROKEN` |
| Missing or null basis after revision one | `REVISION_BASIS_REQUIRED` |
| Cutoff moves backward | `REVISION_CUTOFF_REGRESSED` |
| Evaluation time moves backward | `REVISION_EVALUATION_TIME_REGRESSED` |
| Prefix shrinks | `REVISION_DELIVERY_COUNT_REGRESSED` |
| A prior requirement ID disappears or changes operation, kind or expected context | `REQUIREMENT_REMOVED` |
| Saved assessment differs from replay | `HISTORICAL_REPORT_TAMPERED` |
| All applicable checks match | `VERIFIED` |

The exchange schema requires complete revision links. Direct readers
also diagnose a missing later basis, a null previous digest or an
inconsistent saved report with a valid snapshot through replay.
An absent or non-null revision-one `revision_basis_digest` is always
`SCHEMA_INVALID`, including in saved snapshots.

### Row and report output

Alongside JSON Schema validation, perform a semantic check that
`requirements[]` matches `selection_snapshot.requirements` one-to-one
in count, order and `requirement_id`, including waived requirements.
Each row includes `requirement_id`, `event_id`, `record_coverage`,
`coverage_reason`, `timeliness`, `signature`, `issuer_authority`,
`receipt_linkage`, `linkage_reason` and `primary_reason`. Select
`primary_reason` from the first matching row of this table.

| Condition | `primary_reason` |
| --- | --- |
| Linkage mismatch or untrusted parent | `linkage_reason`, including `UNVERIFIED_ADMISSION_FOR_LINKAGE` |
| Event selected and signature unverified | `signature.reason` |
| Event selected and authority denied | `issuer_authority.reason` |
| Parent missing for linkage | `MISSING_ADMISSION_FOR_LINKAGE` |
| Late record | `RECORD_LATE` |
| Coverage other than `present` | `coverage_reason` |
| Otherwise | `linkage_reason` |

Choose `review_disposition` from the first matching condition across all
rows, including diagnostics that did not supply the primary reason.

| Condition | `review_disposition` |
| --- | --- |
| Archive fault | `historical_integrity_failed` |
| `PREDECESSOR_ALREADY_ACCEPTED`, `UNSAFE_PREDECESSOR_HANDOFF` or `INVALID_REAUTHORIZATION_LINEAGE` | `handoff_or_lineage_unsatisfied` |
| Any other linkage mismatch | `receipt_or_effect_mismatch` |
| `UNVERIFIED_ADMISSION_FOR_LINKAGE` or any selected event without verified signature and authorized issuer | `signature_or_authority_unsatisfied` |
| Missing or unresolved coverage, late record or `MISSING_ADMISSION_FOR_LINKAGE` | `missing_or_ambiguous_records` |
| Pending record | `awaiting_records` |
| Otherwise | `all_selected_checks_satisfied` |

The native assessment contains exactly the following fields.

| Field | Value |
| --- | --- |
| `schema_version` | `vate-recipient-workflow-assessment-v2` |
| `receiver_id` | Scenario receiver ID |
| `selection_snapshot` | Evaluated plan with all supplied fields, preserving omitted members |
| `selection_sha256`, `delivery_prefix_sha256`, `inventory_sha256` | Three digests defined under [Inputs and byte identity](#inputs-and-byte-identity) |
| `archive_integrity` | Object with `ok` true exactly when `reason` is `VERIFIED`, and `reason` from the archive table |
| `history_summary` | Object with the four fields below |
| `requirements` | Ordered rows |
| `review_disposition` | Selected disposition |

Set `preserved_report_count` to the number of saved reports successfully
replayed. Set `previous_disposition` to the last preserved disposition or
null. Set `evaluator_changed_from_previous` and
`policy_changed_from_previous` by comparing `evaluator_profile` and
the complete `authority_policy`, respectively, to the last preserved
plan. Compare JSON values ignoring object member order and preserving
array order. Both flags are false without a preserved report.

For `--level reasons`, return the disposition and a `requirement_reasons`
object mapping **every** emitted requirement ID to its primary reason.
For `--level full`, also include `report_sha256` of the native assessment
above. Use the [comparison format](COMPARISON.md#exchange-files) for
the enclosing file.

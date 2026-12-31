# Can a fresh permit resolve a held order?

A verifier proposes 60 units against an order for 100. The principal approves
60. Can the caller proceed if the delivery date changed too? Can it proceed
if an earlier attempt can still execute? Either condition stops the new
submission in this experiment.

This [offline experiment](lineage_comparison.py) compares the records needed to
answer those questions, check the reported effect and determine whether the
requester's purpose was met. The Python and TypeScript readers in this
repository agree on all 14 [synthetic scenarios](comparisons/scenarios.json),
including the four [assessment layers](CONTRACT.md), ordered reasons,
deterministic summary and any permit lineage. If you maintain another
reader, [run it on the same input bytes](#compare-another-reader).

## Reproduce the comparison

Run from the repository root with Python 3.10 or later. The first command
regenerates [`comparisons/scenarios.json`](comparisons/scenarios.json) and
[`comparisons/expected-comparison.json`](comparisons/expected-comparison.json)
in memory and checks the exact bytes of both files.

```sh
python3 -I -B -S reference/attenuation-control/lineage_comparison.py --check
```

With the [TypeScript workspace](../../packages/vate-core-ts/README.md#verification)
available, run both readers and the local signature tests.

```sh
npm run ts:check && npm run ts:test
```

The [TypeScript tests](../../packages/vate-core-ts/test/attenuation-control.test.ts)
run the [Python vector generator](parity_vectors.py), pass the original bytes
to the TypeScript readers and compare the complete outputs. They also cover the
ten [control examples](examples/), malformed inputs, conflicting faults,
microsecond boundaries, currency totals, conditional transitions and all four
execution outcomes.

## What each reader sees

The VATE readers replay the admission against the selected request and
original operation. They check the candidate, any permit history and the
reported effects against the [control contract](CONTRACT.md). The experiment
also evaluates two non-VATE audit ledger projections, **L-Full** and
**L-Conventional**. Each evaluates its own records without a case ID or
a VATE verdict.

The VATE comparison records three decisions. `should_execute` requires an open
verifier gate, explicit caller acceptance and a passing lineage check where
applicable. If execution can proceed and a report is present, `accept_report`
records whether its effects pass. Only an accepted report can establish
`purpose_satisfied`. A valid failure or cancellation earns no credit toward
purpose. A null value means the decision is unavailable. For example, C13
has no report yet. In C14 the effect layer records
`POST_EXEC_CALLER_ACCEPTANCE_VIOLATED` while the comparison leaves both
post-execution decisions null because the caller declined. No reader
dispatches an operation.

**L-Full** receives the selected request, original and candidate operations,
changes, caller and purpose rules, transitions, charges, selected permit and
prior gate and closure facts. It reaches the same three decisions as VATE
in 14 of 14 cases. This measures decisions on those projected facts. The
comparison does not measure the cost of obtaining the facts or implementing
all receipt validation rules.

**L-Conventional** retains action scope and order ID from the selected
request, one budget cap, a final row, charges by currency and a success flag.
A partial success sets that flag. For orders and reservations it adds the
money fields in the final row by currency and checks each total against
the amount charged. This detects both overcharges in C10 and C11. A metered
disclosure uses the budget cap.

Across these 14 cases, L-Conventional allows four blocked submissions and
accepts two invalid reports. **False rejections = 0** for valid executions
and reports. It lacks the information to judge purpose in all five cases
where VATE and L-Full can decide it. The [saved results](comparisons/expected-comparison.json)
list each `false_pass`, `false_rejections`, `insufficient` decision and
`required_additional_observation`. The last field identifies facts to
retain for review even when decisions agree. Only explicit true/false
disagreements count as errors. C14 counts once at the execution decision.
The results describe this particular ledger design and these inputs.

## Fourteen paired decisions

Read each triple as **execute / accept report / purpose satisfied**.
A dash means unavailable. Only the report and this table pair IDs with slugs.

| ID | Scenario | VATE and L-Full | L-Conventional | What determines the result |
| --- | --- | --- | --- | --- |
| C01 | `mcp-partial-disclosure-accepted` | Yes / Yes / Yes | Yes / Yes / — | The caller accepts 7 of 10 fields. They include the store sales it needs. |
| C02 | `mcp-partial-disclosure-purpose-split` | Yes / Yes / No | Yes / Yes / — | The same seven fields omit the district total needed for comparison. |
| C03 | `mcp-silent-omission-rejected` | Yes / No / — | Yes / Yes / — | The verifier admitted all ten fields. The success report covers only seven. |
| C04 | `ucp-hold-resolved-quantity-revision` | Yes / Yes / Yes | Yes / Yes / — | The principal approved the held quantity of 60. The report shows 0 to 60 and a USD 25 charge. |
| C05 | `ucp-hold-candidate-drift-rejected` | No / — / — | Yes / — / — | The delivery date changed under the same order ID. |
| C06 | `ucp-stale-pre-hold-permit-rejected` | No / — / — | Yes / — / — | The permit predates the hold it names. |
| C07 | `ucp-independent-fresh-permit` | Yes / Yes / Yes | Yes / Yes / — | A fresh permit covers the operation independently. The report confirms all required terms. |
| C08 | `ucp-open-predecessor-unfenced-blocked` | No / — / — | Yes / — / — | An earlier narrowed admission can still execute. Closure remains unconfirmed. |
| C09 | `ap2-partial-settlement-completed-fee-only` | Yes / Yes / Yes | Yes / Yes / — | The requester needs only the goods. The report confirms them and charges USD 25, excluding shipping. |
| C10 | `ap2-partial-settlement-overcharge-rejected` | Yes / No / — | Yes / No / — | The final row shows USD 25 in goods. The USD 30 charge includes USD 5 for unfulfilled shipping. |
| C11 | `x402-removed-price-term-zero-charge` | Yes / No / — | Yes / No / — | The final row has no price term. The report charges USD 2. |
| C12 | `oidc-conditional-oracle-vs-raw-echo` | Yes / No / — | Yes / Yes / — | The report repeats only the final row, without a `before` state or an oracle identifying which branch applied. |
| C13 | `ucp-hold-resolved-before-dispatch` | Yes / — / — | Yes / — / — | The buyer approved the held order. The caller checks it before dispatch. |
| C14 | `mcp-report-after-caller-refusal` | No / — / — | Yes / Yes / — | The caller declined partial disclosure. A report still arrived with the same final fields as C01. |

The [conditional transition test](test_lineage_comparison.py) holds the
final row constant. VATE and L-Full accept consistent transitions and
reject both a final-row echo and contradictory oracle decisions for the
same condition.

## Evaluate a successor

Use Python `assess_hold_lineage` or TypeScript
[`assessHoldLineage`](../../packages/vate-core-ts/README.md#check-attenuation-and-permit-lineage).
Both return the successor's unchanged `assessment` and a separate
`lineage_layer`. A caller can still decline a resolved proposal.

Assess the successor and any predecessor against their respective selected
requests. For lineage, stop at the **first** failing check in the order
below. `UNFENCED_EXECUTABLE_PREDECESSOR` gives `blocked_by_open_predecessor`.
The [report schema](schemas/comparison-report.schema.json) lists the codes
for `approval_unconfirmed` and `candidate_or_hold_mismatch`.

1. If `prior_attempt_state` is `unresolved_open`, or a verified predecessor
   has an open gate without `confirmed_unused_or_closed`, return
   `UNFENCED_EXECUTABLE_PREDECESSOR`. The receiver supplies the observation
   from the system controlling the earlier attempt.
2. Match `authorized_permit_ref` to the exact [permit](schemas/permit.schema.json)
   bytes (`PERMIT_NOT_SELECTED`), then validate the permit
   (`PERMIT_SCHEMA_INVALID`).
3. Require an open successor gate. A non-null `resolves_hold_receipt_ref`
   also requires an allow or envelope narrowing. Otherwise return
   `SUCCESSOR_NOT_EXECUTABLE`.
4. Match the permit's principal, actor, runtime, audience and action to
   the successor request (`PERMIT_SUBJECT_MISMATCH`). Check that permit
   issuance precedes or equals submission (`PERMIT_AFTER_SUBMISSION`),
   then that the request expires by permit expiry (`SUBMISSION_OUTLASTS_PERMIT`).
5. For a linked hold, apply these checks in order.
   - Match the exact prior receipt bytes (`HOLD_REFERENCE_MISMATCH`).
     Require a verified, closed `substantive_term_hold` (an admission receipt
     with `require_new_permit: true`) or return `NOT_A_HOLD`. Require
     `not_executable` (`PRIOR_ATTEMPT_STATE_UNCONFIRMED`).
   - Match the earlier principal, audience and action to the new request
     (`PERMIT_SUBJECT_MISMATCH`), then check `PERMIT_BEFORE_HOLD`.
     The buyer must approve within `hold.issued_at <= permit.issued_at <= A_next.issued_at`,
     and because the hold cannot execute, approval may follow `hold.expires_at`
     if the permit still covers the new request.
   - Both the successor's original and candidate operations must preserve
     the held operation ID and entire target. Their tool lists must be
     subsets of the held list. Any held `target_resource` must still bound
     the successor's resource scope, and any held `constraints.expires_at`
     must remain in force or shorten. A violation gives `PERMIT_CANDIDATE_MISMATCH`.
   - The held cap, if present, bounds both successor operations and any
     `approved_max_amount` (`PERMIT_AMOUNT_MISMATCH`).
6. For a null hold reference, a supplied predecessor must pass verification
   and have state `not_executable` or `confirmed_unused_or_closed`. Without
   its receipt, any supplied prior artifacts, request reference or state
   give `PRIOR_ATTEMPT_STATE_UNCONFIRMED`, as does an invalid predecessor
   or unconfirmed state.
7. Compare `approved_operation_hash` with the canonical hash of the successor's
   original operation (`PERMIT_OPERATION_MISMATCH`). Finally, both operations
   must fit any `approved_max_amount` (`PERMIT_AMOUNT_MISMATCH`).

For a cap check, compare explicit caps in the same currency. If an operation
has no cap, compare the sum of retained money terms instead. Time boundaries
are inclusive to the microsecond. Success gives `hold_resolved` for a linked
hold and `independent_reauthorization` otherwise. The reader cannot discover
omitted attempts or establish that the supplied history is complete.

## Compare another reader

Export the 14 input sets without scenario names, assessments or ledger decisions.

```sh
python3 -I -B -S reference/attenuation-control/lineage_comparison.py --inputs > inputs.json
```

Read each entry under `cases`. Base64-decode `admission_receipt_bytes`,
`post_execution_receipt`, `permit_bytes`, `prior_admission_receipt_bytes`
and each value in the `artifacts` and `prior_artifacts` URI maps when present.
Keep references, policies, purpose requirements and `prior_attempt_state` as
JSON. The fields `expected_admission_request_ref`,
`prior_expected_admission_request_ref` and `authorized_permit_ref` represent
the receiver's independent selections of the current request, prior request
and permit, respectively.

Use the lineage reader if **any** of `permit_bytes`, `authorized_permit_ref`,
`prior_admission_receipt_bytes`, `prior_artifacts`,
`prior_expected_admission_request_ref` or `prior_attempt_state` is present.
Otherwise use the control reader. Select by field presence even when a
permit is missing. The presence of a post-execution receipt does not
determine whether execution was permitted.

Return `contract` equal to `vate-attenuation-lineage-comparison-v1` and a
`cases` object keyed by `C01` through `C14`. Each value contains the same
`contract`, the complete `assessment` and `lineage_layer`. Use an object for
lineage inputs and null otherwise. Running the script without flags prints
the reader-only example. The [report schema](schemas/comparison-report.schema.json)
also allows a full comparison with a top-level `summary` and a `slug`,
`vate`, `decision` and both ledger results for every case.

```sh
python3 -I -B -S reference/attenuation-control/lineage_comparison.py --compare reader.json
```

The comparator rejects duplicate keys, missing or extra fields, wrong types,
changed values and reordered arrays. Object member order and whitespace may
differ. A match establishes agreement of the submitted JSON with this snapshot.
It cannot establish who generated it or whether the reader processed the inputs.

## Evidence and trust limits

Each admission request in the [source scenarios](comparisons/scenarios.json)
pairs a domain evidence reference (`mcp-oauth`, `ucp`, `ap2`, `x402` or
`openid-connect`) with a second reference carrying the `oap_aport` hint.
Both use type and hint pairs registered in
[`evidence-vocabulary.v0.3.json`](../../registries/evidence-vocabulary.v0.3.json).
The comparison binds those references to synthetic `evidence_inputs` records.
It does not validate an upstream protocol, token, checkout or settlement.

The Python comparison assumes selected permits and trusted ledger rows.
A separate TypeScript test signs and verifies both row projections with the
same local key. The permit test uses detached JCS/ES256 under
`vate-local-jcs-es256-detached-v1`. Only a valid signature from the
receiver-selected principal key selects the permit. A valid actor signature
fails that authority check. Changing the permit ID invalidates the signature.

These are same-repository tests. An independently maintained issuer and
reader have yet to run this experiment. Remote exclusion, clock synchronization
across services, oracle authenticity and actual delivery remain unmeasured.

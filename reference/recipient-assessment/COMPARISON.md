# Compare a recipient workflow reader

Run another reader on the same 16 synthetic transactions and compare
decisions first. To locate disagreements, add one reason per requirement.
To check reproducibility, also compare the complete report digest.

## Exchange files

From the repository root, export the [inputs](comparisons/workflow-scenarios.json)
to a new file. Each entry under `cases` is one [scenario](schemas/workflow-scenario.schema.json).
Earlier reports in W15 and W16 are replay inputs. The export omits current
answers.

```bash
python3 -I -B -S reference/recipient-assessment/workflow_comparison.py --inputs workflow-inputs.json
```

Write one [external results file](schemas/workflow-external-results.schema.json)
with `schema_version` equal to `vate-recipient-workflow-external-v2` and
a `cases` object keyed by W01 through W16. For example, the disposition
entry for W01 is `"W01": {"review_disposition": "all_selected_checks_satisfied"}`.

| Level | Required per case |
| --- | --- |
| `disposition` | `review_disposition` |
| `reasons` | Disposition and `requirement_reasons`, mapping every emitted `requirements[].requirement_id` to its `primary_reason`, including `RECEIVER_WAIVER` for waived rows |
| `full` (default) | Both fields and `report_sha256`, the lowercase SHA-256 of the [complete native assessment bytes](WORKFLOW-CONTRACT.md#inputs-and-byte-identity) |

```bash
python3 -I -B -S reference/recipient-assessment/workflow_comparison.py --compare reader.json --level disposition
```

The CLI validates supplied fields and scores only the selected level.
It prints `match_count` and differences by case and field. Exit 0 means
all 16 matched at that level. Exit 1 indicates differences or invalid
input. A match concerns the submitted values for this snapshot. The
comparison cannot establish how another party produced those values.

To share a difference, include the case ID, reader version, comparison
level and differing values in [issue #2](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/issues/2).
Use [private reporting](../../SECURITY.md#reporting) for sensitive findings.

## What changes the decision

The last column shows satisfaction or the row or archive reason that
determines the reference disposition, with the replay result for W15.

| Case | Observation | Decisive result |
| --- | --- | --- |
| W01 | ES256 admission lowers the limit from USD 120 to 25, ML-DSA-65 post reports 24.50 and the transition | Satisfied |
| W02 | Held admission, committed unused expiry, new permit, accepted terms and completion at a second operator | Satisfied |
| W03 | Valid ES256 post issued after cutover | `ALG_NOT_ALLOWED` |
| W04 | ES256-only reader receives ML-DSA-65 | `UNSUPPORTED_ALGORITHM` |
| W05 | Runtime key signs an admission | `NO_MATCHING_GRANT` |
| W06 | Caller acceptance absent | `CALLER_ACCEPTANCE_MISSING` |
| W07 | Successor lacks the selected fresh permit | `INVALID_REAUTHORIZATION_LINEAGE` |
| W08 | Clock high equals inclusive expiry | `UNSAFE_PREDECESSOR_HANDOFF` |
| W09 | First operator has claimed the slot | `PREDECESSOR_ALREADY_ACCEPTED` |
| W10 | Signed echo omits the transition states | `POST_EXEC_DERIVED_EFFECT_UNSATISFIED` |
| W11 | USD 15.25 plus 10 exceeds 25 | `POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED` |
| W12 | Second operation absent after deadline | `REQUIRED_RECORD_MISSING` |
| W13 | Post still due | `DUE_TIME_NOT_PASSED` |
| W14 | Admission collection waived, parent unsigned | `UNVERIFIED_ADMISSION_FOR_LINKAGE` |
| W15 | New key and evaluator, earlier ES256 report preserved | `VERIFIED`, satisfied |
| W16 | Saved evaluator label changed | `HISTORICAL_REPORT_TAMPERED` |

## Plain-ledger comparison

The [fixed report](comparisons/expected-workflow-comparison.json) uses the
Python VATE disposition as the reference for this comparison. A false
satisfaction occurs when a ledger reports all checks satisfied and VATE
does not. An unnecessary hold is the reverse. These are relative to the
selected rules, with no measurement of real-world error rates.

| Reader | Matching dispositions | False satisfactions | Unnecessary holds |
| --- | ---: | ---: | ---: |
| VATE | 16/16 | 0 | 0 |
| L-Full | 16/16 | 0 | 0 |
| L-Conventional | 6/16 | 10 | 0 |

[Both ledger projections](workflow_plain_ledger.py) use HMAC-SHA-256 with
a public fixture key only to seal the projected batch and any included
history. Both verify the detached ES256 or ML-DSA-65 JWS for each receipt
they assess against registered public keys, subject to the enabled algorithms.
Neither receives case IDs or current answers.

L-Full receives the same observations, trust policy,
obligations, clock and route records, lineage, effect rules and history.
It selects entries by scanning the log and replays saved reports in its
own loop. It shares Python validation, timestamp and digest functions,
`check_record` (signature and authority), `coverage`, `linkage`,
`primary`, `disposition`, `revision_fault` and `report` to hold the rules
constant. The two representations reach the same decisions here.

L-Conventional receives the visible dated submissions, keyring and
verifier capabilities. It checks signatures, submitted pairs, execution
windows and reported constraints. It lacks the receiver's grant and
cutover rules, collection plan, acceptance, lineage, handoff observations,
required transitions and saved history. For example, it accepts W03's
valid signature and sees only one complete operation in W12. The ten
differences measure those missing checks in this projection.

The [TypeScript reader](../../packages/vate-core-ts/src/recipient-workflow.ts)
implements selection, proofs and replay separately. Its
[tests](../../packages/vate-core-ts/test/recipient-workflow.test.ts)
compare complete assessments and submit all three result levels. Both
readers are maintained in this repository. To reproduce the Python
fixtures byte for byte, run

```bash
python3 -I -B -S reference/recipient-assessment/workflow_comparison.py --check
```

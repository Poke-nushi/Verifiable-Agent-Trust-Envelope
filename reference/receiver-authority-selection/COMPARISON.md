# What changes when the receiver chooses the records?

The [16 synthetic inputs](comparisons/scenarios.json) cover two orders,
the issuers of their receipts, and changes to the receiver's review.
The [fixed report](comparisons/expected-comparison.json) records each
[assessment](CONTRACT.md) alongside the dispositions of two plain ledgers.
L-Full receives the same records, history and rules as VATE.
L-Conventional checks the latest submissions against a keyring without
the receiver's required set, deadlines, grants or history.

| Reader | Same disposition as VATE | Reported satisfaction prematurely | Held a satisfied case |
| --- | ---: | ---: | ---: |
| VATE | 16/16 | 0 | 0 |
| L-Full | 16/16 | 0 | 0 |
| L-Conventional | 7/16 | 9 | 0 |

With the same observations and rules, the representation alone gave no
decision advantage in these cases. The nine differences measure the selected
policies and the information available to them. They do not estimate an
error rate for deployed ledgers.

## What each reader sees

The Python and TypeScript readers each evaluate the whole archive. The
[parity tests](../../packages/vate-core-ts/test/receiver-authority-selection.test.ts)
compare complete reports and run the TypeScript results through the external
comparison command. Both implementations are maintained here.

[The ledger adapter](plain_ledger.py) checks the common input structure
and raw content addresses before projecting either batch. Each policy
checks an HMAC-SHA256 tag over its ASCII name, one zero byte and compact
fixture JSON of its batch. The key is public test material. The tag detects
changes between projection and evaluation. It supplies no issuer authority.
Neither projection supplies scenario IDs or the current assessment.

- **L-Full** receives the original bytes, delivery log, receiver rules
  and prior reports. It selects each revision's log prefix, checks
  the cutoff, groups arrivals by subject and entry, evaluates
  coverage, reconstructs past reviews and chooses the disposition separately.
  It shares the Python reader's helpers for receipts, signatures, grants,
  timestamps, receipt windows, linkage and report encoding. Before `linkage`
  compares a selected post with its parent admission, `inspect_record`
  requires a verified signature and an authorized issuer on that admission.
  Sharing these helpers holds those rules constant. The parity tests
  compare the Python reader with the separately written TypeScript reader.
- **L-Conventional** receives receipt texts and proofs from the current log
  prefix, the receiver's keyring and the current evaluator version. For each transaction,
  runtime and receipt type it keeps the last submission in log order.
  It checks signatures, receipt validity windows and execution time
  against the post's issuance time. It compares reported effects with
  the submitted admission, including the cap under v2. It receives no
  arrival times to compare with issuance. An admission alone can satisfy
  this policy. It lacks the required set, deadlines, inventory closure,
  scoped grants and prior reports. It rejects an unknown key and a post
  without its admission. An empty submission stays unresolved.

## Results by scenario

The short labels below map to the [disposition table](CONTRACT.md#disposition).
L-Full matches the VATE column throughout.
“Records missing” and “Records unresolved” both mean `missing_or_ambiguous_records`,
while “Authority denied” and “Signature unassessed” both mean `signature_or_authority_unsatisfied`.

| ID | Observation | VATE | L-Conventional |
| --- | --- | --- | --- |
| R01 | Complete, on-time A and B | Satisfied | Satisfied |
| R02 | Whitespace changes the source hash but preserves JCS | Satisfied | Satisfied |
| R03 | Both B receipts omitted past due | Records missing | Satisfied |
| R04 | A only, partial inventory | Records unresolved | Satisfied |
| R05 | B's post is still within its deadline | Awaiting | Satisfied |
| R06 | Registered runtime key signs an admission | Authority denied | Satisfied |
| R07 | Verifier grant covers only A | Authority denied | Satisfied |
| R08 | Unknown signing key included as a sender hint | Signature unassessed | Signature unassessed |
| R09 | Signed post names a different effective request hash | Linkage mismatch | Linkage mismatch |
| R10 | Two entries for A's post | Records unresolved | Satisfied |
| R11 | B's post arrives after review one, on the deadline | Satisfied | Satisfied |
| R12 | Receiver explicitly waives the overdue post | Satisfied | Satisfied |
| R13 | Both reporting keys stay registered. The second policy shortens A's grant and assigns the other key to B. | Authority denied | Satisfied |
| R14 | Evaluator v2 checks the reported amount against the cap | Linkage mismatch | Linkage mismatch |
| R15 | Someone relabeled the saved evaluator | History failed | Satisfied |
| R16 | A later selection silently drops B | History failed | Satisfied |

In R11 and R12 the earlier reports still say awaiting and missing,
respectively. In R13, A's reporting grant ends at 15:00 UTC, the exclusive
upper bound. The signature verifies at the 15:00 evaluation and the grant
no longer applies. R13 and R14 retain the original satisfied reports. R15 and
R16 distinguish a changed record of an earlier decision from a change to
the requirements for the next decision.

## Compare another reader

From the repository root, export the inputs to a new file.

```sh
python3 -I -B -S reference/receiver-authority-selection/selection_comparison.py --inputs inputs.json
```

Read each value in `cases` as one [scenario](schemas/scenario-input.schema.json).
Return [external results](schemas/external-reader-results.schema.json)
with `schema_version` equal to `vate-receiver-authority-selection-external-v1`
and a `cases` map with exactly R01 through R16. For each ID include
`review_disposition` and `report_sha256`, the [fixture digest](CONTRACT.md#bytes-and-time)
of the **complete** assessment. The input includes earlier saved reports
when required for replay. No current answer is in the export.

```sh
python3 -I -B -S reference/receiver-authority-selection/selection_comparison.py --compare results.json
```

Exit status 0 requires all dispositions and report hashes to match.
A difference returns 1 with the affected IDs and values. Malformed files
also fail. The command without options prints the local reader's results
in the same format. Both generators support `--output DIR` for a new directory.
A match covers this snapshot only. It cannot establish who ran a reader
or whether an implementation collected the underlying records independently.

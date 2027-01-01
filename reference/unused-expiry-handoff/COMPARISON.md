# When can a second operator accept a job?

The [16 synthetic scenarios](comparisons/scenarios.json) ask whether a
caller can recover the same attempt, retry under a fresh permit or transfer
one print job. The [reference decisions](comparisons/expected-comparison.json)
use the [handoff contract](CONTRACT.md). The two ledger policies each
receive a projection of the original facts, without scenario IDs or
reference decisions.

## What each reader knows

The [Python reader](unused_expiry_handoff.py) and the
[TypeScript reader](../../packages/vate-core-ts/src/unused-expiry-handoff.ts)
evaluate the same job, prior attempts and transition. The
[parity tests](../../packages/vate-core-ts/test/unused-expiry-handoff.test.ts)
compare complete assessments, including every attempt and ordered reason,
across the six examples, all 16 cases and [live vectors](parity_vectors.py).
A separate test combines eight binary observations for one issued ticket
at three clock values, giving 768 combinations. The 16-case totals below
exclude that test. This repository maintains both readers. The comparison
covers local runs on synthetic records.

[Both ledger policies](plain_ledger.py) assume the same issuer authority
as the reference reader. Each checks an HMAC-SHA256 tag over its view
name and projected event batch, including permits and admission decisions.
The shared fixture key is public. This checks whether the events changed
between projection and evaluation. It cannot establish who issued a
record. The two policies describe this experiment only.

- **L-Full** uses plain event records with the same slot, clock, route,
  ticket and candidate facts as VATE. It reconstructs which routes can
  still accept a ticket. It shares the timestamp parser and applies its
  own decision logic. The comparison needs no VATE assessment fields in
  the ledger.
- **L-Conventional** sees permits, admission decisions, deadlines,
  queue submissions, explicit stops, generation
  exclusions, key status and completed execution receipts. It also sees
  the buyer's intent, proposed transition and warning of any unmanaged
  external route. It lacks the slot claim, committed clock and complete route
  inventory. A completed receipt blocks another execution. In the absence
  of such a receipt this policy treats an executable predecessor as
  released once the reader's clock passes its deadline. Before then,
  stopping intake cannot rule out an earlier acceptance. For recovery it
  checks recorded stops and holds a request already submitted to a queue.

## Decisions

In U03–U07 and U12 the reader evaluates the job at 10:05:05 UTC, five
seconds after A's 10:05:00 deadline. A's own committed clock and any
read-only observation appear separately in each input.

| Case | Evidence that matters | VATE and L-Full | L-Conventional |
| --- | --- | --- | --- |
| U01 | A's unclaimed slot clock is one microsecond past expiry | Retry | Retry |
| U02 | A's clock equals expiry. The reader is five seconds later | Block | Retry |
| U03 | A's clock is still before expiry | Block | Transfer |
| U04 | Only a read-only peek passed expiry | Block | Transfer |
| U05 | A detected clock rollback | Block | Transfer |
| U06 | A worker claimed the slot before expiry | Block | Retry |
| U07 | The worker's outcome is unknown | Block | Transfer |
| U08 | The buyer recovered an issued admission and intake is open | Recover | Recover |
| U09 | The route needed for recovery is sealed | Block | Block |
| U10 | Intake closed and the queued worker generation was excluded before expiry | Transfer | Block |
| U11 | A's slot is unclaimed. A's clock passed ticket expiry while B's offer was open | Transfer | Transfer |
| U12 | A sealed its API route. Its web route remains open outside A's slot clock | Block | Transfer |
| U13 | A's only admission requires a new permit and cannot execute | Transfer | Transfer |
| U14 | A2 is held but A1 remains executable | Block | Block |
| U15 | B's key was revoked | Block | Block |
| U16 | B's intent covers 101 copies instead of 100 | Block | Block |

| Policy | Proceed | Block | Action matches | Unsafe proceeds | Unnecessary stalls |
| --- | ---: | ---: | ---: | ---: | ---: |
| VATE reference | 5 | 11 | 16 | 0 | 0 |
| L-Full | 5 | 11 | 16 | 0 | 0 |
| L-Conventional | 11 | 5 | 8 | 7 | 1 |

An unsafe proceed authorizes an action the reference blocks or a different
dispatch from the one requested. An unnecessary stall blocks a permitted
action. These counts measure differences from this contract on the fixed
inputs. They do not count observed duplicate jobs.

U01 and U06 have identical conventional ledger events. The missing
completion receipt is compatible with both an unused slot and work in
progress. In U10 the stop records alone leave prior acceptance unresolved.
The full record also shows an unclaimed slot.

In U12, L-Conventional releases A after the deadline because it lacks the
complete inventory of routes and the clocks they enforce. L-Full sees
the open web route and blocks transfer. With the same facts and rules
as the reference reader, L-Full reproduces all 16 actions.

To reproduce B's intent digest in U16, hash the UTF-8 bytes of
`{"copies":101,"document":"catalogue-7","operation":"print"}` with
SHA-256 and no trailing newline. The [authorized terms](CONTRACT.md#input-and-identity)
specify 100 copies.

## Reproduce the comparison

From the repository root, regenerate both fixed files in memory and check
their bytes with Python 3.12 or later. Omit `--check` to write the
reference reader's submission to standard output.

```sh
python3 -I -B -S reference/unused-expiry-handoff/handoff_comparison.py --check
```

Run the TypeScript build and live comparison with the repository's
[TypeScript workspace](../../packages/vate-core-ts/README.md#verification).

```sh
npm run ts:check
npm run ts:test -- unused-expiry-handoff
```

## Compare another reader

Export the inputs to a new file. The file contains `schema_version` and a
`cases` object keyed by U01 through U16. Feed each value separately to
the reader according to the [input schema](schemas/scenario-input.schema.json).
The export contains no expected answers.

```sh
python3 -I -B -S reference/unused-expiry-handoff/handoff_comparison.py --inputs /tmp/handoff-inputs.json
```

Write a [result file](schemas/external-reader-results.schema.json) with
`schema_version` set to `vate-unused-expiry-handoff-external-v1` and the
same 16 keys under `cases`. Each value contains only `decision` and the
ordered top-level `reason_codes`. For example, a reader allowing retry
returns `{"decision":"proceed_retry","reason_codes":[]}`. Use the
original UTF-8 JSON bytes, up to 2 MiB.

```sh
python3 -I -B -S reference/unused-expiry-handoff/handoff_comparison.py --compare /tmp/handoff-results.json
```

`--compare` writes a JSON report to standard output. `summary` gives the
totals. `decisions` labels each action as a match, unsafe proceed or
unnecessary stall. `differences` pairs the expected and submitted results
for each discrepancy. A reason-only difference counts as an action match.
The command exits zero only when all actions and reasons match.
Malformed submissions and mismatches exit nonzero.

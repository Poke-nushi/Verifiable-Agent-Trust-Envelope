# Can another operator take the job after expiry?

A buyer wants one print run. Printer A queued the request. Its ticket
expires at 10:05 UTC. At 10:05:05 the buyer still has no completion receipt.
Can the buyer send the job to printer B?

A queue ticket records submission. A worker accepts the job when it
claims the attempt's single execution slot. The
[16-scenario comparison](COMPARISON.md) shows why the slot matters when
the buyer has no completion receipt.

In [U11](COMPARISON.md#decisions), A's slot is unclaimed. A has committed
10:05:00.000001 to the clock that every route checks. A delayed worker
that supplies an earlier timestamp fails the rollback check. Any timestamp
at or above that committed value is past the inclusive 10:05:00 deadline
and fails with `AUTHORITY_EXPIRED`. B has a fresh permit, an executable
admission for the same job, an active key and an open offer. The buyer
can transfer the job.

In [U07](COMPARISON.md#decisions), a worker claimed A's slot before
expiry. A's clock reached the same value as in U11. The outcome of the
claim is still unknown, so the reader blocks transfer.

## Reproduce the decisions

Run from the repository root with Python 3.12 or later and the standard library.

```sh
python3 -I -B -S reference/unused-expiry-handoff/run_examples.py --check
python3 -I -B -S reference/unused-expiry-handoff/handoff_comparison.py --check
```

The first command builds six SQLite histories in memory and checks the
saved inputs and assessments byte for byte. The second checks the
[16 scenarios and ledger comparison](COMPARISON.md). Compare the U07
and U11 entries in the [inputs](comparisons/scenarios.json) and
[assessments](comparisons/expected-comparison.json).

| Example | What determines the decision |
| --- | --- |
| [Retry with a fresh permit](examples/post-expiry-unused-fenced-retry.json) | A's clock passed the deadline without a claim. |
| [Wait at the boundary](examples/inclusive-boundary-still-active-block.json) | A can still accept work at exactly 10:05. |
| [Review a claim](examples/slot-claimed-in-progress-past-expiry-block.json) | The worker took the slot before expiry. There is no completion record. |
| [Recover the same attempt](examples/same-operator-open-intake-recovery.json) | A has an executable admission and the requested route still accepts submissions. |
| [Transfer before expiry](examples/cross-operator-queued-generation-fenced-transfer.json) | A closed intake and excluded the queued worker's generation. |
| [Transfer after expiry](examples/cross-operator-post-expiry-fenced-transfer.json) | A's committed clock prevents a delayed worker from taking the slot. |

Run the store and reader tests with an explicit discovery directory.
This also works when Python omits the current directory from its import path.

```sh
python3 -P -B -m unittest discover -s reference/unused-expiry-handoff
```

## Read one job

Pass the `input` member of an example to
[`assess_unused_expiry_handoff`](unused_expiry_handoff.py) or
[`assessUnusedExpiryHandoff`](../../packages/vate-core-ts/src/unused-expiry-handoff.ts).
Each [assessment](schemas/assessment.schema.json) contains one entry per
prior attempt. A fresh retry or transfer requires `cleared_for_successor`
on every entry. An open attempt can still qualify for same-attempt recovery.
Use the top-level `decision`, `should_dispatch` and `reason_codes` for the
requested transition.

This experimental [contract](CONTRACT.md) specifies the clock, route and ticket evidence
the caller must obtain. The [SQLite engine](slot_engine.py) models a local
operator. The readers assess supplied records offline. They do not submit
jobs, cancel workers or verify an operator's history independently.

Related examples cover [switching printers](../mock-store/SUPPLIER-CHANGE.md),
[accounting for delayed tickets](../runtime-handoff-delayed-ticket/attempt-coverage/README.md)
and [write paths outside a generation check](../../docs/interop/icam-handoff-comparison.md).

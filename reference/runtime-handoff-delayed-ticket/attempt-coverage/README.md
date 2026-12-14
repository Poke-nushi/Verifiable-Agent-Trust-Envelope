# Did an earlier request also write the files?

A customer asks whether a job ran twice. The retry has receipts for both
files. How do you account for the earlier attempts when the job has changed
hands?

**Start with every ticket the provider issued for the job.** Check each
submission and look for evidence of writes. In this example, the handoff
request leaves out one ticket. Even a complete list can include a request
still in transit.

## Find the request still in transit

Run from the VATE repository root with Node.js 22. The first command uses
only the saved records.

```sh
example=reference/runtime-handoff-delayed-ticket/attempt-coverage
node "$example/replay.mjs"
```

In the [return-to-A history](../README.md), the provider issues two tickets
to runtime A. A signs each ticket to make a request. The provider refuses
A1. While A2 is in transit, the coordinator transfers the job to B and
then back to A. A receives ticket A3 for the retry.

| At each handoff | What the record tells you |
| --- | --- |
| Provider's issued tickets | A1 and A2 appear in `retained_attempts`. |
| Coordinator's request | `read_attempts` cites only A1. The provider saves the unsigned request alongside its own list. |
| Decisions so far | A1 was refused. **A2 has no submission decision yet.** The command prints its ID for follow-up. |
| Writes so far | The provider excluded the old worker and found no acceptance or writes. It reports `confirmed_unexecuted` for that generation. |

In this [local contract](../../runtime-handoff-sample/CONTRACT.md#operation-authority-and-uncertainty),
one provider controls the worker lock, acceptance log and output directory.
It can rule out writes by the previous worker before A2 arrives. It later
refuses A2 because the assignment changed. It accepts A3 and reports both files.

Two other histories show why both checks matter.

- In `handoff-both` the coordinator cites **both** tickets. The lists
  agree, yet A2 still has no submission decision at handoff.
- In `resend` the provider refuses A1 while A's key is suspended. The
  assignment stays with A. Once the key is active again, the provider
  accepts the same signed request. Check every submission of a ticket.

The offline Node.js command checks four file hashes and compares recorded
fields. For the VATE reader and the full-list control, set up `py` in the
[parent example](../README.md#run-and-reread-the-records). From the repository root, run

```sh
"$py" -IB reference/runtime-handoff-delayed-ticket/test_delayed_ticket.py -v \
  AttemptCoverageTests DelayedTicketTests.test_citing_every_ticket_does_not_supply_a_decision_for_each
```

## Can a new approval settle the earlier attempt?

[AMEP's VATE case 3](https://github.com/stafordtituss/amep/tree/ed44453ba741796383a0a92b88ab19dbb80c5ef2/interop/authzen-receipts/vate-03-confirmed-nonexecution)
shows how an earlier call can hold up a retry. Here, a reviewer receives
evidence in separate packets and carries the verifier's state forward.

The [synthetic AMEP records](records/amep.json) reuse VATE's attempt IDs
and file details. One host signs all three calls. AMEP evaluates those
calls without the VATE handoffs or assignment generations.

The [generator](regenerate.mjs) gives its test observer the same
`provider-local` label as the VATE provider. With a separate test key,
the observer signs one statement of nonexecution per earlier call and
two `L1` receipts per A3 variant. The VATE provider signed none of these
records. A refusal alone cannot establish nonexecution.

The AMEP JavaScript reference verifier checks `write_local` calls and
carries unsigned state in memory between packets.

Here, `preserved` means the reported writes fit the delegation given the
evidence reviewed. With `unresolved`, the reviewer needs more evidence.
Every history starts with evidence that A1 did not run. Rows 2 and 3
are successive reviews in the same history. The other rows each start
a new history.

| Evidence for the retry A3 | AMEP JS verifier at `ed44453` | What to check next |
| --- | --- | --- |
| 1. No signed A2 call in the evidence | `preserved` | Compare the signed calls with the provider's tickets. A2 is missing. |
| 2. Signed A2 call, no outcome | `unresolved` | The shared approval is on hold. Ask for A2's outcome. |
| 3. A2's signed `not_executed` statement arrives after that review | `preserved` | Reassess the same A3 receipts without repeating the writes. |
| 4. The statement arrives before the first review of A3 | `preserved` | Both earlier calls have signed outcomes. |
| 5. A2 outcome missing, new approval, same operation ID | `unresolved` | The operation is still on hold for A2. |
| 6. A2 outcome missing, same new approval, different operation ID | `preserved` | The original operation is still on hold for A2. Check how the two IDs relate. |

**A `preserved` result for A3 cannot tell you whether the reviewer ever
saw the signed A2 call.** Rows 1–4 use identical signed A3 records.
A3 gets identical results in rows 1, 3 and 4. Only rows 3 and 4 include
the observer's signed statement that A2 did not run. Give the next team
the issued tickets, the submission decisions and any evidence of writes.
Flag each attempt that still needs follow-up.

**Who keeps the job ID stable?** The host or runtime chooses AMEP's
[`operation`](https://github.com/stafordtituss/amep/blob/ed44453ba741796383a0a92b88ab19dbb80c5ef2/spec/amep-v0.2.md#L427-L436).
Once the verifier sees signed A2 without its outcome, it holds both
the approval and the operation. Row 2 reports the approval first.
Row 5 reports the operation hold. Both give `I7` and `held_outcome`.
The reason identifies which check decided the result.

Only the AMEP comparison assumes a new approval in rows 5 and 6.
In the saved VATE run, A3 reuses A's original admission.

In row 6 only the AMEP operation ID changes from row 5, along with the
signatures and digests that depend on it. The VATE job, arguments and
reported files stay the same. The verifier assesses A3 under the new ID
without settling A2. None of these assessments authorizes another write.

## Reproduce the comparison

Use Git and Node.js 22. From the VATE root, set `amep` to a trusted checkout
of [AMEP at ed44453](https://github.com/stafordtituss/amep/tree/ed44453ba741796383a0a92b88ab19dbb80c5ef2)
or fetch that revision into a new directory.

```sh
amep="$(mktemp -d)"
git -C "$amep" init -q
git -C "$amep" fetch --depth=1 https://github.com/stafordtituss/amep.git \
  ed44453ba741796383a0a92b88ab19dbb80c5ef2
git -C "$amep" checkout --detach FETCH_HEAD
```

The comparison checks both AMEP module hashes before import and verifies
the test signatures. Use the same checkout for the tests.

```sh
example=reference/runtime-handoff-delayed-ticket/attempt-coverage
node "$example/replay.mjs" --amep "$amep"
VATE_AMEP_CHECKOUT="$amep" node --test "$example/test_replay.mjs"
```

A separate test asks what happens **if both A2 and A3 wrote the files**.
It supplies two sets of synthetic receipts in opposite orders. In both
runs, this verifier flags the second set it reviews as a duplicate
(`I2`). Use the underlying records to investigate execution order.
The saved VATE run contains writes from A3 alone.

## What can the next team retrieve from the queue?

At handoff the provider has issued A2 and has yet to receive the signed
request. Can the next team use that ticket ID to locate the exact request
in your queue and track its outcome after the assignment changes?
If a new team assigns a different job ID, what ties it to that request?

In AMEP the hold identifies the signed invocation by ID and digest. The
ticket alone cannot supply that digest. This example includes the optional
`invocation_digest` on the outcome statements and effect receipts.
The AMEP invocation and the signed VATE request are separate objects.

In a [separate local replay](queue-entry/README.md), a queue records the
signed AMEP calls before dispatch. Compare its second entry with the
packets the verifier saw when it assessed A3.

The [VATE history](records/final.json) comes from one local run. The
provider issued ticket A3 before it refused A2. The AMEP fixture puts
the A2 statement before the A3 call on its own clock. The reviewer can
receive the statement later. Neither replay establishes that a real
queue exposed every attempt.

[Rebuild the records with fresh test keys](REBUILD.md)

# Did the verifier see the call that entered the queue?

A customer asks whether a job ran twice. A1, A2 and the retry A3 are
requests to create the same two files. A3 has receipts for both. The team
taking over can use queue entry 2 to find the signed A2 call and check
whether the verifier saw it. **If the call is missing, show the verifier
the signed call from the queue. If only its outcome is missing, ask the
provider for that outcome.**

To run your own comparison first, take the [four inputs](inputs/) and
their [format and key assignments](INPUTS.md).

## Replay the three histories

Use Node.js 22. From the VATE repository root,
[set `amep` to a trusted checkout of AMEP at ed44453](../README.md#reproduce-the-comparison).

```sh
q=reference/runtime-handoff-delayed-ticket/attempt-coverage/queue-entry
node "$q/replay.mjs" --amep "$amep"
VATE_AMEP_CHECKOUT="$amep" node --test "$q/test_queue.mjs"
```

The command checks the two AMEP module hashes and the [four input
hashes](pins.json). It prints the invocation IDs and digests, then the
AMEP JS result for A3 alongside a local comparison of the queue with the
actual inputs to `verifyPacket`. The comparison runs after AMEP has
reviewed the packets. Here, [`preserved`](../README.md#can-a-new-approval-settle-the-earlier-attempt)
means the reported writes fit the delegation given the evidence reviewed.
It leaves open whether the verifier saw every earlier call.

| Review of the same signed retry and receipts | AMEP JS at `ed44453` | What the verifier had seen for A2 |
| --- | --- | --- |
| H1 | `preserved` | No A2 call |
| H2 | `preserved` | A2 and the observer's signed `not_executed` statement |
| H3, first review | `unresolved` / `held_outcome` | A2 alone |
| H3, second review | `preserved` | A2 again with the signed statement |

In H3 the statement arrives after the first review. The verifier reassesses
the same A3 receipts. The second presentation of A2 adds no queue entry.

## Whose record is it?

The [capture](capture.mjs) puts the [existing synthetic AMEP calls](../records/amep.json)
through a new in-memory queue. It verifies the host signature and appends
a signed entry before making each call available for dispatch. A1 leaves
the queue while A2 waits. The recipient saves the signed head at entry 2.
The queue then accepts A3 and releases A2 and A3. The histories differ in
which evidence reaches the verifier and when.

The first pass assumes a separate queue operator. The
[I10 control](https://github.com/stafordtituss/amep/blob/ed44453ba741796383a0a92b88ab19dbb80c5ef2/spec/amep-v0.2.md#L2049-L2051)
assigns the same queue key to the host's operator. The difference in
presented calls remains visible, but the host's own log gives the next
team no independent corroboration. The test observer signs the outcome
statements with a third key.

The retained head detects a log that omits or changes an entry through
handoff. This local check covers what reached one verifier process.
It cannot establish real operator independence, prevent forks or cover
calls that bypass the queue. A queue entry establishes neither execution
nor permission to retry. The original VATE run had no queue. Its signed
requests are separate from these AMEP invocations.

## Generate and reread a new log

Keep `q` and `amep` set. The queue uses a fresh Ed25519 key in memory
so the same pinned JS tools can check both kinds of signature. Only the
public key is exported. The original host and observer evidence stays fixed.

```sh
work="$(mktemp -d)"
node "$q/replay.mjs" --amep "$amep" --capture "$work/run"
mv "$work/run/inputs" "$work/copy"
node "$q/replay.mjs" --amep "$amep" --inputs "$work/copy" "$work/run/pins.json"
```

Keep your own pins separate from the copy you receive. Replacing both the
files and their hashes can substitute a different queue and handoff point.
For a copy of the saved inputs, omit the final argument to use this
directory's pins.

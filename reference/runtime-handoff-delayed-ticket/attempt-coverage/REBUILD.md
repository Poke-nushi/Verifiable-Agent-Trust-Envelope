# Rebuild the handoff comparison

The [saved example](README.md) uses a `return-to-a` capture from
[VATE 45a538e](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/commit/45a538eb06174bb85876fdcd999f0b1929bb97fc)
on macOS arm64 with CPython 3.14.11 and OpenSSL 4.1.1. The saved AMEP
records and the rebuild use the same [generator](regenerate.mjs) and
[AMEP SDK at ed44453](https://github.com/stafordtituss/amep/tree/ed44453ba741796383a0a92b88ab19dbb80c5ef2)
with Node.js 22.

## If the saved example stops passing

The VATE reader checks four source hashes in [context.json](records/context.json).
After an update to any of those files, even a whitespace change,
`AttemptCoverageTests` reports `selected source version mismatch`.
To reproduce a past assessment, find the revision that introduced
the matching records and use its reader. From the repository root, run

```sh
example=reference/runtime-handoff-delayed-ticket/attempt-coverage
git log --oneline -- "$example/records/context.json"
```

Keep the original records with that revision.

If your change intentionally updates a pinned source, refresh the example
in the same PR after syncing the handoff sample. Follow both sections below.
Changing only the hashes would lose the link to the code used for the run.

## Make and check a new capture

Start in the VATE root. [Get the pinned AMEP checkout](README.md#reproduce-the-comparison)
and keep `amep` set. Use the same shell to set `work` and `py` by following
[Run and reread the records](../README.md#run-and-reread-the-records)
up to and including `cmp`. If the reports match, continue here.
When refreshing the saved example, run the parent's final Python test
command after the update.

Use the three files from that one local run. The generator relies on the
VATE reader to verify the capture. Before signing, it compares the staged
operation with the provider's registration, including the target.
It also checks the context bytes against both handoff requests.

```sh
example=reference/runtime-handoff-delayed-ticket/attempt-coverage
stage="$(mktemp -d)"
cp "$work/run/selection/return-to-a/context.json" "$stage/"
cp "$work/run/selection/return-to-a/operation.json" "$stage/"
cp "$work/saved evidence/return-to-a/final.json" "$stage/"
node "$example/regenerate.mjs" --amep "$amep" "$stage"
```

VATE creates new ES256 keys and attempt IDs. The generator creates separate
Ed25519 test keys in memory. It runs the same handoff and AMEP checks as
the [comparison](README.md), writes `amep.json` without overwriting an
existing file and prints four SHA-256 hashes of the staged files.

Compare the missing A2 decision at both handoffs and the six outcomes
and reasons with the table. The IDs, keys, signatures and hashes will
differ. For a reproduction, stop here. The saved example is unchanged.

## Update the saved example

In a separate working copy of the new revision, replace the four files
in `records/` together. Update their raw hashes in [replay.mjs](replay.mjs)
by filename. Keep the AMEP module hashes fixed unless the upstream
revision also changes. Record the capture revision and environment above.

From that working copy, run the full Python suite with the environment
from the capture and rerun the [AMEP comparison and tests](README.md#reproduce-the-comparison).
Check that no tests were skipped.

```sh
"$py" -IB reference/runtime-handoff-delayed-ticket/test_delayed_ticket.py -v
node "$example/replay.mjs"
node "$example/replay.mjs" --amep "$amep"
VATE_AMEP_CHECKOUT="$amep" node --test "$example/test_replay.mjs"
```

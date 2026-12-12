# What stops a delayed request after a handoff?

Runtime A signs two requests to create the same pair of files. The provider
refuses the first. The second is still in transit when the coordinator
hands the work to B. Can a recipient tell whether the handoff stopped A's
request, or whether B simply got there first?

The [VATE handoff sample](../runtime-handoff-sample/CONTRACT.md) records
who held the assignment when the provider decided. In one local history
the provider stops A's second request **before B even has a ticket**.
In runs where B completes the work, the files alone cannot tell you which
request arrived first. The records show why the provider refused A.

If you are investigating a possible duplicate after the job finishes,
[check each issued ticket against the submission decisions and reported writes](attempt-coverage/README.md).
Even when the handoff cites every ticket, one request can still be in transit.

## Deliver the old ticket before the new one

The provider issues A two tickets, A1 and A2, under one admission. Each
ticket identifies a distinct attempt. A signs each ticket to make a
request. Delivering a signed request to the provider is a submission.

The fixture suspends A's key after signing. The provider records a refusal
of A1 (`status_not_active`), zero acceptances and zero files. There is no
record of an unknown outcome for that generation. Once A's key is active
again, A2 can still run if the assignment stays with A.

The seven histories in the table deliver A2. Two more resubmit A1.
All nine use sequential deliveries. Each delayed A request arrives three
seconds after issue, with 57 seconds left on its ticket and its original
admission still in force.

| History | Next arrival | Last arrival | Final files | Final state |
| --- | --- | --- | ---: | --- |
| `no-handoff` | A2 accepted | — | 2 | `completed` |
| `before-b-ticket` | A2 refused, `old_generation` | — | 0 | `confirmed_unexecuted` |
| `handoff` | A2 refused, `old_generation` | B accepted | 2 | `completed` |
| `handoff-both` | A2 refused, `old_generation` | B accepted | 2 | `completed` |
| `b-revoked` | A2 refused, `old_generation` | B refused, `status_revoked` | 0 | `unresolved` |
| `b-first` | B accepted | A2 refused, `already_accepted` | 2 | `completed` |
| `return-to-a` | A2 refused, `old_generation` | A3 accepted | 2 | `completed` |

**When does A2 stop working?** Compare `no-handoff` with `before-b-ticket`.
Both histories end with only A1 and A2 in `tickets_issued`. In the second,
the handoff has committed when A2 arrives. B has no ticket, and the provider
reports no acceptance or write. This history ends there.

**Does A2 have to appear in the handoff request?** In `handoff` the request
cites A1 alone. In `handoff-both` it cites A1 and A2. Both stop A2 before
B's acceptance. The provider retains both tickets from its own journal.

**Does delivery order matter?** B creates two files in both `handoff` and
`b-first`. In `handoff`, A2 stops before B's acceptance.
The provider
[checks the assigned runtime and generation](../runtime-handoff-sample/sample/handoff_model.py)
in the [transaction that records acceptance](../runtime-handoff-sample/sample/handoff_provider.py).
Either mismatch gives `old_generation`. If B has already been accepted, the
provider returns `already_accepted` before reaching that check.

**What if the same runtime takes over again?** In `return-to-a` the operation
moves from A to B and back to A before B gets a ticket. A2 and A3 have the
same runtime, key, operation, input and admission. A2 still carries
generation 1. A3 carries the current generation, 3. Even checking both
the runtime and the authorization would miss this distinction.

Two more histories resubmit **the exact signed bytes of A1** in place of A2.
In `resend`, the provider accepts A1. In `resend-handoff`, it refuses A1
with `old_generation` and accepts B.

This provider leaves a refused ticket unconsumed. The return to A also
reuses A's original admission. These controls isolate the effect of changing
the assignment. This example neither requires nor recommends these retry
policies. For an example that requires a fresh policy decision on a new
attempt, see the [VATE case used in the ICAM comparison](../../docs/interop/icam-handoff-comparison.md).

## What the handoff establishes

The generation identifies the assignment. The operation revision also
advances when the provider issues another ticket. The coordinator can
list a subset of issued attempts in `read_attempts`, as long as it uses
the current revision. A [separate test](test_delayed_ticket.py) prepares
the request before A2 is issued and submits it afterwards. The provider
rejects it as `stale`. The assignment and journal stay unchanged.

A new handoff that commits under the provider's worker lock advances the
generation even if the earlier outcome is unresolved. If the old worker
holds the lock, the handoff returns `busy` and leaves the generation in place.
The [provider tests](../runtime-handoff-sample/sample/test_handoff.py)
cover unresolved effects (H06) and a worker competing with handoff (H08–H10).

Whether B can execute is a separate decision. In these histories the provider
can exclude the old worker and confirm that there was no acceptance or file
effect (`confirmed_unexecuted`). Issuing B's ticket makes the current
outcome `unresolved` again. B still needs its own current admission, signature
and key status. In `b-revoked` the fixture signs B's request, revokes B's key
and then submits the request. No files appear and the outcome stays unresolved.

The records let a recipient place each key status change relative to ticket
issuance and submission. The signing order comes from the test setup.
The signatures carry no signing time.

### What if A never gets a clear answer?

A separate test interrupts the provider immediately after it records A1's
refusal. The call returns `unknown` in both runs. With no handoff, A2
completes in the first run. In the second, A also records a signed
observation of the unknown outcome for A1. The provider now refuses A2
with `unresolved_current_attempt` and writes no files (see H06 and H11).
The call result alone cannot tell A whether retrying is safe.
This test uses a local interruption. The capture command stops if a
submission returns `unknown`.

## Run and reread the records

Start at the root of a trusted, clean Git checkout containing this example. Use
CPython 3.11–3.14 on macOS or Linux, SQLite, POSIX file locks and OpenSSL on
`PATH`. On macOS, check `openssl version` first. If it reports LibreSSL,
put OpenSSL ahead of it on `PATH`. These commands use Python 3.12 and
download the pinned wheels.

```sh
work="$(mktemp -d)"
git rev-parse HEAD > "$work/source-commit.txt"
python3.12 -IB -m venv "$work/venv"
py="$work/venv/bin/python"
"$py" -IB -m pip install --require-hashes --only-binary=:all: \
  -r reference/runtime-handoff-sample/requirements.lock
demo=reference/runtime-handoff-delayed-ticket
"$py" -IB "$demo/delayed_ticket.py" capture "$work/run" > "$work/first-report.json"
cat "$work/first-report.json"
```

Capture needs a new directory. Each history uses its own store, disposable
ES256 keys and a controlled clock. Capture removes the stores and private
keys before reading the 32 snapshots. The same local run creates both
`selection` and `evidence`. Keep your own `selection` with the expected
operations, public keys and capture record. You can move the evidence and
repeat the assessment offline.

```sh
mv "$work/run/evidence" "$work/saved evidence"
"$py" -IB "$demo/delayed_ticket.py" replay \
  "$work/run/selection" "$work/saved evidence" > "$work/replay.json"
cmp "$work/first-report.json" "$work/replay.json"
"$py" -IB "$demo/test_delayed_ticket.py" -v
```

### Reproduce the original assessment

Keep `source-commit.txt` to locate the checkout. It records Git HEAD only.
Replay uses `selection/capture.json` to compare SHA-256 hashes of
`delayed_ticket.py`, the [distribution manifest](../runtime-handoff-sample/SOURCE-MANIFEST.json)
and every selected context and operation. The local environment check
verifies the files listed in the manifest, including the model and reader.
If it reports unlisted bytecode, check for ignored files with
`git status --short --ignored -- reference/runtime-handoff-sample` and
use a fresh checkout.

If a hash in `selection/capture.json` differs, replay exits with code 3
before reading the histories. Restore the original files and selection.
Both environments must pass the sample checks.

Keep the selection separate from any evidence you receive. The hashes
depend on that trusted copy. They cannot authenticate a replacement selection
or attest to the running process. Replay calls the
[handoff reader](../runtime-handoff-sample/sample/handoff_reader.py) directly
without opening a [Recipient Inbox](../runtime-handoff-sample/CONTRACT.md#replay-and-source-versions).
The reader also checks four shared source hashes in each selected context.

Direct replay reports environment differences on stderr and continues.
Use the original environment for reproduction. To compare two environments,
keep the same selection and evidence, run the replay command with the
second interpreter and use `cmp` against the original report.

On 2026-12-13 (Japan time), one CPython 3.14.11 capture reproduced identical
report bytes on macOS arm64 with OpenSSL 4.1.1 across four interpreters.
CPython 3.11.18 and 3.14.11 used SQLite 3.55.0. CPython 3.12.16 and 3.13.18
used SQLite 3.54.1. This observation covers direct replay on one machine.
Inbox still pins its runtime.

If capture fails, it may leave partial files. Use a new directory for the
next capture. Only keep a capture for comparison after a successful run.

| Exit | Meaning |
| ---: | --- |
| 0 | The report is complete. A refusal or unresolved operation can be a valid result. |
| 2 | The supplied history is invalid or falls outside the comparison conditions. |
| 3 | Assessment unavailable. Check the selection, sources, local tools, file access or provider response. |
| 64 | Invalid command arguments. See usage on stderr. |

## Read the comparison

A successful replay reports what the reader found in the selected histories.
The test command checks the expected outcomes above. Use `cmp` to compare
the two reports for one capture. Fresh captures generate new keys and IDs.

- In `decisions`, compare `ticket_runtime` and `generation` with
  `assigned_runtime` and `assigned_generation` at the decision. The reader
  derives the assignment from the order of registration and handoffs in
  the provider's journal. The times `issued_at`, `expires_at` and
  `decided_at` use Unix seconds.
- In `decisions`, compare `files_at_decision` for A2. It is 0 in `handoff`
  and 2 in `b-first`. The one-based `event_index` points into that history's
  `final.json`. The top-level `files` count for each history is the final one.
- In `handoffs`, compare `cited` in `handoff` and `handoff-both`.
  Both lists of `retained` tickets include A1 and A2. The provider
  records an unsigned handoff request. Its list supplies `cited`, so replay
  cannot independently authenticate the coordinator. Labels follow ticket
  issue order within a history. Follow `states` across snapshots.
- In `resend` and `resend-handoff`, look at the second A1 entry in
  `decisions`. It shows `accepted` in the first history and `denied` with
  `old_generation` in the second. Replay checks that the two submissions
  within each history carry identical signed bytes.
- `snapshot_sha256` identifies the exact bytes of each snapshot. Two observations
  of the same journal at different times can have the same
  decisions but different hashes. `final_bundle_sha256` identifies the final
  snapshot. Replay reads records without submitting work (`is_execution_ticket`
  is `false`).

The provider checks generation before admission expiry, ticket expiry
and key status. Replay separately checks the ticket, its original permit
and admission receipt at the decision time. Expiry stops the comparison.
The reader checks the signed key state and its update window. When A
returns to active status, it replays the journal up to each decision on
A's requests. An earlier revocation, conflicting updates or a stale status
version disqualify the comparison even when the response used for that
decision says `active`. Later notifications do not change the earlier check.

The reader checks runtime signatures, signed key status and acceptance
decisions against the supplied history. The tests remove A2 from a retained
list and change a refusal reason in separate copies. The reader rejects
both changes even when the record hashes agree. Replay also rejects a
snapshot that diverges from the history already read.

One local provider reports the refusals, worker exclusion and files. The
records cannot establish that every write route appears in its journal.

## What if A2 is already in another queue?

Distinguish a queue taking a message from the provider accepting the work.
Try these orders in separate runs of the same operation. Keep the delay
comparable, A's key active and its ticket and admission within their time
limits. Record the operation and attempt IDs, the assignment on the ticket,
the assignment at decision time, the decision and the observed writes.

1. Hold A2 in the queue without handing off. Confirm that it can still execute.
2. Commit the handoff while A2 is queued. Release A2 before B gets a ticket.
   Look for a refusal tied to the change of assignment or generation, with
   zero acceptances and zero writes when A2 is refused. Expiry or suspension
   would leave this question open. Repeat after B gets a ticket but before
   B submits. Does issuing B's ticket change the result?
3. Let B complete first and repeat the delivery. Which check stops A2 now?

If your queue supports concurrent workers, try handing off after the
consumer checks its assignment but before it writes. Which operation
waits, and what record shows whether the write took effect?

If the operation returns to A with the same key and admission, what
distinguishes the old ticket from the new one? If the queue redelivers
the exact request refused during suspension, can it run after recovery?

Where does the consumer check who may still write? Which record could a
recipient inspect to verify that decision? The
[ICAM comparison](../../docs/interop/icam-handoff-comparison.md) examines
another part of the question. Its two fixtures signed identical rejection
payloads. Evidence about other paths to the same write changed whether the
verifier could recommend continuing.

# Resume delivery of a report after a handoff

Ann can open the report. The previous worker stopped before it could say
whether Ann's inbox received a notification. A new worker can grant Ben access
and notify him. Cam is outside the worker's grant authority.

If the manager allows partial delivery, Ben can receive the report while Ann's
notification stays on hold. When the inbox history returns, the worker can
notify Ann **only if the record establishes that no notification was sent**.
The same rights produce different results under two other instructions.

| Manager's request for three new recipients | Only Ann and Ben can receive new grants | What counts as complete |
| --- | --- | --- |
| `partial` | Grant and notify Ann and Ben. Keep Cam pending. | All three have confirmed delivery and current access. |
| `together` | Prepare a private draft and wait. | One commit established all three grants and inbox entries, and all three remain effective. |
| `prepare` | Prepare a private draft and stop. | The draft holds the selected report bytes. |

The table assumes permission to prepare and notify, complete history and
exclusive control of publication. A notification is an entry in a simulated
inbox. The desk cannot tell whether anyone opened it.

## Try the interruption

Run the example from the repository root with Python 3.10 or later. It uses
the standard library and the synthetic inputs in [the tests](test_folder_sharing.py).

```sh
python3 -IBS - <<'PY'
import sys
sys.path.insert(0, "reference/request-binding")
from test_folder_sharing import A, ONE, UNTIL, effects, rights, run, start

desk, first = start(people=[A])
run(desk, first, interrupt_after_grant=True)
second = desk.assign("second", until=UNTIL)
rights(desk)
desk.update(hidden={(A, "notice")})
record, result = desk.review(second)
print(result["actions"], result["needs"])
desk.apply(second, desk.adopt(second, record))
desk.update(at=ONE, hidden=())
record, result = desk.review(second)
print(result["actions"], result["confirmed"])
desk.apply(second, desk.adopt(second, record))
print(effects(desk))
print(desk.review(second)[1]["confirmed"])
PY
```

First, `actions` contains only Ben. The missing record is Ann's inbox entry.
After the history returns, Ben is confirmed and the only proposal is to notify
Ann. The three commits below show the worker, new grants and inbox entries.
A final read confirms Ann and Ben.

```text
[('first', ['Ann'], []), ('second', ['Ben'], ['Ben']), ('second', [], ['Ann'])]
```

Change `interrupt_after_grant` to `False` to lose the response after Ann's
notification. Both histories look identical to the successor while the inbox
record is hidden. Restoring the second history confirms Ann without a resend.

## Check the records for one decision

[The assessment](folder_sharing.py) takes two inputs. The receiving application
chooses the request and report references, principal, trusted source and
complete set of routes. It stores these in `context.target` and records the
worker and assignment number in `assignment.actor` and `assignment.generation`.
The separate `bundle` holds the original UTF-8 JSON texts
of the request, report and observation. The application preserves the report
as received, including whitespace and a final newline.

The report must be a top-level object accepted by
[`request_binding.decode`](request_binding.py). It uses UTF-8, rejects
duplicate keys and accepts only integer numbers from −9,007,199,254,740,991
through 9,007,199,254,740,991. An empty object is valid. A different report
version gives `WRONG_REPORT`. An array with the selected digest gives
`EXPECTED_REPORT_OBJECT`. Invalid JSON and unsupported values retain the
decoder's own errors.

Use a trusted acquisition path to pin the observation before sharing the
packet. The [reference checks](request_binding.py) compare bytes. A matching
digest alone cannot authenticate the source or establish its coverage.
Without a selection (`context=None`), the reader checks only the packet shape
and UTF-8 and asks the application to select the request. A missing original
calls for retrieving that version. A different version, source, assignment
or observation fails the check.

The example uses one clock. The request's `issued_at` must be at or before
`assignment.since`. The source observes access at `observed_at`, between
`assignment.since` and `assignment.until` inclusive. The receiver records
`observation_ref` and the time it received that observation (`received_at`).
Receipt cannot precede observation. Both fields may be null while waiting
for the first observation.

The decision time (`cutoff`) and any receipt time must be at or after
`assignment.since`. Earlier times give `CLOCK_CONFLICT` even with records
missing. A valid observation received after the cutoff gives `not_received`.
The receiver sets `max_age_seconds` from observation to cutoff, inclusive,
with a default of zero. An older observation requires a new read. The last
instant for new work is the earlier of `expires_at` and `assignment.until`,
provided the request and permissions still hold.

### Map a ledger to the decision

`ledger_packet` in the tests maps an independently selected job and revision
to two search routes. The example assumes a single authoritative grant record
and a single inbox entry per person for this request across those routes.
Count each effect once. If two routes mirror a record, establish its identity
before presenting it once. The assessment rejects a second row for the same
person and step, even if it repeats the first. Keep distinct or conflicting
rows separate so the check can detect the conflict.

Before sending the observation, restrict `viewers`, `rights.grant` and
`rights.notify` to the request's `recipients`. Other names cause `OUTSIDE_TEAM`.
For each query, include only those recipients searched in `checked` and
only their results in `rows`. An out-of-scope name causes `OUT_OF_SCOPE_ROW`.

| What to check in the source | How the assessment uses it |
| --- | --- |
| Job, report revision, source and snapshot time | Keep rows and searches for the selected scope. A row about yesterday's version cannot confirm today's notification. |
| Route, grant or notice, recipients searched and matching rows | An empty result means `unused` only for a person and step checked on every required route. Otherwise a missing row means `unknown`. |
| Separate searches on the same route | Keep only rows for the recipients of each search. Disjoint searches can establish the same coverage as one group search. |
| Recorded grant, withdrawal and current viewers | A visible grant remains in the history even if another route is missing. Its current effect still needs confirmation. Group access cannot undo a withdrawal. |
| Current draft and original batch commit | Retain `draft_ref` after publication. A recorded effect without the matching draft fails the check. Individual outcomes cannot establish simultaneous publication. |

In partial delivery a recipient who already has access can receive a
notification alone if the grant history is clear and the inbox is unused.
After a notification, loss of access never triggers republication under
this request. In simultaneous delivery a verified batch establishes the
original grant and notification for everyone. If Ann's grant is later
withdrawn or uncertain, Ben and Cam can still be confirmed. A record stating
that Ann was never granted access contradicts the commit.

Read `needs` for the records that could change a decision and `missing_routes`
for coverage gaps. The assessment performs no lookups. `confirmed` and
`complete` describe established results. Only `prepare` and `actions` describe
proposed work. Recheck the records after execution to count the effects.

For `together`, read `batch_hold` before the per-person `reasons`.
An `eligible` recipient may still be waiting for the rest of the group
(`need_whole_group`) or an atomic commit (`need_atomic_release`).
In either case `actions` is empty. A missing historical commit appears
in `needs` when it could establish a past batch.

### Replay a saved assessment

The trusted host can obtain the two byte strings with
`context_bytes, bundle_bytes = desk.materials(second, record)` while the
worker may read this job. For an authorized offline review, keep the first
in the receiver's own `receiver.json` and supply the second as `material.json`.

```sh
python3 -IBS reference/request-binding/folder_sharing.py receiver.json < material.json
```

The `historical` result reproduces the assessment at the saved cutoff. It
contains no execution handle. The host must check current permission before
releasing either file. A standalone process cannot revoke copies already
released.

## Recheck at the desk

[The live desk](folder_distribution.py) runs in one trusted application.
The example accepts a request of up to 4 KiB, a report of up to 512 KiB,
up to 128 recipients and a worker name of up to 128 characters. The byte
limits apply to the original UTF-8 texts. These local limits leave space for
escaped text and post-delivery records in a 2 MiB JSON packet. The separate
audit export budgets up to two commits per recipient. At 4 KiB of metadata
per commit, 128 recipients leave 1 MiB for names and spare capacity.

The controller owns assignments, rights, clock, visibility and audit access.
For grant, notification, inherited access and suspension lists, pass a list,
tuple, set or frozenset of names. Use `["Li"]` for a single person. A string
or a mapping fails before any rights change. To withdraw one existing grant,
pass a single name to `update`, as in `desk.update(withdraw="Li")`.

The controller gives a worker a session for the permitted calls. Reassignment
retires the old session and clears all rights, including permission to read saved records.
A read grant covers this job's history. It can allow confirmation after the
request expires or is withdrawn. Grant or notification rights alone cannot
open the archive.

`review` retains the original inputs and result. `adopt` selects that whole
proposal by local record identity. Editing the displayed result cannot
add a recipient. `apply` consumes the handle and checks the current assignment,
request, draft, rights, history and publication guarantees under the same lock
as the writes. Partial delivery can shrink to matching operations. A change
between notification alone and grant plus notification requires a new decision.
Simultaneous delivery requires one atomic release to the entire new group.
Each commit's `review_ref` identifies the receiver context used for adoption.

Run all the handoff tests, including the separate process and competing uses.

```sh
python3 -IBS -m unittest discover -s reference/request-binding -p 'test_folder_sharing.py' -v
```

This local example assumes the host controls all writers and mediates access
to the desk. Its state lasts for one process. It issues no AL2 admission and
provides no signature verification, restart recovery, cloud access control or
external message delivery. The [purchase admission API](ENTRYPOINTS.md) has
its own requirements.

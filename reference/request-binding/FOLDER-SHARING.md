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

| Question | Where to look |
| --- | --- |
| What can the worker do now? | `assess` returns `prepare` and `actions`. The [desk rechecks](#recheck-at-the-desk) before committing. |
| What is complete? | `assess` returns `confirmed` and `complete` for this observation. |
| Did a grant or notification match the required approval at that time? | [Check permission at the time of delivery](#check-permission-at-the-time-of-delivery) with `assess_delivery_authorization`. See each recipient's `grant` and `notice`. |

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

The simulated interruption requires exactly one allowed operation,
`share_and_notify` for Ann in this example.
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
for the first observation. Without an `observation_ref`, `assess` ignores
any bundled observation. A receipt time alone cannot select it.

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

One authoritative notification can establish delivery even if another
route remains unchecked. Check `missing_routes` before drawing conclusions
about duplicates. If no notification is visible, every route must be
checked before the worker can send one.

Each live `reasons` entry gives one reason. For instance, `need_exclusion`
can appear before `need_notification_right` or `need_grant_right`. Check
`rights` for the full set of permissions. Read `needs` for useful record
lookups and `missing_routes` for gaps even when rights are missing.
The assessment performs no lookups. `confirmed` and
`complete` describe established results. Only `prepare` and `actions` describe
proposed work. Recheck the records after execution to count the effects.

For `together`, read `batch_hold` before the per-person `reasons`.
An `eligible` recipient may still be waiting for the rest of the group
(`need_whole_group`) or an atomic commit (`need_atomic_release`).
In either case `actions` is empty. A missing historical commit appears
in `needs` when it could establish a past batch, even if every recipient
has since lost access.

### Replay a saved assessment

The trusted host can obtain the two byte strings with
`context_bytes, bundle_bytes = desk.materials(second, record)` while the
worker may read this job. For an authorized offline review, keep the first
in the receiver's own `receiver.json` and supply the second as `material.json`.

```sh
python3 -IBS reference/request-binding/folder_sharing.py receiver.json < material.json
```

The CLI replays the assessment at the saved cutoff. Its `historical` result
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

The host runs the desk. Its controller sets assignments, rights, clock,
visibility and audit access. The receiving application selects the
originals and passes them to the reader for assessment.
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

Run all the handoff and authorization-history tests, including the separate
process and competing uses.

```sh
python3 -IBS -m unittest discover -s reference/request-binding -p 'test_folder*.py' -v
```

This local example assumes the host controls all writers and mediates access
to the desk. Its state lasts for one process. It issues no AL2 admission and
provides no signature verification, restart recovery, cloud access control or
external message delivery. The [purchase admission API](ENTRYPOINTS.md) has
its own requirements.

## Resume after additional permission

After Ann and Ben receive the report, an additional grant right for Cam lets
the assigned worker review the remaining work. A fresh proposal contains only
Cam. An earlier proposal never grows when rights change. This continuation
uses the desk's existing `review`, `adopt` and `apply` operations.
`set_rights` replaces the full set of rights. Include any read and
publication rights the worker still needs.

The controller must keep live rights current through execution. Suppose
Cam's approval ends at 09:00:02. A proposal made at 09:00:01 can still
grant access at 09:00:03 if the controller leaves the grant right in place.
Removing that right before `apply` prevents the grant. A successor starts
with no rights. The controller can use the same approval when it covers
the successor. Restoring rights from an approval naming only the first
worker can let the successor act outside that approval.

Keep the original request when increasing rights for an existing recipient.
Extending the request's expiry changes its reference even if the operation
name stays the same. A new desk starts with no previous deliveries,
withdrawals or cancellation. Before enabling a replacement, stop the old
desk from delivering and reconcile the original records. Two live desks
can both deliver the same report. If the remaining work is uncertain,
resolve that gap before publishing again. For example, if the
original `partial` request expired and only Cam remains, the principal
can request delivery to Cam alone. Check that permission covers the new
request. An approval tied to the old request cannot cover it. This approach
cannot turn an instruction to deliver to everyone together into separate jobs.
Withdrawal permanently blocks another delivery to that recipient under
this request. The controller can lift a temporary suspension. Restoring
access does not repeat an earlier notification or change the past grant.

The controller can accept one approval covering acquisition of the selected
report and its delivery to the named recipients. For the historical check,
the approval source must bind that permission to the exact request and
report version. If the approval predates the choice of report, the source
must establish when it first covered that version. Do not backdate
`valid_from` to the general instruction without that evidence. An unknown
request or report reference cannot be represented inside a known scope.
Obtain the missing binding before relying on it. Keep any known restrictions.

The controller interprets the approval and sets the corresponding read,
preparation, grant and notification rights. General permission to read
records alone leaves delivery pending. If an authority supplies a different,
shareable report, select that report and its request explicitly.
The example does not derive or redact the alternative report.

For `together`, a worker with rights for only two recipients prepares the
private draft. Once all three are permitted, a fresh proposal releases the
whole group in one commit. A cancelled request stays stopped even if grant
rights subsequently increase. In `partial`, an unknown notification for Ann
does not prevent Cam's independently permitted delivery.

## Check permission at the time of delivery

The additional check, `assess_delivery_authorization`, compares recorded
access grants and inbox notifications with one approval
that the receiving application independently selects as required for the
chosen recipients. It returns a result for each effect. The `not_assessed`
list identifies acquisition (`read`) and draft preparation (`prepare`) as
outside this check even when every delivery matches. The historical result
leaves live rights unchanged and cannot authorize a retry.

Before delivery, a complete search can give `not_executed` with empty
`needs` whether the approval is valid, revoked or absent. This result
says nothing about permission to act next. The controller must check
the required authority before enabling the proposed work.

If one approval covers Ann and Ben and another covers Cam, obtain two
exports, selecting the corresponding recipients for each check. An export
covering the whole team exceeds either narrower selection. The desk does
not record which approval the controller used.

If Ann's grant required one approval and her later notification required
another, select the required approval for each effect independently of
the results. Check the same pinned export against both. Read `grant` from
the first comparison and `notice` from the second. An `outside_approval`
on the other row describes only that comparison. Without a trusted basis
for the selection, leave the overall question open.

### Resume after a disputed grant

Suppose Ann's grant preceded the required approval and the worker stopped
before notification. The successor may see `notify` for Ann because she
has access and her inbox is unused. Report the early grant to the controller
before proceeding with Ann. The controller can withhold her notification
right while it checks the approval selection and resolves her access.
With `partial`, Ben and Cam can still receive independently authorized
deliveries. Holding a notification does not remove access already granted.

The desk records no reason for a missing right. The controller must keep
the hold across assignments and rights changes. Restoring all rights can
make Ann eligible again. If her access must also stop, the controller
can use `desk.update(suspended=["Ann"])` for a grant made by this desk.
Supply the full suspension list on each update to that list. Suspension
persists across assignments. It cannot target inherited access alone.

### Select records to share

The authorized host calls `desk.delivery_records(session, recipients=[...])`
to obtain the selected history. The current read grant covers this job's
archive and also allows access to the report body. Retired sessions
and sessions without that grant cannot export the history.
The export includes the request and report references, principal, source,
observation time, checked recipients and each visible effect's time and
worker identity. It omits the report body, other recipients' rows, adoption
records, subsequent withdrawals and current access. Use a fresh observation
to check who can still read the report.

The original request still names everyone. The approval may do so too.
With `together`, even Cam's row alone can reveal when and by whom Ann
and Ben received access and notifications. Before sharing the records,
check that the reader may learn those facts as well as see the originals.

This reader uses the single `desk` route. A hidden effect stays unconfirmed.
For example, a visible batch can confirm live completion even if Ann's
notification is hidden from the export. The historical reader can only
assess the effects that the host released.
With `together` and `hide_batch=True`, the export reports no search coverage
before or after publication. The live desk can still search individual
grants and inboxes. Those searches can establish that a first release may
proceed. After publication they prevent a repeat, but only the batch
record can confirm that everyone received the report together.

### Check the selected originals

The host pins the export in `context.delivery_ref` before passing it to a
reader. It separately acquires an authoritative approval snapshot and pins
that in `context.approval_ref`. The bundle contains the original `request`,
`delivery` and `approval` JSON texts. Either of the last two may be absent.
The historical reader rejects either original if supplied without its pin.
The context also supplies the existing `target`, selected `recipients`,
trusted `approval_source`, historical `cutoff` and `time_basis`.

The result's `evidence` records the receiver's `cutoff` and `time_basis`,
the desk's `observed_at` and the checked `request_ref`, `delivery_ref` and
`approval_ref`. A missing original leaves its reference null even if the
host knows the expected digest. Without a delivery export, `observed_at`
is also null.

The export lists visible events in desk commit order. Times may repeat
but cannot go backwards, even across recipients. The reader rejects the
whole export if these conditions fail.

- In `partial` mode each event concerns one recipient. A grant and a
  notification can share one commit. If both appear in separate commits,
  the grant must come first even when the timestamps match. A notification
  can stand alone for inherited access or a hidden grant. The reader cannot
  establish who authorized inherited access.
- In `together` mode one visible event must account for all checked grants
  and notifications. The two searches can cover different recipients.

Suppose the selected search found no grant at 09:00:01. The desk granted
access at 09:00:03. A cutoff of 09:00:04 cannot extend that first search.
Even two exports at 09:00:03 can differ if the grant occurred between
them. Use the reference to identify the exact version. A timestamp alone
cannot order those two versions. A live observation and a delivery export
are separate reads. The host must establish their order and continuity
of the desk history. A new empty desk cannot speak for an earlier one.

### Approval snapshot

| Field | Meaning in this local example |
| --- | --- |
| `issuer` | The independently selected approval source. A matching digest alone does not authenticate it. |
| `scope` | The approved request, report, source, principal, recipients, operations and actors. `null` means the scope is unknown. |
| `scope.operations` | Any of `read`, `grant` and `notice`. This historical reader checks grant and notice effects only. |
| `scope.actors` | `"all_assigned"` permits every worker assigned by the trusted desk to this request. A list names permitted identities. An empty list permits nobody. `null` means the actor condition is unknown. |
| `valid_from`, `valid_until` | Inclusive bounds on permitted effect times. The source must guarantee a start at or after issuance. A missing bound (`null`) cannot establish permission within the window. |
| `revoked_at` | The first effective revocation instant, excluded from the allowed window. `null` asserts no revocation through `status_through`. |
| `status_through` | The instant through which the source reports complete revocation history for this approval. `null` leaves that coverage unknown. A stated `revoked_at` requires coverage through at least that instant. |

An unknown end date (`valid_until: null`) leaves the window unconfirmed.
For an open-ended approval the source can explicitly limit its statement
to the request's expiry if it guarantees coverage through that instant.
The receiver cannot infer this bound from the request alone.

One approval can cover preparation and delivery. The historical snapshot
accepts only the operations in the table. The desk's `notify` right lets
a worker create a `notice`.
Including `notify` or `prepare` in `scope.operations` gives
`INVALID_APPROVAL_OPERATION`. If a condition on delivery cannot be
represented, ask the approval source for clarification before relying
on the snapshot. Dropping a restriction could widen the permission.

The reader trusts the desk to record the assigned identity. Both sources
must use the same exact identifiers. The reader cannot tell different
assignments of the same identity apart. The snapshot contract
assumes at most one permanent revocation per approval, no reinstatement and
no later backdating into the covered history. A current status response
without those guarantees cannot be mapped to this snapshot.
Revoking the issuer's role affects an issued approval only if the
authoritative approval history records the resulting revocation.

The request and desk must use a common clock. The receiver selects
`time_basis="shared_clock"` when it can also compare that clock with the
approval source and the receiver's cutoff. Matching timestamp strings
cannot establish that trust. With a shared clock, records from after
the cutoff fail the check. With `unestablished`, the reader still checks
the request window against desk times and the approval source's own
timeline. It skips comparisons between those timelines and with the cutoff.

Each `grant` or `notice` result includes a `status`, one `reason` and
the recorded `effect` (actor and time) if available.

| Status | What it establishes | Possible reasons |
| --- | --- | --- |
| `within_approval` | The selected effect matches this approval's scope and covered, unrevoked time window. | `scope_and_time_match` |
| `outside_approval` | A known scope or time condition of this required approval is contradicted. This does not rule out a different approval. | `scope_mismatch`, `never_effective`, `before_approval`, `after_approval`, `approval_revoked` |
| `unconfirmed` | A necessary record or condition is missing. | `delivery_record`, `approval_record`, `approval_scope`, `approval_actors`, `approval_window`, `approval_status_at_effect` |
| `not_checked` | The receiver has not established a comparable time basis. | `comparable_time_basis` |
| `not_executed` | The selected export records a complete search with no such effect as of that version. | `complete_search_without_effect` |

A `scope_mismatch` does not identify the conflicting field. Recheck the
selected approval against the request, report, parties and operation.
A known contradiction is sufficient for `outside_approval` even if another
condition is unknown. For example, a permanent revocation at or before
`valid_from` leaves no permitted instant. The approval source alone
establishes that fact, even with unknown scope or incomparable clocks.
Only an observed effect can be outside the approval. For an unresolved
effect, `needs` gives one missing condition to investigate next. Its
`record` identifies the effect. Report any contradiction to the controller,
including one on an interrupted delivery. Do not resend.

### Try the same continuation on either side of approval

Ann and Ben have already received the report. A successor takes over.
Cam's approval takes effect at 09:00:02. The controller enables the
successor to deliver to Cam too early in the first run and on time in
the second.

```sh
python3 -IBS - <<'PY'
import sys
sys.path.insert(0, "reference/request-binding")
import request_binding as b
from folder_sharing import assess_delivery_authorization
from test_folder_reauthorization import C, ONE, THREE, FOUR, UNTIL, approval, originals, run, start

request, target = originals()
permit = approval(target)
permit["scope"]["recipients"] = [C]
approval_bytes = b.encode(permit)
for at in (ONE, THREE):
    desk, first = start()
    run(desk, first)
    desk.update(at=at)
    worker = desk.assign("second", until=UNTIL)
    desk.set_rights(read=True, grant=[C], notify=[C], exclusive=True)
    record, plan = desk.review(worker)
    desk.apply(worker, desk.adopt(worker, record))
    desk.update(at=FOUR)
    print(at, plan["actions"], desk.review(worker)[1]["complete"])

    delivery = desk.delivery_records(worker, recipients=[C])
    context = {"target": target, "recipients": [C], "approval_source": "approval-office",
               "approval_ref": b.reference(approval_bytes), "delivery_ref": b.reference(delivery),
               "cutoff": FOUR, "time_basis": "shared_clock"}
    bundle = {"request": request.decode(), "delivery": delivery.decode(),
              "approval": approval_bytes.decode()}
    result = assess_delivery_authorization(bundle, context=context)
    print({k: v["status"] for k, v in result["recipients"][C].items()})
PY
```

The first run reports `outside_approval` for both effects. The second reports
`within_approval`. Both remain completed deliveries and neither is repeated.
Without the delivery export, both historical checks return `unconfirmed`.
If access was granted at 09:00:01 but notification followed at 09:00:03,
the grant remains outside the approval while the notification is within it.

### What an ordinary ledger can establish

The [tests](test_folder_reauthorization.py) compare two decision procedures
on the same valid observations from one desk. The ordinary ledger uses
the same trusted revisions, scope rules and clock assumptions.
The six continuation cases cover the same worker, a successor, cancellation,
atomic delivery, read-only access and a missing history entry. Both readers
check the proposed actions and completion before resuming and after a retry.
Additional cases cover notification alone, inherited access, missing batch
evidence and time offsets. The readers agree on proposed actions and
completion in those cases. The historical comparison checks per-effect
statuses on the same selected records.

The desk alone executes the actions. The comparison does not exercise
the two-route mapping above or check malformed exports on the ledger side. A
ledger that also records the approval used for each effect could help
the receiver select that approval. The comparison does not measure
storage, acquisition costs, live enforcement or independent services.
Neither reader verifies approval issuance, signatures, role assignments,
clock synchronization or external delivery.

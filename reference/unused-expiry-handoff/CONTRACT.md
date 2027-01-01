# Unused authority and handoff v1

`vate-unused-expiry-handoff-v1` is an experimental contract for the VATE
discussion draft. It assesses one proposed dispatch for a registered job.
Each attempt has a single execution slot. A fresh attempt requires evidence
that no earlier attempt has been accepted or can still execute.

## Input and identity

Validate one object against the [scenario schema](schemas/scenario-input.schema.json)
and the identity and time rules below. Malformed input produces no
assessment. Python raises `ValueError("SCHEMA_INVALID")` and TypeScript
throws `TypeError("SCHEMA_INVALID")`. Inconsistent observations in a
well-formed input produce an assessment that blocks dispatch.

The Python and TypeScript entry points accept a decoded object or the
original UTF-8 bytes (`bytes` or `Uint8Array`). The wire limit is 2 MiB.
Reject duplicate members, trailing data and floating-point tokens.
Decoded JavaScript objects cannot distinguish `7.0` or `7e0` from `7`.
Pass the original bytes for wire-token validation. Worker generations
are integers from 0 through 9007199254740991. Identifiers use the schema's
ASCII alphabet. Digests are 64 lowercase SHA-256 hex digits.

- `job.job_id` identifies one logical operation across operators.
  The caller supplies `job.expected_intent_digest` from the authorized
  terms. The examples hash the UTF-8 bytes of
  `{"copies":100,"document":"catalogue-7","operation":"print"}` without
  a newline. The reader compares digests. The caller verifies the terms
  and binds the job, attempts, permits and records to their issuers.
  Set `job.unmanaged_external_route_possible` to true if the job could
  also execute through a path outside the registered attempts and routes.
- `prior_attempts` lists all registered attempts in review order.
  It must be nonempty. Attempt IDs are unique within the job.
  Route IDs and ticket IDs are unique within an attempt.
- Each route states whether claims enforce the operator's slot clock
  (`governed_by_slot_clock`). A seal (`route_sealed`) prevents all future
  claims on that route. `intake_closed` stops new submissions.
  `late_admission_blocked` prevents a pending application from producing
  a later admission. `excluded_generations` lists the worker generations
  barred from claiming on that route.
- `known_issued_ticket_ids` lists the tickets known to have been issued.
  `accounted_ticket_ids` lists those the operator reports as accounted for.
  Each ticket record binds its ID to a route and worker generation.
  Use `queue_entries` for queued tickets and the optional `issued_tickets`
  for tickets issued but not yet queued. Ticket IDs cannot repeat across
  the two lists. Each ID list and each generation list rejects duplicates.
- `transition` supplies `kind`, `evaluated_at` and either a recovery
  request or a fresh `target`. A recovery's `target_attempt_id` must
  identify a registered attempt.

Compare integer UTC microseconds. The supported RFC 3339 form uses a
valid calendar date in years 0001–9999, `T` or `t`, a time through
23:59:59, optional fractional seconds of one to six digits and `Z`, `z`
or a signed HH:MM offset. Leap seconds are outside this form.

The deadline is the earliest of `permit_expires_at`, `admission_expires_at`
and optional `ticket_expires_at`. Report it as `effective_expires_at`,
retaining the first spelling in that order on a tie. Ticket expiry
applies to the entire attempt. A fresh target uses optional
`offer_expires_at` in place of ticket expiry. All deadlines are inclusive.

An admission is executable when `admission_outcome` is `allow` or
`attenuate`, `should_execute` is true and `require_new_permit` is false.
Apply the same test to a fresh target.

## Local acceptance and time

[`OperatorSlotStore`](slot_engine.py) uses one SQLite database per operator
and one connection per worker. All attempts at that operator share one
monotonic clock. Each attempt stores its admission, routes, queue and slot.

`observe_clock`, `claim_slot`, `read_only_peek` and the `wall_now` argument
of `export_attempt_snapshot` accept a timestamp or a zero-argument clock
callable returning a timestamp. The store calls the clock inside the
transaction. Writers acquire the SQLite write lock with `BEGIN IMMEDIATE`
before sampling time. Concurrent workers should pass a live clock so
that timestamps follow lock acquisition order. Literal timestamps allow
deterministic replay and rollback tests.

1. `observe_clock` initializes or advances `persisted_clock_high` without
   claiming a slot. A timestamp below that value sets a persistent fault
   and raises `CLOCK_ROLLBACK`. The fault survives reopening the store
   and prevents further advances and claims. Equality is valid.
2. `record_admission` registers the attempt once. `enqueue_ticket` records
   intake with `accepted: false`. A queued ticket can still run after
   `close_intake`.
3. `seal_route` and `exclude_generation` serialize with `claim_slot`.
   If the worker claimed the slot first, the store reports `ALREADY_ACCEPTED`.
4. `claim_slot` requires an unclaimed slot, executable admission, active
   key, unsealed route and eligible worker generation. Direct submissions
   need open intake. Queued claims must match the ticket, route and
   generation. Use the operator's current time even for a delayed worker.
   Only a reading below `persisted_clock_high` sets a new rollback fault.
   Otherwise a healthy clock advances to the observed time. If that time
   exceeds the deadline, the store commits the clock and raises
   `AUTHORITY_EXPIRED`. Once the stored high has passed the deadline,
   every non-regressing reading is late. An on-time claim commits the
   clock, `claimed_in_progress`, `claimed_at` and any queue acceptance
   together.
5. Interruption leaves a claim in progress. `finish_slot` records
   `completed_executed` when the modeled work returns and `outcome_unknown`
   otherwise. Neither state releases the slot.

`export_attempt_snapshot` reads the attempt and clock in one transaction.
`persisted_clock_high` always reports the stored, committed high-water
mark. With `wall_now`, the export also reports `peeked_at` and
`clock_write_committed: false`, as does `read_only_peek`. The peek leaves
the stored clock unchanged. A peek below the stored high reports
`clock_monotonic_ok: false` without writing a fault. A peek at 10:05:05
can rule out a proposed recovery while a worker can still claim at
10:04:59 if the stored high permits it.

## Reading an earlier attempt

Produce one [attempt assessment](schemas/assessment.schema.json) per
prior attempt in input order. Copy its `attempt_id` and report its
`effective_expires_at`. Classify each attempt from its own snapshot.
Use the shared operator clock across attempts only for the dispatch
checks below.

### Snapshot consistency

The following conditions must all hold for a consistent snapshot.

- `admission_status` is `pending_reply_lost` if and only if
  `admission_outcome` is `unknown`. The slot state `outcome_unknown`
  describes work already accepted.
- Every slot state except `unclaimed` counts as claimed. A claimed slot
  requires an executable admission and a `claimed_at` no later than the
  deadline. The rule `claimed_at <= persisted_clock_high` always applies,
  including on a read-only peek. An unclaimed slot has no `claimed_at`.
- At most one queue entry has `accepted: true`. Acceptance requires a claim.
- If present, `peeked_at` requires `clock_write_committed: false` and
  `peeked_at >= persisted_clock_high`.
- A pending or executable attempt has at least one route. Every queued
  or issued ticket record names a declared route and a known ticket ID.
  Every accounted ID belongs to `known_issued_ticket_ids`.

### Classification order

Use the first matching row. Start `reason_codes` with the code shown,
or with an empty array for a dash. In the table, **high** means
`persisted_clock_high` and **committed** means `clock_write_committed`
is true. A route **remains** unless it is sealed or meets both conditions
below.

1. Intake is closed.
2. Every ticket record on that route in either list has an excluded
   worker generation. This holds when the route has no ticket records.

| Order | Condition | `authority_state` | Initial reason |
| --- | --- | --- | --- |
| 1 | `clock_monotonic_ok` is false | `clock_rollback_fault` | `CLOCK_ROLLBACK_DETECTED` |
| 2 | Any snapshot consistency condition fails | `snapshot_inconsistent` | `SNAPSHOT_INCONSISTENT` |
| 3 | Slot is `claimed_in_progress` | `slot_claimed_in_progress` | `PRIOR_SLOT_CLAIMED_IN_PROGRESS` |
| 4 | Slot is `completed_executed` | `completed_executed` | `PRIOR_ATTEMPT_EXECUTED` |
| 5 | Slot is `outcome_unknown` | `slot_outcome_unknown` | `PRIOR_SLOT_OUTCOME_UNKNOWN` |
| 6 | Admission is pending and every route is sealed and blocks late admission | `fenced_unaccepted` | — |
| 7 | Admission is still pending in any other case | `application_pending_reply_lost` | `PRIOR_ADMISSION_REPLY_UNRESOLVED` |
| 8 | Admission is non-executable | `non_executable_admission` | — |
| 9 | No route remains | `fenced_unaccepted` | — |
| 10 | Committed, high exceeds the deadline and all remaining routes enforce the slot clock | `expired_unused_fenced` | — |
| 11 | Committed, high exceeds the deadline and any remaining route bypasses the slot clock | `unfenced_route_open` | `UNFENCED_ROUTE_REMAINS_OPEN` |
| 12 | `clock_write_committed` is false and any of `evaluated_at`, high or `peeked_at` exceeds the deadline | `clock_unconfirmed` | `CLOCK_OBSERVATION_NOT_FENCED` |
| 13 | High equals the deadline | `active_at_inclusive_boundary` | `PRIOR_ATTEMPT_AT_INCLUSIVE_BOUNDARY` |
| 14 | `queue_entries` is nonempty | `queued_still_executable` | `QUEUED_ATTEMPT_STILL_EXECUTABLE` |
| 15 | Otherwise | `active_unclaimed` | `PRIOR_ATTEMPT_STILL_EXECUTABLE` |

### Ticket coverage

After classification, check every known ticket ID. An ID is uncovered
if it is missing from `accounted_ticket_ids` or appears in neither
`queue_entries` nor `issued_tickets`. If any ID is uncovered, apply
the first matching rule.

1. If at least one route is declared and all declared routes are sealed,
   keep the classification and its reasons.
2. For an executable attempt classified as `fenced_unaccepted` or
   `expired_unused_fenced`, require `clock_write_committed: true` and
   `persisted_clock_high` strictly past expiry. This clock covers the
   missing tickets only if **every unsealed route** enforces it, including
   routes closed by generation exclusion. If all these conditions hold,
   set the state to `expired_unused_fenced` and leave the reasons empty.
3. Otherwise append `UNACCOUNTED_ISSUED_TICKET` once, after any initial
   reason. For a non-executable admission only rule 1 covers missing tickets.

Set `cleared_for_successor` to true exactly when the final state is
`non_executable_admission`, `fenced_unaccepted` or `expired_unused_fenced`
and `reason_codes` is empty.

## Transition decision

Return an [assessment](schemas/assessment.schema.json) with the job ID,
transition kind, all attempt assessments and the result below. Set
`scope_note` to `governed_slot_and_registered_attempts_only`.

| `decision` | `should_dispatch` | Top-level `reason_codes` | `recommended_next_step` |
| --- | --- | --- | --- |
| `block` | false | `["ALREADY_ACCEPTED_REVIEW_REQUIRED"]` | `review_existing_execution` |
| `block` | false | Any other single blocking code | `hold` |
| `proceed_recover` | true | `[]` | `dispatch` |
| `proceed_retry` | true | `[]` | `dispatch` |
| `proceed_transfer` | true | `[]` | `dispatch` |

### Checks for every transition

Evaluate all prior attempts before choosing a single top-level reason.
A later hold does not clear an earlier executable attempt.

1. Scan the attempts in input order for `CLOCK_ROLLBACK_DETECTED` or
   `SNAPSHOT_INCONSISTENT`. Block with the first such code. A fault on
   a later attempt cannot displace an earlier inconsistency.
2. If any attempt reports `UNACCOUNTED_ISSUED_TICKET`, block with that code.
3. Follow the table for the requested transition. Stop at the first
   matching row and block with its code. Use the success decision only
   if no row matches.

For each `operator_id`, take the maximum `persisted_clock_high` across
all its prior attempts as its **committed high**. Its **observed high**
is the maximum of that value and all its `peeked_at` values. Include
cleared attempts and read-only snapshots in both calculations. A peek
contributes only its stored high to the committed maximum. Ignore an
absent time and omit both maxima for an operator with no prior attempt.

### Recover the same attempt

For `recover_same_attempt`, select the target by `target_attempt_id`.
Every other registered attempt is a sibling, including attempts at
other operators. For expiry use the later of `evaluated_at` and the
target operator's observed high. This includes the target's stored
clock and any peek, regardless of `clock_write_committed`.

| Order | Blocking condition | Code |
| --- | --- | --- |
| 1 | The target's operator differs from `target_operator_id` | `RECOVERY_OPERATOR_MISMATCH` |
| 2 | Any sibling has a claimed slot | `OTHER_ATTEMPT_ALREADY_CLAIMED_OR_EXECUTED` |
| 3 | Any sibling has `cleared_for_successor: false` | `CONFLICTING_EXECUTABLE_ATTEMPT` |
| 4 | The target has a claimed slot | `ALREADY_ACCEPTED_REVIEW_REQUIRED` |
| 5 | `job.unmanaged_external_route_possible` is true | `UNMANAGED_EXTERNAL_ROUTE_OPEN` |
| 6 | The target admission is not `issued` or fails the executable test | `RECOVERY_AUTHORITY_NOT_EXECUTABLE` |
| 7 | The target's `intent_digest` differs from `job.expected_intent_digest` | `RECOVERY_INTENT_MISMATCH` |
| 8 | No route matches `dispatch_route_id`, or the matching route is sealed, closed to intake or excludes `worker_generation` | `INTAKE_CLOSED_BLOCKS_RECOVERY` |
| 9 | The time used for expiry exceeds the target's deadline | `RECOVERY_ATTEMPT_EXPIRED` |
| 10 | The target's `runtime_key_status` is revoked or suspended | `TARGET_KEY_NOT_ACTIVE` |

Success returns `proceed_recover`. The target may be `active_unclaimed`,
`active_at_inclusive_boundary` or `queued_still_executable`. A
`clock_unconfirmed` target already has an observation past its deadline.

### Start a new attempt

For `retry_fresh_permit_same_operator` (retry) and `transfer_to_operator_b`
(transfer), read the fresh candidate from `transition.target`. An attempt
ID is reused if it matches any prior attempt ID. Apply the same rule to
permit IDs. For expiry take the maximum of `evaluated_at`, the candidate's
optional `target_persisted_clock_high` and its operator's observed high.
Only that operator's own clock values count.

| Order | Blocking condition | Code |
| --- | --- | --- |
| 1 | Retry only. Any prior operator differs from the candidate's operator | `OPERATOR_MISMATCH_FOR_SAME_OPERATOR_RETRY` |
| 2 | Retry only. The candidate reuses an attempt ID or permit ID | `RETRY_MUST_USE_FRESH_PERMIT` |
| 3 | Transfer only. The candidate reuses any prior operator, attempt ID or permit ID | `TRANSFER_MUST_USE_DISTINCT_OPERATOR_AND_PERMIT` |
| 4 | `job.unmanaged_external_route_possible` is true | `UNMANAGED_EXTERNAL_ROUTE_OPEN` |
| 5 | Any prior attempt has `cleared_for_successor: false` | Copy the first reason of the first such attempt in input order |
| 6 | The candidate fails the executable test | `TARGET_AUTHORITY_NOT_EXECUTABLE` |
| 7 | The candidate's runtime key is revoked | `TARGET_KEY_REVOKED` |
| 8 | The candidate's runtime key is suspended | `TARGET_KEY_NOT_ACTIVE` |
| 9 | The candidate's `intent_digest` differs from `job.expected_intent_digest` | `TARGET_INTENT_MISMATCH` |
| 10 | `target_clock_monotonic_ok` is false or a supplied `target_persisted_clock_high` is below this operator's prior committed high | `TARGET_CLOCK_ROLLBACK_DETECTED` |
| 11 | The time used for expiry exceeds the candidate's deadline | `TARGET_AUTHORITY_EXPIRED` |

Row 5 propagates the code from the classification table unchanged.
For example, an unconfirmed clock yields `CLOCK_OBSERVATION_NOT_FENCED`,
while a claimed slot in progress yields `PRIOR_SLOT_CLAIMED_IN_PROGRESS`.
Success returns `proceed_retry` for retry and `proceed_transfer` for transfer.

### External comparison

For each of U01 through U16, submit only the top-level `decision` and
`reason_codes` under that case ID in the
[external results object](schemas/external-reader-results.schema.json).
Use `schema_version` equal to `vate-unused-expiry-handoff-external-v1`.
The [comparison command](COMPARISON.md#compare-another-reader) exits
zero when all 16 decisions and reason arrays match exactly.

## Trust boundary

The caller authenticates the observations, checks their freshness and
supplies a complete job history and route inventory. The operator must
serialize every governed claim with its clock and fences and preserve
those records. The reader cannot detect a dishonest operator rewriting
its store. It assumes the supplied key status and does not validate
signatures, general PKI revocation or independent time evidence.

The caller still coordinates competing successors and rechecks authority
at dispatch. The offline decision reserves no slot at the next operator.
Remote cancellation, out-of-band work and the actual business effect
remain outside the local store.

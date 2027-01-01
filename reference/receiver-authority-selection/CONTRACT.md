# Receiver authority selection v1

`vate-receiver-authority-selection-v1` is a local, offline review contract.
A receiver selects its archive, required records, evaluation times, trusted
verification keys and record-issuing grants. It controls the selection
independently of the sender. Authenticate that selection before trusting
a report from another party.

The four self-contained Draft 2020-12 schemas cover a
[scenario](schemas/scenario-input.schema.json), an
[assessment](schemas/assessment.schema.json), the
[comparison](schemas/comparison-report.schema.json) and
[external results](schemas/external-reader-results.schema.json).
All objects have closed member sets. For receipt texts inside `objects`,
use the grammar below. Cross-references, calendar validity, chronological order, uniqueness
by field, cryptography, replay and hash equality require semantic checks.

## Bytes and time

- Use UTF-8 JSON without BOM, duplicate decoded names or unpaired
  surrogates. The wire limit is 2 MiB per scenario or external result.
  Root depth is zero. Member values, names and array elements add one
  level, with maximum depth 64. Use only integer tokens between
  −9007199254740991 and 9007199254740991 inclusive. Integer `-0` means zero.
  Use the bytes interface for wire validation. Decoding before calling
  a reader can lose duplicate names and number spellings.
- `sha` means lowercase hexadecimal SHA-256. A raw object address
  hashes the exact UTF-8 encoding of its string value after decoding
  the enclosing JSON. Check **every** address, including unused objects.
  A missing object or digest mismatch is `SCHEMA_INVALID`.
- The **fixture digest** hashes the complete value serialized as Python
  `json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False)`
  encoded as ASCII, with no newline. Sort object names by Unicode code point.
  Escape DEL and non-ASCII with lowercase four-digit Unicode escapes and
  surrogate pairs where needed. Preserve array order. The TypeScript
  equivalent is `sha256Hex(stableJsonBytes(value))`. Use this basis for
  admission references, selection, delivery prefix, visible inventory
  and detached report hashes. Only the detached signature uses JCS.
- Identifiers match `[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}` in full.
  Compare strings exactly. Times are Gregorian years 0001–9999,
  RFC 3339 with seconds 00–59, optional one to six fractional digits,
  and Z or a numeric offset up to 23:59. Accept lowercase t and z.
  Compare integer UTC microseconds. Both zero offsets denote UTC.
  All scenario clocks share a common UTC time scale. Applications that
  allow clock skew must normalize or bound arrival assertions before
  constructing a scenario. Require `assessment_cutoff <= evaluation_time`.
  The reader never consults the system clock.

## Input and receipt grammar

A scenario names `receiver_id`, `objects`, `deliveries`, `prior_saved_reports`
and `current_revision` alongside its version. The receiver keeps up to 63
earlier reports. The `objects` map and the ordered, append-only `deliveries`
log (up to 256 events) represent an already-ingested local inbox.
An event has a unique `event_id`, an `entry_id`, a timestamp or null in `received_at`,
`record_slot`, a `payload_sha256` address and a nullable `proof_jws` string.
Its optional `sender_hint` may contain strings `claimed_issuer_id`,
`claimed_spki_der_base64` and `candidate_requirement_id`. Ignore all hints
for decisions and both log digests. Keep the slot label in the digests.

Before evaluating any revision, check every raw object address, receipt
text and delivery reference across the **entire** archive. Each pair
(`entry_id`, `receipt_type`) must always identify the same
(`payload_sha256`, `proof_jws`), including a null proof. Read `receipt_type`
from the addressed receipt. Changing `record_slot` cannot create a new
slot for that receipt. These structural checks also apply to events
outside the selected prefix or after the cutoff.

Every object is a strict JSON receipt text of at most 1 MiB. This compact
format uses the following fields. It is separate from the complete AL2
receipt schemas used by the [Inbox application](inbox_application.py).

| Location | Required members and values |
| --- | --- |
| Both kinds | `receipt_type` (`admission` or `post_execution`), identifiers `receipt_id`, `transaction_id`, `runtime`, `action`, `issuer_id`, `role`, hex digest `action_binding_digest`, timestamp `issued_at` |
| Admission | Timestamp `expires_at`, `request` with hex digest `input_hash`, `decision` with `outcome` in `allow`, `attenuate`, `deny` and optional boolean `require_new_permit` |
| Admission with `attenuate` only | `attenuation` with hex digest `effective_request_hash`, boolean `require_new_permit` and object `effective_constraints` |
| Effective constraints | Optional `max_amount` with three uppercase ASCII letters in `currency` and a nonnegative integer `value`. Optional `allowed_tools` array of identifiers. |
| Post-execution | Identifier `admission_receipt_id`, hex digests `admission_digest` and `effective_request_hash`, timestamp `executed_at`. Optional object `side_effects` with optional identifiers `currency`, `tool_used` and optional nonnegative integer `reported_amount`. |

Amounts use the same receiver-selected units on both records. Hashes are
bare 64-character lowercase hex. A requirement selects a subject by
(`record_kind`, `expected_context.transaction_id`, `expected_context.runtime`).
Match those values to (`receipt_type`, `transaction_id`, `runtime`) on
the receipt. Both `record_kind` and `receipt_type` take the values
`admission` or `post_execution`. A plan contains 1–64 requirements with
unique `requirement_id` values, unique (`operation_id`, `record_kind`)
pairs and unique subject triples.

The receiver sets `obligation` to `required`, `waived_by_receiver` or
`undetermined`. Supply `due_at` for `required`. It is optional for the
other two values. Supply `waiver_digest` for `waived_by_receiver` and
omit it for both other values.

Every plan specifies `included_delivery_count`, an integer from zero
through the length of `deliveries`, inclusive. It counts log events
before filtering by time or grouping repeated deliveries. A revision
can use only `deliveries[:included_delivery_count]`.

Each plan has a policy ID, 1–16 distinct valid verification keys and 0–64
grants with unique grant IDs and keys present in that policy. Require
`valid_from < valid_until`.

`validate()` checks the JSON domain, archive structure, `current_revision`
and every `prior_saved_reports[i].selection_snapshot`, including the
policy and count bounds. Structural errors yield `SCHEMA_INVALID` and
no report. Revision one requires an explicit null `revision_basis_digest`.
A supplied non-null digest must have the correct syntax in every revision.

The [scenario schema](schemas/scenario-input.schema.json) checks the outer
fields of each saved assessment. When `current_revision.revision` is 1,
it requires `previous_report_sha256: null` and an empty `prior_saved_reports`
array. At revision 2 or later, it requires at least one saved report and
non-null digests in both `previous_report_sha256` and `revision_basis_digest`.
Validating raw inputs against this schema before calling the reader
rejects violations of these fixture rules as schema errors. No
`archive_integrity` report is produced.

When called directly, the Python and TypeScript readers pass these
inconsistencies to replay. Every plan must still include `previous_report_sha256`.
A revision or previous digest that conflicts with the verified history
yields `PREVIOUS_REPORT_CHAIN_BROKEN`. An absent or null basis on a later
revision yields `REVISION_BASIS_REQUIRED`. A saved report with a valid
`selection_snapshot` but missing or inconsistent outer fields yields
`HISTORICAL_REPORT_TAMPERED`. The first failure in the order below
determines `archive_integrity`.

## History and report bytes

Process saved reports in order, then the current plan. Start with an
empty verified prefix. Each saved report is the complete assessment,
including its frozen `selection_snapshot`. Validate that plan using its
own policy. Use the following checks in order, stopping historical replay
at the first failure.

| Condition | Archive reason |
| --- | --- |
| Revision differs from verified count plus one, previous digest differs from the fixture digest of the preceding report (null initially), or review set ID or namespace changes | `PREVIOUS_REPORT_CHAIN_BROKEN` |
| A later plan omits `revision_basis_digest` or sets it to null | `REVISION_BASIS_REQUIRED` |
| Cutoff precedes the preceding cutoff | `REVISION_CUTOFF_REGRESSED` |
| `evaluation_time` precedes the preceding evaluation | `REVISION_EVALUATION_TIME_REGRESSED` |
| `included_delivery_count` is smaller than the preceding count | `REVISION_DELIVERY_COUNT_REGRESSED` |
| A preceding requirement ID disappeared or now names a different operation, kind or expected context | `REQUIREMENT_REMOVED` |
| Recomputing a saved assessment with the verified prefix gives different fixture bytes | `HISTORICAL_REPORT_TAMPERED` |
| All applicable checks passed | `VERIFIED` |

Revision one has a null basis. Retain earlier requirements, including
waivers. Additions and explicit changes of obligation are permitted.
Recompute each saved report with its own log prefix, cutoff, evaluation
time, inventory state, requirements, policy and evaluator version.
Only append to the verified report prefix after byte equality. An appended
event leaves an earlier report unchanged even if `received_at` is null
or precedes the earlier cutoff. Editing or reordering evidence inside
the earlier log prefix changes the replay, even for an event after that
cutoff. A structural archive error stops validation before replay.

Always emit the current assessment, including the current rows even on
a history failure. Its `schema_version` is
`vate-receiver-authority-selection-assessment-v1`. Copy `receiver_id` and
the complete current plan as `selection_snapshot`. Set `selection_sha256`
to that plan's fixture digest. Compute two fixture digests before grouping
or deduplicating events.

1. For `delivery_prefix_sha256`, take the first `included_delivery_count`
   events in log order and remove only `sender_hint` from each event.
   Hash the resulting array.
2. For `inventory_sha256`, filter that array to events with null
   `received_at` or `received_at <= assessment_cutoff`. Hash the filtered
   array in the same order, retaining all confirmations and undated events.

Set `archive_integrity.reason` from the table and `ok` true only for
`VERIFIED`.

In `history_summary`, `preserved_report_count` is the verified prefix
length. Compare the current profile and the entire policy, including
array order, with the last verified report for
`evaluator_changed_from_previous` and `policy_changed_from_previous`.
Copy that report's disposition to `previous_disposition`. With no verified
predecessor use false, false and null. The **detached** `report_sha256`
is the fixture digest of this complete assessment. The next plan carries
it as `previous_report_sha256`. Bind the latest digest independently to
detect replacement of the whole history. Consistent replay alone cannot
detect a complete rewrite or prove the history exhaustive.

## Requirement rows

Emit `requirements` in selection order. Group the visible inventory by
subject triple and `entry_id`. For each group with a dated arrival,
include the event with the earliest `received_at`. Break ties between
equal UTC instants by log order and preserve the winning event's ID and
timestamp spelling. Count distinct included entry IDs for each subject.
Ignore claimed requirements and action hashes when grouping.

An entry remains unknown only if all its visible events have
`received_at: null`. A dated confirmation of the same entry at or before
the cutoff resolves its arrival even if the confirmation was logged
after an earlier review. A different entry's date cannot resolve it.
The subject has an unknown arrival while any matching entry remains
unknown.

An entry with only undated events supplies no selected record or parent
admission. If exactly one other entry for the same subject has a visible
dated arrival, a `required` row selects it and reports `unresolved`
(`UNKNOWN_ARRIVAL_TIME`). A waived row selects no record and reports
`waived_by_receiver` (`RECEIVER_WAIVER`).

Undated entries never make parent selection ambiguous, even for the
same subject. A selected `post_execution` record can still link to the
sole included dated admission for the same `operation_id`, even when the
admission row is waived. The admission's signature must verify and its
issuer must be authorized.

The first applicable row supplies `record_coverage`, `timeliness` and
`coverage_reason`. A dated record is `on_time` at or before the deadline
and `late` after it.

| Condition | Coverage | Timing | Reason |
| --- | --- | --- | --- |
| `obligation` is `waived_by_receiver` | `waived_by_receiver` | `not_applicable` | `RECEIVER_WAIVER` |
| `obligation` is `undetermined` | `unresolved` | `not_assessed` | `OBLIGATION_UNDETERMINED` |
| More than one included entry | `unresolved` | `not_assessed` | `AMBIGUOUS_CANDIDATES` |
| Any matching unknown arrival | `unresolved` | `not_assessed` | `UNKNOWN_ARRIVAL_TIME` |
| Partial or unavailable inventory | `unresolved` | Dated timing if present, otherwise `not_assessed` | `INVENTORY_NOT_CLOSED` |
| One included entry | `present` | Dated timing | `RECORD_PRESENT` |
| None and cutoff at or before `due_at` | `pending` | `pending` | `DUE_TIME_NOT_PASSED` |
| None and cutoff after `due_at` | `missing` | `missing` | `REQUIRED_RECORD_MISSING` |

Select the sole included entry on every non-waived requirement, even
when coverage is unresolved. Copy its `event_id`. Otherwise set the ID
to null and pass null source and proof. A waiver leaves the row's reasons
at `MISSING_RECEIPT`, `SIGNATURE_NOT_VERIFIED` and `NO_SELECTED_RECORD`.
Check a selected record's linkage even if its own signature or authority
fails. A post also requires a verified and authorized parent admission.

## Signature

Use [the local JCS/ES256 detached contract](../recipient-jcs-signature-authority/CONTRACT.md)
with profile `vate-local-jcs-es256-detached-v1`. Validate every 91-byte
named-curve P-256 SPKI DER key with uncompressed on-curve point, canonical
padded base64 and matching raw SHA-256. The expected type is
`urn:vate:local:jcs-es256:` + record kind + `:v1`. A proof is ASCII
`protected..signature` with two canonical unpadded base64url segments.
Use the original protected segment, a dot and unpadded base64url of
[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html) canonical receipt
bytes as the ASCII signing input. Use SHA-256 and P-256 with 32-byte
unsigned big-endian R and S concatenated. Require both in the group order
range 1 through n−1. The receipt domain excludes fractions, noncharacters
and integers outside the safe range. JCS sorts by UTF-16 code units and
uses UTF-8 without Unicode normalization.

Apply these exits in order. Return `profile`, `status`, `reason` and all five
digest fields. Start all digests at null.

| First condition | Status | Reason |
| --- | --- | --- |
| Proof exceeds 4096 UTF-8 bytes | `invalid` | `INPUT_TOO_LARGE` |
| No selected source | `not_assessed` | `MISSING_RECEIPT` |
| Null proof | `not_assessed` | `MISSING_PROOF` |
| Bad compact encoding, signature length, JSON header or required fields | `invalid` | `INVALID_DETACHED_JWS` |
| Extra protected member | `not_assessed` | `UNSUPPORTED_PROTECTED_HEADER` |
| Algorithm differs from `ES256` | `not_assessed` | `UNSUPPORTED_ALGORITHM` |
| Type differs from expected type | `invalid` | `RECEIPT_TYPE_MISMATCH` |
| Key absent from selected keyring | `not_assessed` | `UNKNOWN_KEY` |
| Cryptographic check fails | `invalid` | `SIGNATURE_MISMATCH` |
| Cryptographic check passes | `verified` | `SIGNATURE_VERIFIED` |

After size checks set `source_sha256` and `proof_sha256` for each non-null
raw input. The header requires `alg` (one or more ASCII characters
0x21–0x7e), `kid` (hex digest) and `typ` (string). After the type check
copy `kid` to `key_sha256`, including on unknown keys. For known keys
also set `canonical_sha256` and `signing_input_sha256` before verifying.
Underlying verifier errors abort evaluation. The fixtures use public
scalars 1, 2, 3 and 4 and deterministic [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.html)
signing. Never use this variable-time fixture signer with secrets.

## Issuer authority

Filter grants cumulatively. Match the signed receipt values, independently
of the receiver's linkage expectations. Return the first applicable
`issuer_authority.status` and `reason`.

| Condition | Status | Reason |
| --- | --- | --- |
| Signature status differs from `verified` | `not_assessed` | `SIGNATURE_NOT_VERIFIED` |
| Issued after evaluation | `denied` | `ISSUED_AFTER_EVALUATION_TIME` |
| No grant for the verified key and issuer ID | `denied` | `KEY_NOT_GRANTED_TO_ISSUER` |
| None of those grants match role and receipt kind | `denied` | `ROLE_OR_RECORD_KIND_NOT_GRANTED` |
| None also match transaction, runtime and action binding digest | `denied` | `SCOPE_NOT_GRANTED` |
| No single remaining grant contains both issuance and evaluation in [valid_from, valid_until) | `denied` | `GRANT_EXPIRED_OR_NOT_YET_VALID` |
| At least one grant remains | `authorized_under_policy` | `GRANT_MATCHED` |

## Receipt linkage

Check in table order. For an `admission` row use the selected record
itself. For a `post_execution` row find the `admission` requirement with
the same `operation_id` and its unique included entry. Verify that entry's
detached JCS/ES256 signature with type `urn:vate:local:jcs-es256:admission:v1`
and check its issuer under this revision's `authority_policy`, even when
the receiver waived collection of the admission. Require `signature.status`
to be `verified` and `issuer_authority.status` to be `authorized_under_policy`
before comparing the parent or applying any of its constraints.

The applicable effective hash is `attenuation.effective_request_hash`
when attenuated, otherwise `request.input_hash`.

| First condition | `receipt_linkage` | `linkage_reason` |
| --- | --- | --- |
| No selected record | `not_assessed` | `NO_SELECTED_RECORD` |
| Post lacks a unique included admission | `not_assessed` | `MISSING_ADMISSION_FOR_LINKAGE` |
| Post's parent fails either signature or issuer authority check | `not_assessed` | `UNVERIFIED_ADMISSION_FOR_LINKAGE` |
| Post references another admission ID | `mismatch` | `POST_EXEC_ADMISSION_ID_MISMATCH` |
| Post references another admission fixture digest | `mismatch` | `POST_EXEC_ADMISSION_DIGEST_MISMATCH` |
| Admission issued after `expires_at`, post executed after its own `issued_at`, or either receipt issued after its own `received_at` | `mismatch` | `INVALID_RECEIPT_WINDOW` |
| Admission denied, `decision.require_new_permit` true or `attenuation.require_new_permit` true | `mismatch` | `ADMISSION_NOT_EXECUTABLE` |
| Receipt, admission and expected context disagree on transaction ID | `mismatch` | `TRANSACTION_ID_MISMATCH` |
| Same check for runtime | `mismatch` | `RUNTIME_MISMATCH` |
| Same check for action | `mismatch` | `ACTION_MISMATCH` |
| Same check for action binding digest | `mismatch` | `ACTION_BINDING_DIGEST_MISMATCH` |
| Admission's effective hash differs from the expected hash | `mismatch` | `ADMISSION_EFFECTIVE_REQUEST_HASH_MISMATCH` |
| Post's effective hash differs from the admission | `mismatch` | `POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH` |
| Execution falls outside the closed interval `[admission.issued_at, admission.expires_at]` | `mismatch` | `POST_EXEC_OUTSIDE_ADMISSION_WINDOW` |
| v2 post fails a selected constraint | `mismatch` | `POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED` |
| All applicable tests pass | `matched` | `LINKAGE_MATCHED` |

`INVALID_RECEIPT_WINDOW` and `ADMISSION_NOT_EXECUTABLE` apply to both
`admission` and `post_execution` rows. For a post, check both its own
timestamps and the parent's, using each entry's earliest included
arrival. Equality is valid for every receipt time comparison. A selected
post must satisfy `executed_at <= issued_at <= received_at <= assessment_cutoff <= evaluation_time`.

`vate-receiver-eval-v1` stops at the execution window.
`vate-receiver-eval-v2` additionally checks attenuated posts. For a
`max_amount`, require matching `currency` and a `reported_amount` at or
below the cap. For `allowed_tools`, require a `tool_used` in that list.
An empty list permits no tool.
Omitted required effects fail the applicable test. The reader checks
reported fields and has no independent observation of the operation.

## Disposition

Use the first applicable condition for `review_disposition`. Preserve
every column regardless of the aggregate.

| Condition | Disposition |
| --- | --- |
| Archive integrity failed | `historical_archive_integrity_failed` |
| Any linkage mismatch | `linkage_or_constraint_mismatch` |
| Any row reports `UNVERIFIED_ADMISSION_FOR_LINKAGE`, or any selected event lacks a verified signature or authorized issuer, even before inventory closes | `signature_or_authority_unsatisfied` |
| Any missing or unresolved record, late arrival, or present post lacking its admission for linkage | `missing_or_ambiguous_records` |
| At least one pending requirement | `awaiting_records` |
| Every row is waived or present, on time, verified, authorized and matched | `all_selected_checks_satisfied` |

The disposition applies to this receiver-selected set. It supplies no
execution ticket, global coverage claim or independent time attestation.

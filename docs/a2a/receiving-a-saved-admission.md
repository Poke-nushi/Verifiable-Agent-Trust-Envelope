# Which admission does this report belong to?

A client requests a USD 24.50 purchase under a USD 120 cap. The verifier
narrows the cap to USD 25. The client selects that admission and keeps
the original. Later, the agent reports USD 24.50 against an admission
with the same ID, request and cap, but an expiry one second earlier.

Both admissions cover the execution time. The report can agree with the
earlier-expiring admission in every respect and still belong to the wrong
record for this client. Keep the client's choice across the two exchanges.
Compare amounts only after establishing that relationship.

These are the receiving rules for the
[fixed example](../../reference/a2a-admission-replay/README.md) of the
[optional v0.3 profile](vate-a2a-extension-profile-v0.3.md) over A2A v1.0.
The example adds no fields to A2A or VATE. An application that just
forwards references can continue to do so.

## Inputs held by the client

Use the [input table](../../reference/a2a-admission-replay/vectors.json).
Start with `common`. Overlay the named `starts` entry, which takes
precedence for any repeated field. Read the named `deliveries` entry
separately. Paths are relative to `fixtures/`. Read the files as
bytes. A null `choice` means the client made no selection. A null `post`
means no report bytes were supplied. A file named in the table but missing
on disk is a broken test package.

1. **Before sending**, keep client `settings`, admission request A
   (`request`), original operation O0 (`original`) and the sent body.
   Configure the peer, issuers, transaction, runtime, resource, extension,
   profile, digest basis and outbound Message ID.
2. **At the first response**, keep the POST record (`issued_http`),
   issued Task, admission R (`admission`), effective operation O1
   (`effective`) and the client's `choice`. That choice records the
   selected content digest, exact file hashes, issuing Message ID,
   Task ID and context.
3. **At retrieval**, keep the GET record (`completed_http`), completed Task
   and report P (`post`) if available. Retain the earlier choice and originals.

`choice` is an independent test input authorizing the client to select
one candidate **if** it passes the checks below. Check the saved choice
against the issuing response. Rebuilding it from that response would
hide a disagreement. Store a failed selection with its reason. Never
infer a choice from a completed Task, a report, a delivery manifest or
a later copy of R. A live receiver can record its
choice when it accepts the first response, without predicting R before
sending. It must trust the channel, identify the issuers and protect that
record itself. Replacing the originals and the client's records together
is outside this example.

## Two exchanges for one business Task

Let U be the [extension URI](vate-a2a-extension-profile-v0.3.md#extension-uri).
Use the Card's HTTP+JSON 1.0 interface for the configured peer.
This client uses only routes without a `tenant`. Omit it on the selected
interface and in the request. Another tenant can share the same URL.
Require one declaration of U covering AL2 v0.3, digest references and
all three phases. All extensions on this Card must be optional
(`required` absent or false). Other optional extensions can coexist
with U. In the capture the advertised address is a logical audience.
The HTTP connection stays on loopback.

Use `A2A-Version: 1.0` and request U in `A2A-Extensions` on both calls.
Bodies use `application/a2a+json` (optional UTF-8 charset). Both
responses use HTTP 200. The two A2A headers are optional on responses.
If present, `A2A-Version` must match `1.0` and `A2A-Extensions` must
include U. These checks apply to the recorded flow.

1. **SendMessage request.** POST `/message:send` with
   `configuration.returnImmediately = true`. In `message`, use
   `ROLE_USER` and `admission_requested` with a reference to A.
   Leave the Task and context IDs to the server.
2. **SendMessage response.** In a `TASK_STATE_WORKING` Task, use
   `task.status.message` with `ROLE_AGENT`, `admission_issued`,
   a reference to R and the decision `attenuate`.
3. **GetTask response.** GET `/tasks/{id}` returns the Task itself.
   In `TASK_STATE_COMPLETED`, use `status.message` with `ROLE_AGENT`,
   `post_execution_receipt_issued` and references to R and P.

Use the A2A JSON field names as shown. Reject alternate protobuf
spellings for `supportedInterfaces`, the selected interface's
`protocolBinding` and `protocolVersion`, `returnImmediately`, `messageId`,
`taskId` and `contextId`. For example, a Message with both `taskId` and
`task_id` is ambiguous. Keep VATE's own field names inside its metadata.

Use three distinct nonempty Message IDs. Each Message in this example
has one or more nonempty text Parts, lists U in `extensions` and carries the
[metadata object](../../schemas/a2a-vate-metadata.schema.json) in
`metadata[U]`. Check the phase, AL2, profile, transaction, issuer and
issue time. Match the request to the configured requester and A's
principal, the admission to R's verifier and the report to P's issuer.

Of the three references, include only A in the request, only R at
issuance and both R and P in the report Message. Require `expires_at`
on the first two Messages and `decision` on the second. Omit these
fields elsewhere. Match each decision and timestamp to the exact value
in its original. Do not interpret display text.
Check URI syntax in optional references too. Extension keys in the
VATE object must be absolute URIs or use the schema's `x_` form.
Annotations and unknown extension values cannot authorize an action.

Use only the current Message for each phase. A competing placement on
a Task, Artifact or Part, another candidate in history, or a reused ID
with different content is a conflict. Ignore identical history copies of
Messages already observed. Compare the complete JSON values including
any Task and context IDs, regardless of object member order.
Immediate return does not guarantee the
WORKING response. A submitted-only response, an immediate completion,
or multiple attempts do not establish a saved admission here.

## Which bytes to compare

Use SHA-256 and lowercase hexadecimal. Apply the [request binding JSON
and decimal rules](../../reference/request-binding/CONTRACT.md#bytes-and-hashes)
to all inputs, with the receipt API's tighter 1 MiB bound for R and P.
Reject duplicate keys and floating-point tokens. Keep decimal strings
as supplied. The client selects `vate-v0.3-fixture-json` for content
digests before receiving any reference. This is the existing VATE JSON
rule, with no assumption of RFC 8785 equivalence. Never try a second basis.

**Hash JSON content** with keys sorted, ASCII escapes and no
insignificant whitespace.

- Each Message reference covers the complete corresponding object
  (A, R or P). Both `choice.selected_admission` and
  `P.admission.digest` cover R.
- Original input hashes cover O0. Effective hashes and the action
  binding cover O1.

**Hash the exact stored bytes** for the following fields.

- The three references in `R.request_binding` and their `urn:sha256:`
  suffixes cover the respective A, O0 or O1 file.
- `choice.stored_sha256` covers each saved original. The package
  manifest covers the individual files listed there.

The following is the complete local lookup table for this exchange.
Prefix each URI suffix with `urn:vate:example:purchase-cap-`.
Match all four reference fields including the digest descriptor
(`alg` = `sha-256`, `value` = 64 hex digits). Never fetch a URI or
turn it into a file path.

- `admission_request` uses suffix `request` and
  `application/vate-admission-request+json`.
- `admission_receipt` uses suffix `admission` and
  `application/vate-admission-receipt+json`.
- `post_execution_receipt` uses suffix `report` and
  `application/vate-post-execution-receipt+json`.

A reformatted delivery of P can match its content digest. A reformatted
saved R fails the client's byte check. This table belongs to this example.
The [earlier HTTP review](evidence-reproduction.md) retains its own byte
rules and its separate review Tasks.

## Decision order

Stop at the first applicable reason. Keep diagnostics from checks that
actually ran. An unavailable evaluator, unexpected exception, source
mismatch or damaged vector set is a processing error outside the case
results. Never invent a receipt comparison for a stage you skipped.

Start with the POST. If the first Task is already completed and the
client made no selection, stop at that state with `no_selection`.
There is no issuance to reconstruct. Do not inspect the rest of that
Task or a later GET for a substitute.

For a working Task, recognize both envelopes in order before reconstructing
the selection. Use only the initial inputs for that decision. A client can
make it during the first exchange, before retrieval. For each subsequent
step, finish checks on the initial exchange before checking the later one.

1. **Recognize the exchange.** An unknown or absent content basis gives
   `basis_unknown`. Return `unsupported_exchange` for a wrong HTTP method,
   a status other than 200, an unsupported media type or a different POST
   route. The same reason applies to an unsupported Card, version, activation,
   state, role, phase, profile, assurance level or field spelling above.
   Use `unsupported_exchange` if the outgoing
   `messageId` differs from `settings.message_id`.
   Omission of the extension's `params`, send `configuration`, a required
   status Message or its VATE metadata also gives `unsupported_exchange`.
   Check each required Message before looking for competing placements.
   Moving its metadata to a Task, Part, Artifact or history leaves the
   required placement empty (`unsupported_exchange`). Keeping it in both
   places gives `placement_conflict`. Use `invalid_input`
   for malformed objects and any missing, blank or non-string HTTP
   `path`. Compare a supplied GET path to the saved Task in step 3.
2. **Reconstruct the first decision.** No choice gives `no_selection`.
   Verify all four stored files against the client's byte hashes
   (`stored_copy_changed`). Check the request Message's A reference,
   then the issuing Message's R reference. At each check, an absent
   reference key gives `reference_missing`. A present null, a malformed
   reference (including an invalid URI or digest descriptor) or a blank
   type or media type gives `invalid_input`. A well-formed reference
   that disagrees with the lookup table or the original gives
   `reference_mismatch`. Validate the saved digest descriptor before
   comparing it with R. A different digest or a different issuing
   `messageId` from `choice.issued_message_id` gives `reference_mismatch`.
   Validate the request and issuance
   metadata. Missing or malformed expiry, a missing decision at issuance
   or a time differing from its original gives `invalid_input`.
   Validate R on its own. A receipt input error here, such as a missing
   `policy`, gives `admission_unusable`. Require the configured verifier and runtime,
   an `attenuate` decision, mode
   `narrow` and `require_new_permit = false` (`admission_unusable`).
   If R meets these conditions but the issuing Message names a different
   verifier or decision, return `invalid_input`.
   Apply [request binding v1](../../reference/request-binding/CONTRACT.md)
   using the client's A as the expected admission request. Require the
   original request, target, subject, evidence references and validity
   window to agree. Match each [operation](../../reference/request-binding/schemas/operation.schema.json)
   to its own [binding](../../reference/request-binding/schemas/binding.schema.json)
   in R. O0 must match `original_ref` and O1 must match `effective_ref`.
   Reconstruct O1 from O0 by reducing only the cap, and check the
   effective hash and action binding (`request_mismatch`). Require a
   USD cap and the `merchant.checkout.confirm` tool (`admission_unusable`).
3. **Identify the work.** Finish the initial exchange first. Compare
   the transaction in A, R, both operations and the first two Messages
   with the configured transaction. Then compare the issued Task and
   nested Message with the saved Task ID, then the saved context ID.
   Include any corresponding ID in R's request. Save the selection
   only after these checks pass.

   On retrieval, check the report Message's transaction first, then
   the entire GET path (`/tasks/` followed by the saved Task ID), then
   the retrieved Task and nested Message's Task and context IDs.
   A missing, blank or non-string transaction ID in a Message or in
   P's execution gives `invalid_input`. A different nonblank ID gives
   `transaction_mismatch`. Task or path differences give `task_mismatch`
   and context differences give `context_mismatch`. For example, a
   wrong context at issuance takes precedence over a different
   transaction at retrieval.
4. **Inspect the report Message.** First require both R and P reference
   keys (`reference_missing`). Check R, then P, using step 2's format
   rules. A different type or media type gives `reference_mismatch`.
   For a well-formed admission reference, a URI or digest different
   from the selected R gives `selected_admission_mismatch`. A different
   P URI gives `reference_mismatch`. Check the remaining
   metadata and configured reporter before waiting. A report Message
   dated before R was issued gives `invalid_input` even if P has yet to
   arrive. Compare the instants including their UTC offsets.
5. **Resolve P.** Only absent P bytes give `awaiting_receipt`. Resume
   from the same choice when they arrive. Check the content digest
   (`reference_mismatch`), issuer and issue time (`invalid_input`).
   In this example P cannot be issued before its execution finishes.
6. **Identify the report's subject.** Check `P.execution.transaction_id`,
   `a2a_task_id` and `a2a_context_id` against the client record in that
   order, using the reasons from step 3. Require a nonblank admission
   ID, absolute URI and valid digest descriptor in `P.admission`
   (`invalid_input`). Match these to the saved R
   (`selected_admission_mismatch`).
7. **Link R and P.** Check valid [receipt inputs](../../reference/recipient-assessment/CONTRACT.md)
   (`invalid_input` for a malformed P, including a missing report
   `receipt_id`), executable decision, transaction, runtime, effective
   request hash and execution window (`linkage_mismatch`). Both start and
   finish must be inside R's inclusive window, in order. A later report
   can arrive after expiry. If P includes `execution.action_binding`,
   this example requires the same complete binding to O1 as
   `R.request.action_binding`, even when the effective hash matches.
   Retain all linkage reasons. Only a match or
   a constraint violation alone can proceed to the next step.
8. **Compare the effect.** Require success, no policy violations, one
   `commerce.purchase` effect with an amount, its `tool` field set to
   the selected `merchant.checkout.confirm` on the allowlist and USD
   throughout. Otherwise return `amount_not_comparable`. A supplied
   value outside the decimal string rules gives `invalid_input`, even
   when the receipt API accepts it. For example, `"24"` is a valid
   amount value and the JSON integer `24` is invalid.
   Compare the reported value as an exact
   decimal to O1's cap and separately to O1's payload amount. Never
   use O0's cap. Missing or multiple effects cannot imply zero.

The reference implementation uses the [recipient API](../../reference/recipient-assessment/README.md).
At step 2 it requires the only issue for R alone to be a missing post.
At step 7 it requests `receipt_linkage` with the original bytes.
A matched success must agree with an amount at or below the cap.
An excess must have a mismatch with only
`POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED` and an amount above the cap.
The same code can result from a tool or policy violation. Unknown reasons
or conflicting results give `inconsistent_result`. An unassessed pair
cannot establish an amount. Other readers can apply these rules without
producing the API's diagnostics.

## Result for each input

Return a JSON object with `vector_set` equal to `vate-a2a-saved-admission-v1`
and `cases` keyed by every input ID. Each value has exactly three fields.

- `reported_amount` is `within_limit` or `over_limit` after comparison.
  It is `not_assessed` if a check stopped the comparison.
- `first_stop` is the reason for stopping, or null after comparison.
- `same_as_requested_amount` is true or false after comparison, or null
  if the client stopped.

Both the Message and the report must cite the saved admission.
In [S6 and S7](../../reference/a2a-admission-replay/README.md#which-admission-does-each-record-cite),
only one does. Both return `selected_admission_mismatch`. The mismatch
appears at step 6 in S6 and at step 4 in S7.

An amount over the cap is a completed comparison. An amount within the
cap can still differ from the order. The result describes a reported
effect. Issuer authentication, completeness of reporting, settlement and
permission for another execution require separate evidence.

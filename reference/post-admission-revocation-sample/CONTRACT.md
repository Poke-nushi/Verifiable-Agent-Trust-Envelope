# Decision and evidence contract

This sample implements `local-runtime-revocation-demo-v1` for one runtime key,
one status authority, one local provider, and one `demo.create_file_set`
operation. It preserves the earlier VATE admission while recording a later
provider decision and the operation's observed effects.

It also implements `local-runtime-status-migration-demo-v1`, selected explicitly,
for the same operation while the status authority moves from an ES256 key to an
ML-DSA-65 key. The sections up to [Limits of the result](#limits-of-the-result)
describe the original profile.
[Status-signature migration profile](#status-signature-migration-profile) states
what the second profile keeps and what it changes.

## Inputs and signatures

The recipient selects the authority public key, runtime public key, issuer,
runtime, provider, operation, original admission, and status epoch in
`selection.json`. The original admission is recomputed using the bundled VATE
demo modules. It is unsigned; it is not authenticated by the later signatures.

For the eight synthetic runs, the fixture constructs this selection from its
disposable public keys and fixed operation; no manual selection file is needed.
When checking evidence from someone else, the recipient must independently
select the expected keys and context rather than adopting the received export's
own selection as authoritative.

The authority signs key status. The runtime signs a separate proof that binds
the receiver/provider, operation, input bytes, original admission, attempt ID,
nonce, and validity window. Both signatures use the sample's constrained ES256
JWS format. `kid` is an alias, not the source of key authority. This is not
general-purpose JOSE or certificate-chain validation.

`raw_sha256` identifies the original bytes. `signing_input_sha256` identifies the
signed header/payload independent of ECDSA signature variation. Authenticated
different statements at the same status version create a conflict, even if an
authenticated statement is expired. Signing the same input again does not.
Malformed encodings, invalid signatures, unauthorized keys, and different
subjects do not create a status conflict for the selected subject.

## Ordering and provider acceptance

Every submit freshly reads the configured local authority file. Notifications
do not replace that required read. A previous attempt's successful read cannot
be reused. A restart invalidates attempts created by the earlier provider
instance. After observing a clock rollback, the provider stops issuing
challenges. The reader checks the clock state at issuance. A submission using
a previously issued challenge can still appear in the history.

Cryptographic verification occurs before acquiring the acceptance-decision
database write lock.
After verification and lock acquisition, `checked_at` is used to check the
admission, attempt, runtime proof, and status time bounds. Time spent verifying
or waiting for the lock cannot preserve an earlier freshness decision.
Freshness at `checked_at` does not establish freshness at commit completion or
at the later filesystem effect.

Admission is current only within the intersection of the permit's and original
admission receipt's validity periods: at or after both `issued_at` values and
strictly before both `expires_at` values. Original timestamps retain their
microsecond precision when compared with the integer-second `checked_at`.
The refusal reason `admission_expired` covers either side of this interval,
including a check before the original allow was issued. It does not reissue or
rewrite that earlier allow.

Status updates and acceptance use the same SQLite store. If a revocation commits
before acceptance, the provider prevents new acceptance. If acceptance commits
first, a later revocation does not undo it. Database acceptance and the two file
writes are separate operations.

The database prevents repeated acceptance of the selected operation and nonce.
An accepted operation without a confirmed complete result remains `unknown`;
the recovery path queries saved state and never repeats its effects. Partial
effects remain on disk and remain `unknown`.

If commit fails, the writer rolls back/closes its transaction and releases the
worker lock. Query uses a new database connection and snapshot and checks that
the worker has stopped. Missing, corrupt, or replaced databases are not silently
recreated as active stores.

## Unavailable verification and recovery

Failure to run the signature tool, including a timeout, produces `unknown`
rather than a false signature-invalid decision. The attempt is consumed. The
record keeps authenticated status inputs and the local observation that
verification was unavailable. Query/export can inspect those records after the
tool is available again.

The separate reader checks that the observation is bound to the original
inputs. A reported runtime-proof verifier outage requires a compact ES256 proof
in a format the tool could have been asked to verify. The report describes the
provider's observation at the time. A later signature check can still fail.

`query`/`export` validate the exact anchor fields, types, and selected-input hash
before opening the database. Unavailable local state produces JSON with
`accepted: null`, `files: null`, `retry_effect: false`, and exit code 2, rather
than creating a replacement store. `export` can successfully export a recorded
unknown outcome; export success does not imply operation success.

## Export and separate reader

`anchor.json` contains the selected-input hash, store ID, and database device and
inode. Retain it independently of a received export. This prevents accidental
substitution of a different live store with the same selected inputs. The sample
uses bounded JSON integers; filesystems whose device/inode values exceed the
sample's supported integer range have not been validated.

The reader checks signatures, original bytes, selected inputs, event ordering,
acceptance/refusal reasons, and the consistency of observed results. It checks
the export against the independently supplied selection and anchor. It does not
reopen the database or independently observe the provider's filesystem.

`effect_observed` requires acceptance, a matching native result, and both expected
files. `not_accepted` requires no acceptance/native result, no observed files,
and a local observation after the old worker is excluded. Otherwise the result
is `unknown`. Rejected requests may still reach the provider's handler;
rejection does not mean there were zero handler calls.

## Limits of the result

Clock readings, fetch/tool availability, and file observations in the provider
export are local assertions. The [optional archive reader](ARCHIVE-AUDIT.md)
can date the exact notice using separately retained timestamp evidence.
The export cannot establish the completeness of a malicious provider's history
or protect against OS compromise and database rollback. It does not guarantee
immediate stopping before a remote revocation has reached this store,
cancellation after acceptance, or exactly one
successful completion.

The demonstrated path ends at the provider database and evidence export. A
networked authority, external provider, and receipt-inbox integration are not
included. The sample does not change the VATE semantic profile, common schemas,
or digest basis. Test results describe the stated local cases and environments,
not production approval or general compatibility.

## Status-signature migration profile

`local-runtime-status-migration-demo-v1` answers one question for the receiver:
which key was entitled to report this runtime key's status at the moment the
receiver decided, and which signatures did the receiver require then. The
attempt, runtime proof, acceptance transaction, file effect, query, and recovery
rules above are the same code and are unchanged. The profile replaces how a
status notice is read, authorized, and compared with earlier notices, and adds
a policy to the receiver's configuration and the store's identity.

The ML-DSA-65 checks in this profile cover two signers only: the status
authority and the registrar. The runtime's possession proof stays ES256. The
original admission stays unsigned. A result for status notices says nothing
about the other two.

### Receiver configuration

The receiver keeps `selection.json` as above and adds `status-policy.json`,
bound to the selection by its SHA-256. The policy states:

- the purpose `runtime-status`, and the predecessor (the ES256 authority key
  already in the selection) with the period `[not_before, expires_at)` in which
  it may issue;
- `overlap_from` and `pq_required_from`, and whether the overlap requires `both`
  signatures or `either` one;
- the successor in one of two forms: `preselected`, an ML-DSA-65 public key with
  its own period, or `registrar`, the ML-DSA-65 public key of the party allowed
  to approve one successor later, with the purpose `status-key-registration`.

A key is identified by algorithm, representation, and value:
`{"alg": "ML-DSA-65", "format": "spki-sha256", "value": "<hex>"}`, the SHA-256
of the DER SubjectPublicKeyInfo. An ML-DSA-65 key is supplied as one canonical
public-key PEM. Another representation, such as a JWK thumbprint, is refused,
since it is computed over different bytes. One key cannot hold two roles:
runtime, predecessor, successor, and registrar keys must all differ.

### Notices and signatures

A notice is a compact JWS with one signature, or a general JWS JSON with one
payload and one or two signatures. The status payload and the `typ`
`vate-local-runtime-status+jws` are those of the original profile, including the
payload's `profile` member, so the ES256 compact JWS inside a two-signature
notice is still readable by an unchanged receiver. `legacy_compact` rebuilds it
from the three encoded segments as issued; it does not sign anything.

Each signature is verified over its own encoded protected header and the shared
encoded payload exactly as received. JSON whitespace around a General JWS
is accepted and preserved in the received original. Unprotected
headers, repeated JSON members, more than two signatures, and two signatures
with the same `alg` are refused as malformed.

ML-DSA-65 is used in its pure form with an empty context string, through the
selected `openssl` command. `kid` only orders the candidate keys; it selects no
authority. A notice may be delivered with the signer's public key in
`authority-status-key.pem`. That key lets the receiver check the arithmetic of a
signature from a key it has not seen. It grants nothing.

Signature checks run before the acceptance write lock and record one result per
signature: `valid`, `invalid`, `unsupported`, `unavailable`, `no_candidate_key`,
or `algorithm_not_in_profile`. An `invalid` result means that the signature
failed the profile's encoding or verification with the available candidate keys.
An unknown signer can produce that result. `unsupported` records a key or
algorithm diagnostic for the known ML-DSA-65 input. `unavailable` records a
tool that could not complete verification, including a timeout or abnormal exit.

### Adoption at the decision time

After the lock is taken, the receiver reads its clock and the current
registration and decides whether the notice is adopted as the authority's
statement. A signature counts when it is `valid`, its key has a grant from the
policy or the stored registration, and both the receiver's decision time and the
notice's `generated_at` lie inside that grant's period. The change the notice
reports (`last_changed_at`) may be earlier.

| Decision time | ES256 only counts | ML-DSA-65 only counts | Both count, one fetch | Neither counts |
| --- | --- | --- | --- | --- |
| before `overlap_from` | adopted | held | adopted | held |
| overlap, `either` | adopted | adopted | adopted | held |
| overlap, `both` | held | held | adopted | held |
| from `pq_required_from` | held | adopted | adopted | held |

Signatures from separate fetches are never combined. A signature the policy does
not require is still verified and recorded; its failure neither blocks adoption
nor is reported as satisfied.

A held notice changes no stored status. The attempt is refused with one of
`status_signature_missing`, `status_algorithm_unsupported`,
`status_signature_invalid`, `status_key_unknown`, `status_key_not_authorized`,
`status_key_grant_not_current`, `status_issued_outside_key_grant`,
`status_claims_rejected`, or `status_malformed`, and `next` is `new_attempt`.
A later registration can make an identical notice usable on a fresh pull.
If a signature is missing, present the payload and all required signatures in
one notice on that pull. Held notices are never queued. If a tool outage leaves the
required signature rule undecidable, the provider records
`verification_unavailable` and returns `unknown`. A later `query` can confirm
`not_accepted`. Under a both-signature rule, a definite failure of either
signature is sufficient to hold the notice.

Only an adopted notice enters the status history. There, one issuer, runtime
key, epoch, and sequence names one payload, compared by payload bytes. The same
payload under another signature or algorithm is a repeat. A different payload is
a conflict. A notice that was not adopted, for example one from an unapproved
key, cannot create a conflict or a revocation.

A revocation needs the signatures required at the time it is adopted. After
`pq_required_from`, an ES256-only revocation is held like any other notice and
is not recorded as revoked. A revocation adopted earlier under the rules of its
time stays in force across restarts and is not lifted by a later `active`
notice. A revocation that arrives after its key's period has ended is held; the
period is not extended on the strength of the notice's own `generated_at`.

An adopted notice is not yet permission. Each decision records `status_use`:
whether the notice was adopted, and whether its state, sequence, and freshness
permit the operation. An adopted `active` past `next_update_at` gives
`status_stale`; `suspended`, `quarantined`, and `attenuated` give
`status_not_active`. The notice's `next_update_at` and the key's `expires_at`
are recorded separately. The provider keeps its clock high-water mark and any
rollback across restarts, including when it holds a notification. A rollback
stops adoption and registration. A notification can return `not_stored` with
the hold reason, `clock_uncertain`, `status_verification_unavailable`, or a
store or capacity error.

### Successor registration

With a `registrar` policy, `register` takes one compact JWS of `typ`
`vate-local-status-key-registration+jws`, signed by the registrar with
ML-DSA-65, and the successor's public key. The statement names the receiver,
provider, issuer, purpose, runtime, runtime key, epoch, predecessor key,
successor key identifier, and period. Receiver, provider, purpose, and
predecessor do not appear in a status notice; for a registered key they rest on
the statement and the receiver's own configuration, and each signature record
says so in `grant.receiver_context`.

The receiver parses the statement and the attached public key before checking
the registrar's signature. A format error at this stage returns
`registration_malformed` and no registration event is written. The key must
use canonical PEM with LF line endings.

With a usable store and clock, an authenticated statement produces a recorded
outcome of `registered`,
`already_registered`, `successor_already_assigned`, `registration_not_current`,
`registration_purpose_mismatch`, `registration_scope_mismatch`,
`registration_key_mismatch`, `registration_key_role_conflict`, or
`registration_malformed`. A recorded `registration_malformed` means the
authenticated statement's claims were malformed. A repeat of the same approved
claims returns the original registration, including after expiry. Its original
period still controls notice adoption.
A different successor or period cannot replace the one grant in this store.

For a pull, `candidate_basis` identifies the committed attempt-consumption event.
For a notification, it identifies the last event visible when the receiver took
its registration snapshot. The receiver checks signatures against keys known at
that point and any key offered with the notice. A registration committed before
the decision can authorize a key already checked in that attempt. If the key
was unavailable during verification, that attempt is held as `status_key_unknown`.
A later attempt can check the newly registered key.

The sample covers one handover. It has no operation to withdraw a successor
grant before expiry. The operating organizations establish ownership of the key.

#### Reading a registered key

Under a registrar policy, the reader's `registration.registered` summarizes
the whole export. In `evidence.json`, a null `registration` means the record
contains no grant for the ML-DSA-65 successor. When the reader finds a match
for a notice within the selected scope, check whether `reader_matched_key`
equals `registration.key`. For that grant to apply, its `event_id` must precede the
observation's `event` and point to a successful `key_registration` for the
selected scope and purpose. The notice's `generated_at` and the observation
event's `body.checked_at` must both be at or after `registration.not_before`
and before `registration.expires_at`. A later registration cannot authorize
the successor at the earlier event.

### Stores and records of each profile

A store carries its profile from creation: a different SQLite `application_id`,
a `profile` member in the first event and the anchor, and the policy's SHA-256.
`query`, `export`, and the reader use the rules of that profile. A store,
anchor, or record of one profile presented under the other is reported as
`profile_mismatch` and is not read. Stores and exports of the original profile
keep their format and are read as before.

Existing stores are not converted. Creating a new store as the continuation of
an earlier case is refused before anything is written, because an empty history
would not contain that case's revocations, conflicts, acceptance, or partial
effects. Continuity between two stores is a separate claim that this sample does
not make.

A status-migration export adds the policy, each notice and offered key as
received with its SHA-256, the payload SHA-256, each signature's protected
header, signing-input SHA-256, key identifier, result, and grant, the
registration statements with their outcomes, the decision time, and the stored
sequence, revocation, and conflict state. The top-level `profile` selects the
migration rules. A decision's nested `profile` names the original runtime
possession-proof contract, whose binding the decision retains.

The reader starts at initialization and checks the registrations and candidate
keys in their recorded order under its own selection, policy, and anchor. An
adopted pull must immediately precede its own decision or verification-outage
record, with matching time and received bytes. A consumed attempt may end before
any pull was adopted.

For each status signature recorded as `unsupported` or `unavailable`,
`provider_tool_observations` reports the event ID and algorithm.
`provider_tried_keys` lists, in order, the keys the provider recorded trying.
The reader checks the recorded `tried` labels against the eligible candidates
before returning their identifiers (`alg`, `format`, `value`). In a `status`
event those labels are in `body.assessment.signatures[].tried`. In a decision
or verification-outage event they are in `body.status_assessment.signatures[].tried`.

`reader_matched_key` identifies the key that verified the status signature on
rereading, or is `null` if the reader established no match. An attached key
without issuing authority can produce `reader: valid`, even if the provider
stopped before trying it. Replay uses the provider's recorded check and the
grants in effect at the time to reconstruct adoption.

On a `verification_unavailable` event, `reader_proof_observations` reports a
separate check of the runtime's possession proof. Its `reader` result is
`valid` when the ES256 signature, the binding to the selected operation and
attempt, and the validity window at the recorded check time all pass.
`provider_error` is `null` if the outage was recorded only for the status check.
Full replay of a recorded cryptographic verdict requires the corresponding
algorithm, even for an optional signature.
Clock readings, historical tool availability, and observed files are local
provider observations.

A pull is limited to 64 KiB and an export to 2 MiB. Before committing new
history, the migration provider accounts for the event bytes, the acceptance
copy, and space for the native result and all permitted file observations. If
the next transaction would exceed the budget, it closes the store to new writes
under the same lock and reports `evidence_capacity_reached`. Only a native result
for an already committed acceptance can still be added. A notification that
could not be stored does not establish revocation. The closure prevents any
later admission. The exported closure event records the provider's stop. Use
`query` and `export` to recover the recorded outcome. For a pre-existing store that already exceeds the write budget, `query`
reports closure without appending an event. Its existing export remains
available if it fits the 2 MiB limit.

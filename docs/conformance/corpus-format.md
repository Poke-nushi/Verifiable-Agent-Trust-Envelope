# Language-Neutral Conformance Corpus Format

## Status

This note defines the language-neutral shape of the `VATE AL2 Verifier Admission v0.3` conformance corpus.

It is an implementation aid, not a production endorsement program.
It lets non-Python implementations discover cases, resolve artifacts, and publish comparable reports without depending on the reference runner internals.

## Artifact Versioning

The active conformance report versions, schema IDs, and fixture versions use
the `2026-09` artifact line. Deterministic fixture timestamps may still use
July 2026 scenario dates; those timestamps are test inputs, not artifact-line
identifiers or publication dates. Exact corpus snapshots are identified by the
`corpus.json` manifest digest and the digest fields in generated reports.

Historical `2026-07` reports remain tied to the exact v0.3.2 tag or recorded
commit and its schemas. They are not accepted as current `2026-09` artifacts.

See `docs/conformance/artifact-versioning.md` for the rule on when to keep or
change date-stamped conformance artifact identifiers.

## Corpus Index

Each runnable corpus SHOULD publish a `corpus.json` index at the corpus root.

For the v0.3 AL2 corpus:

- index: `conformance/al2-vate-v0.3/corpus.json`
- schema: `schemas/conformance-corpus.schema.json`
- case schema: `conformance/al2-vate-v0.3/conformance-case.schema.json`
- status evaluation input schema: `schemas/status-context.schema.json`
- report schema: `schemas/conformance-report.schema.json`
- implementation report schema: `schemas/implementation-report.schema.json`

The index contains:

- corpus version and profile id
- corpus root and case schema path
- case count, category counts, and the manifest artifact count
- a digest basis for snapshot comparison
- a sorted case list with expected outcome, execution gate, primary reason
  projection, and reason codes
- a manifest of case files and referenced artifacts with raw SHA-256 digests
- runner commands for reproducing the index and a conformance report

## Reference Runner Source Paths

A case selects files inside the checkout with paths relative to the checkout
root (`ROOT`), and files outside it with their real absolute paths. This uses
the same origin as each file's manifest entry. An internal path may contain
`../` provided it never leaves `ROOT`. A relative path that leaves the checkout
and then returns through its directory name is not accepted. An absolute path
to an internal file must be changed to its `ROOT`-relative form.

This rule applies to string file selectors in `artifacts` and direct file
references in check fields, including purchase source files. JSON artifact
names still select their registered values. Purchase manifest members retain
their separate manifest-relative path rules.

A path written in a case definition to select an artifact must be free of
filesystem symbolic links. This includes the file itself and its parent
directories, in both absolute and relative paths. A shared parent link in
that path also selects a case input; using it to start the runner or locate
the corpus does not make the selection acceptable.
`index`, `run`, `compare`, and `verify-bundle` report the case, selector and
origin or link that must be changed. `index` leaves the existing index untouched;
`run` and `compare` stop before evaluating cases. A saved bundle using this selection
cannot pass the current bundle check.

Links used only to locate the checkout or the `--corpus-root` directory remain
supported, including a chain of placement links. Case-relative paths start
from the resolved checkout root. Multiple cases can name the same regular
file using the source-path rules above. The runner also retains the standard
macOS `/tmp` and `/var` system-parent mappings.
Submission paths and report destinations retain their own existing rules.

### Opening a Corpus by Another Name

The reference runner uses the resolved corpus directory name in the index
and both reports. For example, if `current` links to `al2-vate-v0.3`,
`--corpus-root current` records `al2-vate-v0.3`. Running from that directory
with `--corpus-root .` records the same name. You can use either spelling
to verify the same bundle. Keep the directory layout and case sources intact.

An older runner could record `current`, `..` or an empty name.
If the saved index uses that name, `verify-bundle` can now fail
`corpus_index.identity` even through the original link. Compare the
index's `name` and `root` with the expected values. An empty name also
makes a report invalid. Preserve the original index, reports, inputs,
links and runner together. Use the original command and layout to
reproduce the old result.

If your index already uses the resolved directory name and root, opening
the same corpus through a link does not require a new index.

To migrate an index that recorded an alias, `..` or an empty name,
copy the entire checkout. Keep the corpus and its inputs at the same
paths relative to the checkout root, including letter case. Use the new
runner in that copy. Moving only the corpus can change the manifest.
Paths outside the checkout are absolute, so moving those files can also
change the digest.

[Rebuild the index](#freshness-rule) in the copy and compare its manifest
and digest with the original. Changing only the index's `name` field
leaves the digest intact. Use the digest to identify the snapshot.
The names in saved reports are labels. Rebuilding the index cannot repair
an empty name in an old report.

If the digest changes, rerun the implementation against the new snapshot.
Save new reports separately and verify them. Leave the archive unchanged.

### Migrating a Linked Artifact

The same steps apply to a selector with an invalid origin.

Preserve the complete old checkout in its original layout, including the
corpus, submission, reports, and runner that produced them. Also preserve
referenced sources outside the corpus directory, including external files,
links, and their targets. Keep historical bundles with that version and layout.

Create a separate working copy for the new runner. Before editing, verify that
the actual corpus directory and case files to be edited, as well as the index
and report destinations, are independent of the old layout. If they still
point to the old version, copy the actual directories and files into the new
location instead of copying only their links, and choose new output paths.
Preserve links and external files shared with the old version. Copy each
source being migrated into the new checkout and point the case to that
copy with a `ROOT`-relative
path. For example, change `artifacts.admission_receipt` from a linked
`custom/current/admission.json` or an old absolute path to
`custom/objects/revision-1/admission.json` in the new checkout. Update direct
paths in check fields too; checks using the JSON name `admission_receipt`
need no rename. A link used only to open the new checkout can remain.

Check absolute selectors even when no error is reported. After copying a
checkout, a path into the old checkout is a valid external path from the new
one and still reads the old source. Editing the copy does not change that
selection. Match the actual directory and file names, including letter case,
even on case-insensitive systems: a different spelling can remain as an
absolute manifest entry.

Check the rest of the new corpus directory for leftover JSON links.
For example, `fixtures/old.json` may still point into the old checkout
after every case has moved to a new file. The [manifest scan](#digest-basis)
includes that link's target even when no case selects it. Its absolute
path can appear in the index and implementation report, and changing
the target's contents can change the corpus digest. Remove obsolete links
only from the independent new copy. Leave their targets intact.

Rebuild the index for the migrated corpus.

```bash
python3 scripts/vate_conformance.py index \
  --corpus-root custom/corpus \
  --out custom/corpus/corpus.json
```

Inspect absolute-path rows in the rebuilt manifest. Keep only intended
external sources; remove unintended references to the old layout by updating
the selectors and rebuilding again. Compare the selected source bytes with
the raw digest in the corresponding old manifest entry. If the manifest alone
does not identify the intended source, have the case author confirm it before
proceeding.

For sharing or moving the new corpus, prefer internal copies with
`ROOT`-relative selectors. Intentional external selectors require those exact
locations, and their local paths appear in the manifest and reports. Review
those paths before sharing the records.

Check its reference fixtures:

```bash
python3 scripts/vate_conformance.py run \
  --corpus-root custom/corpus \
  --report custom/migrated-reference-report.json
```

Compare the new index digest with the saved one. Changing a case path changes
the case bytes; replacing a link can also change manifest paths. If the digest
changes, run the SUT against the new index and produce a new submission. Do not
replace the digest in an old submission or report to make it match. Use the
[new comparison and bundle flow](external-sut-quickstart.md#primary-compare-flow)
to save and verify new reports at separate paths. The JSON formats and digest
calculation remain unchanged.

## Digest Basis

For the digest-basis vocabulary used by the corpus, SUT result contract, and
report-bundle checks, see `docs/conformance/digest-basis.md`.

The corpus index digest is computed over the sorted `manifest` array.

The manifest includes:

- all JSON files under the corpus root except `corpus.json`
- artifacts referenced by case files, including examples outside the corpus root

Artifact references in evaluated check fields use the same alias-or-path
resolution as the check itself. The manifest includes both direct paths and
paths registered in `artifacts`. For request-binding cases, it also includes
the local members read through `request_binding_manifest`, using the adapter's
member validation rules. An invalid member reference is a manifest error.

The manifest intentionally excludes `corpus.json` to avoid a self-referential digest.
Keep the index at a regular file path. The runner rejects a symbolic link
at that path and reports any directory it cannot list. The scan does not
descend into linked directories.

Every case definition the runner reads must appear in the manifest under
its resolved path with the digest of the bytes read. A link from
`cases/` to an external directory can leave those files out of the scan.
If a definition is missing, `index` and `compare` stop. Put the files in
a regular `cases/` directory or link individual files there, then rebuild
the index. A directory link can work when the scan already covers the
files at their resolved paths.

For a linked case, keep only one definition of its `case_id` in the
manifest. If two case files with that ID differ in raw bytes, switching
the link can change a grade while both files stay in the manifest. The
runner stops with `ambiguous linked case`. Move the alternative outside
the manifest or give a distinct test its own ID. Then rebuild the index
and compare again. Identical copies and annotations that only mention
the ID do not create a conflict.

Cases and request-binding manifests MUST NOT select the index as an
evaluated input. A hard link, symbolic link or alternate spelling that
resolves to the same file also creates a self-reference. The runner rejects
a JSON link to the index anywhere in the scan, even if no case names the
link or the index has yet to be written. An independent copy contributes
its own path and digest to the manifest.

Each manifest entry records:

- `path` - checkout-relative for files inside `ROOT`, resolved absolute for external files, with POSIX `/` separators
- `sha256` - raw file SHA-256 digest in lowercase hexadecimal

The bundled corpora use internal files and checkout-relative manifest paths.
Custom corpora can also include external files under the source-path rules above.

The digest value is the SHA-256 of canonical JSON bytes for the manifest array.
The current reference canonicalization sorts object keys and removes insignificant whitespace.

This is a v0.3 fixture digest basis, not a production canonicalization profile.
It keeps the dependency-free corpus reproducible, but it does not define
duplicate-key rejection, Unicode normalization, floating-point number
normalization, streaming payload handling, or a general signed-JSON profile.
It is also distinct from any future production-oriented evidence-object profile
that may choose RFC 8785 / JCS or exact media bytes.

Until a production profile is selected, fixture artifacts SHOULD avoid:

- JSON numbers that require floating-point normalization
- duplicate object keys
- semantically significant Unicode normalization choices
- digest comparisons over bytes whose encoding is not named by the case

Future production-oriented profiles should either name a standard JSON
canonicalization profile, such as RFC 8785 / JCS, or bind signatures and digests
to exact media bytes without reserializing JSON.
Moving selected evidence-object digests to such a profile would be a contract
change and should update the runner, fixtures, examples, and comparison rules
together.

## Digest Strictness Boundary

The reusable artifact and evidence reference schemas are intentionally
algorithm-extensible so adjacent protocols can carry `sha-384`, `sha-512`, or
future digest algorithms where a later profile permits them.

The AL2 v0.3 profile schemas and conformance-facing artifact references are
stricter: descriptor `digest.alg` values must be `sha-256`, and descriptor
`digest.value` values must be lowercase 64-character hexadecimal strings.
Profile hash fields such as `input_hash` and `effective_request_hash` use the
separate `sha-256:<64 lowercase hex>` string form.

## Runner Boundary

The reference runner has two distinct roles:

- `run` checks the repository fixture artifacts and emits the reference report
  shape for one corpus snapshot.
- `compare` checks an external SUT result file against the same corpus snapshot.

`run` is useful for fixture integrity and reference behavior. It is not, by
itself, evidence that an independent implementation passed the corpus. External
implementation review should use `compare` with a SUT result file matching
`schemas/sut-result.schema.json`.

Before evaluation or index generation, the dependency-free runner validates the
case envelope and the item shape of every case-level check collection it reads,
including integrity, trust, JOSE, policy snapshot, artifact reference, linkage,
attenuation, and AL2 context checks. A malformed optional collection is a corpus
contract failure; it is not treated as an absent collection.

When a case declares `artifacts.admission_request`, `run` reads that JSON
object to check the evidence types and protocol hints in `evidence_refs`.
Omit `protocol_hint` when the source protocol is unspecified. An explicit
`null` fails the vocabulary check in both request and receipt evidence.
If the reader cannot load the object, the case fails with an
`admission_request` diagnostic. For a legacy admission case, an index
or a comparison can succeed without this vocabulary check. Run the
fixture check before sharing a custom corpus.

`compare` keeps submitted fixed-vector references and SUT-produced outputs
separate. A case-level `sut_inputs[]` array is authoritative when present: only
the listed corpus artifacts are external-SUT inputs, and their result references
belong in `results[].artifacts.input_artifacts[]`. Each reference binds the
declared role, artifact path, media type, and raw digest. The `uri` is the
exact path string from the named entry in the case's `artifacts` object.
The manifest records the resolved file and can use a different spelling.
Other case artifacts remain reference-run or expected-comparison fixtures. A case with
a `kind: status` context check must declare its status context in `sut_inputs[]` with
`role: status_evidence`; removing that key is invalid rather than a legacy
downgrade. Other cases without `sut_inputs[]` retain the legacy case-derived
artifact requirements. If a legacy case lacks its `artifacts` object,
`run` reports the error and continues diagnosing the other cases.
An invalid explicit input list or a missing required status input
stops the run. In either situation `index` and `compare` stop.

Digest matching alone does
not establish runtime evaluation. A result that also
claims receipt generation uses `artifact_mode: generated-receipts` and puts its
own locally readable receipt files under `results[].generated_artifacts`.

## Validation Focus Boundary

Case-level `validation_focus[]` entries are descriptive review prompts. A
listed focus does not become machine-verified merely because it appears in that
array. A property is machine-checked only to the extent that the case represents
it through an `expected` value or a profile-specific check and the selected
command actually evaluates it. `run` and `compare` do not automatically prove
the same implementation behavior.

For example, `deny-digest-mismatch-before-policy` focuses on a terminal integrity
denial that policy or attenuation cannot override to permit execution. Its
case ID is retained for result-file continuity; the ID does not establish an
observed sequence of internal checks. In the reference path, `run` independently
checks that the committed `base_artifact` has the configured failing digest
relation and that
the committed admission receipt matches the expected terminal outcome,
execution gate, ordered reason codes, and named checks. It does not prove that
a runtime verifier produced that receipt because of the mismatch.

For an external result, `compare` does not execute this case's
`integrity_checks`. In `corpus-fixture-validation` mode it compares the
submitted result's `deny` outcome, `should_execute: false`, ordered
`DIGEST_MISMATCH` / `FAIL_CLOSED` reason codes, required named-check statuses,
and digest-bound reference to the fixed corpus admission receipt. In
`generated-receipts` mode it also reads the generated receipt and checks its
raw digest and bounded semantic projection. Neither mode observes the SUT's
internal gate order. The case's security expectation is that a failed integrity
binding cannot be overridden by local policy or attenuation to produce an
executable admission.

The current case does not carry or evaluate a gate trace proving that the
integrity check ran before every local policy computation. An implementation
may therefore match the submitted terminal result while using a different
internal gate order. Such a result must not be cited as proof of strict
pre-policy evaluation order. A reviewer may report that ordering difference as
`partial` or as an implementation limitation. A future profile that requires
strict ordering evidence should add an explicit machine-readable trace or
check rather than infer it from `validation_focus` or reason-code order.

## Implementation Flow

A non-reference implementation can run the corpus without importing Python code:

1. Load `corpus.json`.
2. Load each case listed in `cases[].path`.
3. When `sut_inputs[]` is present, resolve and evaluate exactly those named case
   artifacts. Status context checks require this explicit lane. Otherwise follow
   the legacy case-derived artifact requirements for non-status cases.
4. Execute the verifier behavior implied by the case.
5. Compare the verifier output to the case `expected` block and profile-specific checks.
6. Record explicit `sut_inputs[]` references in
   `results[].artifacts.input_artifacts[]` with the declared role, artifact path,
   media type, and raw digest; do not copy an unlisted expected receipt or an
   aliased sibling field into the SUT input record.
7. If the verifier emits receipts, record those separate files under
   `results[].generated_artifacts` and opt into `generated-receipts` mode.
8. Write a SUT result file matching `schemas/sut-result.schema.json`.
9. Pass that file to `compare --sut-results` to generate a comparison report
   matching `schemas/conformance-report.schema.json`.
10. Optionally use `compare --implementation-report` to generate an
    implementation report matching `schemas/implementation-report.schema.json`.

Implementations MAY use the reference runner as a comparison oracle, but the corpus index is the portable contract.

## Paired Mutation Cases

Some positive and negative cases publish a `pairing` object to identify a
mutation-minimal pair. In the current AL2 v0.3 corpus this is used for
MCP/OAuth route-card authority checks.

The `pairing` object names the reciprocal case, the mutation axis, and the
fields expected to remain stable or intentionally change. The reference runner
checks that paired cases point back to each other, use opposite positive /
negative roles, share the same `pair_id`, `mutation_axis`, `stable_fields`, and
`mutated_fields`, and do not list fixture identity fields as stable semantics.

This metadata is a corpus review aid. It does not imply production
compatibility, endorsement, or a complete semantic equivalence proof between
the paired artifacts.

## Expected Named Checks

Entries in `expected.checks[]` project selected fixture observations into the
SUT result. For boolean named checks, `pass` and `present` require the named
observation to be true; `fail` and `absent` require it to be false.

The runner checks these expectations against the fixtures before it issues
an index or scores a submission. For example, an empty violation list
satisfies `result.policy_violations`. If the case expects `fail`, correct
the case or supply a fixture with the intended violation. Changing a
submitter's `pass` flag cannot resolve the contradiction.

For example, `a2a_metadata.sample` with expected `absent` can match
an empty JSON object. If the case names a metadata file, the runner
must be able to read it as a JSON object to check that field. A broken
file or an array leaves the question unanswered and stops scoring.
The same input requirement applies to files selected by `sut_inputs`
and to the proof inputs named in `jose_checks`.

For the v0.3.x corpus line, the following table is the complete registry of
named checks with special semantics. The reference runner and this table must
remain aligned; a new semantic check requires an entry here.

| Name | True condition in the current reference runner |
| --- | --- |
| `jose.protected_header` | The protected header object and its base64url value match the runner's canonical JSON bytes. |
| `jose.detached_payload_digest` | The detached payload base64url value and SHA-256 descriptor match the canonical fixture payload. |
| `jose.signing_input` | The declared SHA-256 digest matches the bytes of `<protected_b64u>.<payload_b64u>`. |
| `decision.outcome` | An admission receipt exists and its decision is `allow` or `attenuate`. |
| `evidence.verification.result` | The admission receipt contains at least one evidence item and every item has `verification.result: verified`. An empty array gives a false result. |
| `evidence.verification.failure_reason` | At least one admission receipt evidence item contains `verification.failure_reason`. |
| `admission_receipt.evidence.verification.inferred_resource_authority` | At least one admission receipt evidence item contains `verification.inferred_resource_authority`. |
| `admission_receipt.evidence.verification.inferred_tool_authority` | At least one admission receipt evidence item contains `verification.inferred_tool_authority`. |
| `policy.policy_version` | An admission receipt exists and contains `policy.policy_version`. |
| `post_execution_receipt` | A post-execution receipt exists. |
| `request.audience` or `target.audience` | An admission receipt exists and `request.audience` equals `request.target_audience`. |
| `result.policy_violations` | A post-execution receipt exists and `result.policy_violations` is exactly an empty array. |

The runner measures the three listed `jose.*` relationships independently.
For example, appending `*` to the protected header string makes its
encoding incorrect. The runner can still compute the signing input
digest from the two supplied nonempty ASCII strings joined by a period.
That digest can match while the overall proof check reports the header
failure. Omitting the header string leaves both observations unknown.

Each named observation requires a detached JWS fixture using
`json-sorted-no-whitespace` and the relevant values in every selected
`jose_checks` entry. The observation is true if all entries match.
A missing entry, unsupported format or unavailable operand leaves it
unknown and stops scoring, even for `fail` or `absent`. A fixture digest
with `alg` set to `sha-256` and a nonempty string in `value` can be
compared. For example, `"0"` is an observable mismatch. Annotations
still affect the digest of the proof file that contains them. Other
`jose.*` names evaluate false.

The overall proof check reports the first failure in profile order.
When it reaches a missing or unusable digest, the reason is
`SCHEMA_INVALID`. A measured mismatch gives `DIGEST_MISMATCH` for the
detached payload or `SIGNATURE_INVALID` for the signing input.
`index` and `compare` check each proof's declared outcome and failure
reason even when the case requests no named observations. If any
selected proof file is unreadable, the runner cannot report a named
observation across the set.

These checks cover fixture bytes only. Signature and PKI verification
remain outside their scope.

Outside `jose.*`, unlisted names use path-presence semantics. Names beginning with
`admission_receipt.`, `post_execution.`, or `a2a_metadata.` select that artifact
and remove the prefix before checking the path. Any other unqualified name uses
the admission receipt as its artifact. Consequently,
`post_execution.result.policy_violations` tests only that the path exists,
whereas the exact unqualified `result.policy_violations` name uses the special
empty-array rule above.

This distinction is intentional in
`post-execution-effective-constraints-aggregate-exceeded`.
`post_execution.result.policy_violations` with expected `pass` asserts only
that the observed receipt contains the field; it does not accept the empty list
as proof that no violation occurred. The case's `effective_constraints`
linkage check independently applies the current profile-registered `max_amount`
aggregate check to the recorded side effects and derives
`POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED`.

## Profile-Specific Checks

For every RFC3339 timestamp it evaluates, the dependency-free reference runner
supports zero through six fractional-second digits. It rejects higher precision
rather than rounding or truncating it before a comparison.

Some cases include profile-specific check arrays in addition to the `expected`
block. For the AL2 v0.3 corpus:

- `integrity_checks` bind referenced artifacts to SHA-256 over the runner's
  canonical JSON bytes, not raw file bytes
- `artifact_reference_checks` bind digest references across requests, receipts,
  and metadata
- `trust_checks` bind issuer, key, algorithm, evidence type, and validity-window
  decisions to a trust bundle
- `jose_checks` bind detached JWS fixture bytes before production signature
  verification; external SUT results must artifact-bind the referenced proof
  package, detached payload, and trust bundle
- `attenuation_checks` validate machine-readable attenuation boundaries
- `linkage_checks` bind post-execution receipts to admission digest,
  admission receipt id, admission decision, transaction, runtime, effective
  request hash, validity window, and side-effect constraints
- `al2_context_checks` validate minimum freshness, status availability/state,
  replay, and binding context. Explicit `sut_inputs[]` bind the exact submitted
  context bytes and role in the SUT result; legacy binding contexts may also
  carry `context_bindings[]`. These fixture references do not by themselves
  prove runtime evaluation or complete request/receipt/evidence linkage. Each
  status context records observed status and freshness facts, not expected VATE
  reason codes; the runner derives the applicable status failure reason.
  Timestamp inputs support zero through six fractional-second digits. Higher
  precision is rejected rather than rounded or truncated before freshness is
  evaluated.
  Each check must state its expected result explicitly with `expect_fresh`,
  `expect_status` plus `expect_required`, `expect_match`, or
  `expect_replayed`.
  Replay context `state` values are restricted to `unused`, `consumed`, or
  `replayed`; unknown states fail the fixture check.
- evidence vocabulary checks require canonical generic `type` values, registered
  protocol hints, and registered type/hint combinations on admission request
  references and receipt evidence

An external implementation should treat those arrays as part of the case
contract, not as optional comments.

### AL2 Context-to-Receipt Correspondence

For cases declaring `al2_context_checks`, `index`, `run`, `compare`, and `verify-bundle`
MUST also check the context facts against the case's admission records. The
admission receipt MUST be available. If an admission request is declared, its
request id, transaction id, action, input hash, principal, actor, and runtime
MUST match the corresponding receipt fields. This comparison does not
reconstruct the request body; the separate request-binding contract provides
that check for its supported operation profile.

The supported context selects exactly one receipt evidence entry: runtime
binding/freshness selects `runtime_attestation`, status selects `status_bundle`,
and request/nonce replay selects `admission_request`. A missing or ambiguous
selection MUST fail; array order MUST NOT choose an entry. Multiple evidence
entries of the selected type require a separate explicit selection contract.
Other evidence entries and permitted annotations remain available.

Without `sut_inputs`, the context must select the same evidence type for
the receipt check and the submitted `context_bindings`. For example,
`source: "status_bundle"` conflicts with a runtime binding or a request/nonce
replay check. Cases with `sut_inputs` use their declared input roles.

- Freshness includes both endpoints, from `source_issued_at` through
  `max_age_seconds` later. A check one microsecond beyond that interval
  fails the freshness test.
- A runtime binding's `actual` MUST equal the receipt's `subject.runtime`,
  including for an expected mismatch. `expected` remains the fixture's declared
  permit-bound runtime; this check does not authenticate that declaration.
- Context `checked_at` MUST identify the same instant as the selected evidence's
  verification time. Runtime binding contexts may omit their own `checked_at`.
  The evidence verification time MUST be valid and no later than receipt
  `issued_at`. Equivalent timestamp offsets are accepted.
- Evidence `verification.result` MUST agree with the context. For a single
  runtime check, or for status and replay checks: a matching
  runtime, fresh active status/proof, or unused replay state is `verified`;
  a stale active status/proof is `stale`; unavailable status is `unavailable`;
  a runtime mismatch, revoked status, or consumed/replayed state is `failed`.
  A failed context MUST have a `deny` receipt. Unavailable status with
  `required: false` retains the existing nonblocking rule; its evidence result
  MUST still be `unavailable`, not `verified`. When `status_result` is supplied
  for status or replay evidence, it MUST equal the context status or state
  (or `unavailable` when status availability is unavailable).
- When runtime binding and freshness checks select the same evidence entry,
  their derived results MUST be combined before comparing
  `verification.result`. A runtime mismatch requires `failed`, including when
  the proof is also stale. Otherwise, stale proof requires `stale`; matching
  runtime with fresh proof requires `verified`. All declared context checks
  MUST still satisfy their own expectations and record correspondence rules.
  Multiple checks of the same kind MUST agree on their derived result; a
  conflicting binding or freshness result MUST fail, regardless of order.
  A standalone check retains its single-check result requirement: a matching
  runtime alone does not justify a `stale` result without a declared stale
  proof context. Failed binding or freshness still requires a `deny` receipt.
- Request/nonce replay keys MUST equal the receipt's `request_id`, a colon,
  and the context `nonce`. Consumed/replayed contexts MUST include a valid
  `first_seen_at` no later than `checked_at`; the same ordering applies when
  `first_seen_at` is supplied for an unused context.

The normalized payment-authority replay case uses its existing alternative
consume-key contract. `consume_key_basis` MUST select the single
`normalized_payment_authority` SUT input and name
`json-sorted-no-whitespace-vate-v0.3-fixture`. Its digest MUST be recomputed from
that artifact; `replay_key` MUST be `vate-fixture-json-sha256:` followed by that
digest. The selected `payment_mandate` receipt evidence and the matching request
reference MUST carry the same digest. The observation nonce MUST differ from
the authority's replay nonce and the consume key. Removing the basis MUST NOT
fall back to the request/nonce contract.

These checks establish consistency of supplied records. They do not establish
issuer authentication, actual observation, freshness at dispatch, or atomic
consume-once execution. Other evidence payloads remain outside this check.
The explicit SUT input contract is unchanged: expected receipts used to check
corpus consistency do not become authoritative SUT inputs.

## Linkage Checks

A `category: linkage` case needs at least one check. Each check specifies
the expected observation and a reason code for a violation. An admission
case can omit `linkage_checks`. If present, the array must contain at
least one check and the same comparison rules apply. An admission case
still reports the admission decision and its reasons.

In linkage fixtures and generated admissions, the runner checks
`decision.reason_codes` against the admission's own `decision.outcome`.
Codes must be unique. `POLICY_MATCH` can only end an `allow` list.
`FAIL_CLOSED` can only end a `deny` list after a primary reason.

- `transaction_id`, `runtime`, `effective_request_hash`, and `path_match`
  require `admission_path`, `post_execution_path`, and `expect_match`
- `admission_digest` requires `post_execution_path` and `expect_match`; the
  admission artifact defaults to `admission_receipt` when `artifact` is omitted
- `admission_receipt_id` and `admission_decision` require `expect_match`; their
  admission and post-execution paths are fixed by the profile
- `admission_executable`, `admission_time_window`, and
  `effective_constraints` require `expect_valid`
- `policy_violation` requires `value` and `expect_present`

| Check | Admission | Post-execution |
| --- | --- | --- |
| `admission_digest` | SHA-256 of the admission object in sorted, compact JSON | `admission.digest` |
| `effective_request_hash` for `allow` | `request.input_hash` | `execution.effective_request_hash` |
| `effective_request_hash` for `attenuate` | `attenuation.effective_request_hash` | `execution.effective_request_hash` |
| `transaction_id` | `request.transaction_id` | `execution.transaction_id` |
| `runtime` | `subject.runtime` | `execution.runtime` |

Both request hashes must use `sha-256:` followed by 64 lowercase hexadecimal
digits. A missing or malformed hash cannot establish a match or an expected
mismatch. An admission digest selector may name an alias or a path to the
same admission object. The manifest still hashes each file's raw bytes.

A successful execution can still have a linkage mismatch, as in RCL-006.
For cases expecting [linkage success](../reason-codes.md), specify
`admission_digest` and `effective_request_hash` with `expect_match: true`.
Shipped cases that expect all linkage checks to pass also need positive
checks for `transaction_id`, `runtime` and `admission_time_window`.
The same five checks are required for shipped admission cases with
`expected.should_execute: true` and a `post_execution_receipt`.

For both groups, include `effective_constraints` when the admission sets
`max_amount`. The current profile checks the aggregate amount against
that cap. It does not compare `target_resource`.

In a custom case the runner checks an omitted admission digest or
effective request hash directly before reporting success.
It warns once per case on standard error when that comparison succeeds.
For `allow` or `attenuate`, a `path_match` on the exact request hash fields
counts as an explicit comparison and retains its generic mismatch reason.
For `deny`, a comparison of the original and reported hashes remains a
generic field comparison. A denial identifies no executable request.

For a purchase with `request_binding` and an executable admission, any
post-execution receipt in the fixture must identify the approved order.
This applies to both admission and linkage cases. For example, after a
reduction from USD 120 to USD 25, a fixture testing a runtime mismatch
must still identify the USD 25 order. To test a wrong order as well,
declare the request hash comparison with `expect_match: false`.

If the case omits that comparison, the runner checks the two fields in
the table. A match produces a warning. A mismatch prevents indexing and
stops scoring. The check adds no linkage success reasons to an admission
result.

A case expecting a violation must reproduce it. The runner checks each
expectation, including `expect_valid` and `expect_present`, and compares
the ordered reasons, keeping the first occurrence of each. A reported
policy token alone tests what the issuer reported. The runner warns if
a reason rests only on such a check. Add a direct check to demonstrate
the underlying violation. A wrong dedicated path invalidates the case
even with `expect_match: false`.

Both `index` and `compare` validate the structure of the receipt fields
used for comparison. They also evaluate the selected linkage checks and
any declared AL2 context checks. For linkage cases, the fixture must
reproduce the expected outcome and reasons before indexing. If a fixture
fails these checks, `index` leaves the existing index untouched. Use
`run` to inspect individual cases.

For an admission case, `index` requires `should_execute: false` with
`deny` and `should_execute: true` with `allow`, whether or not the
case includes a receipt. An `attenuate` decision can require a fresh
permit before execution.

An admission case can still be indexed when the fixture receipt gives
different reasons from those expected by the case. Such a case fails
`run`. Before reading a submission, `compare` additionally checks the
fixture admission against the expected decision, ordered reasons and
execution flag. A disagreement stops scoring for the whole submission.

Declare intentional mismatches in the admission ID, decision or digest.
Generated receipts must reproduce those relationships. For example, when
testing a changed request hash, keep the admission ID and digest current
so that a submitter can reproduce just the intended difference. A case
testing execution after denial can pair a denied admission with a
post-execution receipt claiming `allow` or `attenuate`.

For `max_amount`, `effective_constraints` checks aggregate
`post_execution.result.side_effects[].amount` values in the admitted currency.
The aggregate may fall below the cap, including for partial fulfillment.
Two side effects that are individually below the cap can still fail if their
sum exceeds it. With a USD 25 cap, USD 20 plus USD 10 demonstrates an
excess. USD 20 plus an unreadable amount leaves the comparison unresolved.
Use a three-letter uppercase currency and a nonnegative decimal value
for the cap and each reported amount. A different valid currency violates
the currency constraint. Without a `max_amount` cap, this check makes no
finding about the format or total of the reported amounts.

`admission_time_window` covers both execution start and finish. In the v0.3
corpus, execution that starts before admission expiry but finishes after
admission expiry is still invalid and maps to `POST_EXEC_ADMISSION_EXPIRED`.
A finish before the start also violates the ordering rule. That observation
alone cannot establish expiry. An unreadable timestamp prevents comparison.

`effective_constraints` uses `attenuation.effective_constraints` for attenuated
admissions. For allow-path post-execution cases, it uses
`admission_receipt.request.constraints` when those constraints are recorded on
the receipt.

The `path_match` kind is a generic escape hatch for draft fixtures that need to
compare two explicitly named paths before a narrower linkage kind exists. It
maps to `POST_EXEC_LINKAGE_MISMATCH`.

For external systems under test, use:

- `docs/conformance/sut-adapter-contract.md`
- `schemas/sut-result.schema.json`
- `python3 scripts/vate_conformance.py compare`

## Freshness Rule

When case files or referenced artifacts change, regenerate `corpus.json`:

```bash
python3 scripts/vate_conformance.py index \
  --corpus-root conformance/al2-vate-v0.3 \
  --out conformance/al2-vate-v0.3/corpus.json
```

`scripts/check_repo.py` fails if the committed corpus index is stale.

## Claim Boundary

Passing the corpus means the implementation matched this draft fixture set for one corpus snapshot.

It does not imply:

- production readiness
- security review completion
- authorization to make a branded conformance claim
- compatibility with future VATE profiles

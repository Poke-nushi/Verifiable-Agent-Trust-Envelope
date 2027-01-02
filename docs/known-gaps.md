# Known Gaps

This repository is a discussion draft.

## Summary

The current repository provides:

- object-model framing
- verifier ordering
- status and attenuation semantics
- reference checks for the AL2 profile
- receipt linkage and local observation assessment through a versioned API

Areas requiring further work include:

- packaging profile finalization
- multi-implementation interoperability
- stronger runtime attestation profiles
- higher-assurance operational guidance
- independent implementation evidence across A2A, MCP, and HTTP bindings

## Current Gaps

### 1. Final Packaging Profile Is Not Fixed

The repo currently uses decoded JSON payloads plus compact JWS demo packaging.

What is still open:

- VC-native packaging profiles
- production JOSE signature verification profile choices
- selective-disclosure presentation approach

The v0.3 AL2 corpus now includes detached JWS byte-level fixtures, but those fixtures do not perform production cryptographic signature verification.
The v0.3 decision is to avoid adding a JOSE dependency until a production proof
profile is ready or an independent implementation report demonstrates the
signature-verification boundary.
A review boundary for that future work is now documented in
`docs/profiles/vate-proof-profile-jose-jcs-v0.2.md`; it does not change the
current dependency-free fixture claim.

The [recipient proof verifier](../reference/recipient-assessment/WORKFLOW-CONTRACT.md#detached-proofs-and-issuer-grants)
checks ES256 and ML-DSA-65 over a restricted JCS input domain. It relies
on receiver-provided keys, grants and cutover times. Signed issuance time
alone cannot rule out backdating. A deployment needs a trusted source of
time, key binding and status appropriate to its policy.

### 2. Pairwise Presentation Guidance Is Still Early

The draft prefers pairwise presentation where practical, but it does not yet freeze:

- subject alias derivation rules
- verifier-specific presentation packaging
- privacy-preserving status lookup patterns

### 3. Runtime Assurance Strength Varies Too Much

`ARP` is conceptually important, but the repo does not yet define strong interoperable profiles across:

- local desktop agents
- cloud-hosted agents
- hardware-backed attested runtimes
- browser or mixed execution environments

The optional [caller authority integration](../reference/caller-authority/README.md)
checks actor-signed purchase instructions and application-selected principal
permission/delegation at admission and durable dispatch. It complements the
[runtime JWT adapter](../reference/runtime-jwt/README.md). The optional
[authority update integration](../reference/authority-updates/README.md)
authenticates complete signed policy snapshots, offers HTTPS intake with server
certificate and hostname checks,
and retains revision checks across process restarts. Local updates and dispatch
callbacks share an ordered policy lease. The
[selected Hydra/OpenFGA issuer](../reference/authority-issuer/README.md) adds one
fixed IAM-to-grant mapping and a native loopback revocation/recovery fixture.
An optional [macOS Keychain signer](../reference/authority-keychain/README.md)
adds protected persistent key use and publisher process-restart checks against
the existing revision ledger. It uses a selected file-based Keychain; host
reboot/unlock, key recovery and deployment-specific custody remain unverified.
The [supervised HTTPS source](../reference/authority-updates/README.md#bound-each-https-attempt)
adds a parent-controlled process deadline and bounded output for one retrieval.
After request validation, a worker-local timer can end acquisition even if the
supervising application exits abruptly; orphan reaping remains an OS or
deployment-supervisor responsibility.
The optional [refresh coordinator](../reference/authority-updates/README.md#coordinate-refresh-retry-and-shutdown)
adds one instance's refresh/retry schedule, serialization with managed calls,
and stop/reopen behavior. Its local execution block also applies when failure
cannot be recorded in the shared store. The application must drive polling and
route calls through that instance. Local abrupt-exit tests cover retrieval,
installation and dispatch recovery with the same anchored stores. Cross-process
scheduling, host-level cleanup and deployment recovery remain application work.
The [native process-recovery example](../reference/authority-issuer/README.md#run-the-process-recovery-example)
connects real local Hydra/OpenFGA and the retained Keychain key through supervised
intake and managed dispatch, including fresh publisher/recipient processes and
an interrupted recording callback. It retains the original host, stores and anchors.
Broader IAM mappings, root-key selection/migration and deployment-wide authority
policy remain application responsibilities. Ordinary store reopening requires
unchanged anchored filesystem identities; it does not perform re-anchoring or
storage migration. These Python paths do
not establish the caller's or runtime's transport peer identity or
hardware-backed runtime attestation.

The separate [planned migration](../reference/planned-migration/CONTRACT.md)
supports one explicit stopped transition from pinned `6758476` source, with new
authority keys and physical store locations on the same local filesystem.
It preserves original histories and rejects old-store execution. It requires
fresh current authorization and new admissions for pending operations after the
move. Portable host recovery, key loss/compromise, stale-backup restore and
arbitrary upgrade paths remain outside that transition.

### 4. Receipt Semantics Need More Precision

The draft now distinguishes admission receipts from post-execution receipts, but more work is still needed on:

- verifier-signed versus runtime-signed receipt semantics
- evidence attachment models
- dispute and audit expectations
- chain linkage across delegated execution
- canonical correlation rules for `admission_receipt_ref`, `attestation_id`, and profile-specific correlation objects
- how profile-defined content-addressed `action_binding` values compose with
  explicit admission-to-post-execution receipt linkage
- how much reason-basis detail regulated or sensitive profiles may disclose in
  portable receipts versus protected audit material
- when an admission receipt should be inline, dereferenceable, or both

The v0.3 AL2 verifier admission profile adds separate admission and post-execution receipt schemas.
Remaining work is to validate those shapes across independent implementations and decide which proof packaging profiles are mandatory for each assurance level.

### 5. Status Policy Is Still Profile-Dependent

The repo models revocation, suspension, quarantine, and attenuation, but still needs sharper guidance for:

- freshness windows by assurance level
- fail-open versus fail-closed rules
- push versus pull versus stapled policy behavior

The [post-admission runtime-key revocation sample](../reference/post-admission-revocation-sample/README.md)
exercises one local status-authority/provider contract: each submission reads
signed status, and revocation updates and acceptance are ordered in the same
SQLite store. It retains the original `allow` and keeps an accepted partial
effect `unknown` during recovery. Its freshness check applies at `checked_at`,
after signature verification and acceptance-lock acquisition, not at commit
completion or the later effect. General certificate revocation, remote
propagation, cancellation after acceptance and independently established time
or history completeness remain outside this sample.

Its status-migration profile covers one status authority moving from an ES256
key to one ML-DSA-65 successor, pinned by the receiver or approved once by a
registrar the receiver selected. The receiver's own policy decides which
signatures a notice needs at the decision time. The runtime's possession proof
remains ES256 and the original admission remains unsigned, so a result for
status notices does not extend to them. How an organization establishes and
distributes those keys, a chain of more than one handover, conversion of
existing stores, long-term preservation of earlier signatures, and transport
confidentiality are not covered. The profile is local to this sample; it adds
no algorithm to the AL2 conformance corpus or the common schemas.

The separate [execution-key recovery example](../reference/runtime-key-recovery/README.md#recover-with-an-ml-dsa-65-execution-key)
requires exactly two submissions of the same file operation in the imported
status-migration history. In this scenario the provider pulls status once
per submission. The first pull establishes an ES256 revocation. The second
shows that a higher-sequence ML-DSA-65 active notice for the same key leaves
it revoked. The count alone establishes neither revocation nor nonexecution.
The provider refused both submissions with reason `revoked`, and the
receiver observed no files.
For the imported ID, the receiver verifies a fresh permit bound to the
replacement ML-DSA-65 key and compares the complete file instruction with
the verified original before accepting it. Other retry histories and push-only
revocations remain outside the importer. A second case replaces a revoked
ML-DSA-65 execution key. Both cases use local trust settings and unsigned
admission receipts.

The [runtime handoff and receipt sample](../reference/runtime-handoff-sample/README.md)
adds a second runtime under one trusted local provider. Confirmed nonexecution
requires excluding the old worker and checking acceptance and effects in that
provider's consistent state. Accepted work with zero or partial effects stays
unresolved; receiver reassessment does not authorize another execution.
Remote worker exclusion, multiple providers, continuation or compensation of
partial effects, and independent time or journal anchoring remain outside this
contract. Saved assessments also require their selected source version,
source location and Python environment for replay.

### 6. Capability Registry Is Unresolved

The draft intentionally avoids freezing a universal capability vocabulary.
That keeps the core small, but it leaves open:

- how skills and capabilities should be described consistently
- what should be profile-specific versus global
- how verifiers should interpret domain-specific actions

### 7. AL3 And AL4 Are Not Yet Concrete Enough

The repo names higher assurance levels, but the concrete profiles are still missing for:

- regulated digital action
- sensitive data domains
- physical or safety-critical actuation

### 8. Physical AI Remains Future Work

The future `ABS` direction exists, but the repo does not yet define:

- body identity packaging
- inspection and maintenance semantics
- operator linkage
- physical safety policy integration

### 9. Shared Conformance Across Implementations Is Not Ready

The repo now includes two machine-readable conformance corpora, plus a
language-neutral corpus index:

- an `AL2` HTTP corpus for the reference verifier demo
- a runnable `v0.3` AL2 corpus for admission decisions, attenuation, A2A metadata references, negative cases, adjacent evidence, and post-execution linkage
- a language-neutral `corpus.json` index for the `v0.3` AL2 corpus

Those corpora make the draft easier to inspect and replay, but they are not yet a multi-implementation conformance suite.

The [A2A evidence-review reproduction](a2a/evidence-reproduction.md) exercises
`SendMessage`, `GetTask`, fetched-artifact assessment and saved-run verification
for three historical disclosures under an explicit local contract. This
same-owner, one-process exchange is separate from the conformance corpora.
[HandoffProbe reports reproducing that fixed exchange](interop/handoffprobe-a2a-reproduction.md).
Exchanges between independent A2A implementations or independently operated
participants, and SDK integrations, remain untested by that package.

The [external SUT coverage guide](conformance/external-sut-coverage.md) and
[run register](conformance/external-sut-run-records.md) record partial results
from independently maintained implementations. They distinguish native
execution, submitted results and unresolved comparisons at each historical pin.

Remaining work includes:

- broader independent implementation reports, including generated receipts
- transport-bound SUT adapters beyond the generic result comparison contract
- production signature verification fixtures
- cross-implementation report comparison
- richer reason-code ordering beyond the current exact-order and terminal-marker
  checks
- formal conformance claim wording, if a future governance path justifies it

### 10. Persistent Namespace Is Not Yet Chosen

The v0.3 examples use repository-hosted draft URIs.
A future draft may move schema and extension identifiers to a persistent namespace such as `w3id.org`, but only after the namespace is controlled and documented.
The migration discipline is now documented in `docs/namespace-migration.md`;
the remaining gap is choosing and controlling the persistent namespace.

### 11. Digest And Canonicalization Need A Stable Profile

The v0.3 runner uses dependency-free JSON canonical bytes produced by sorting
object keys and removing insignificant whitespace before SHA-256 hashing.
That is sufficient for current fixtures, but it is not a full production
canonicalization profile.

Remaining work includes:

- deciding whether production profiles use RFC 8785 / JCS or a different named
  byte basis
- avoiding floats, duplicate object keys, and ambiguous Unicode normalization
  until the byte basis is fixed
- aligning digest descriptor shape and encoding across artifact references,
  request hashes, attenuation hashes, receipts, policy snapshots, and A2A
  metadata references
The draft JOSE/JCS proof profile records the intended production direction, but
the reference runner still uses the dependency-free v0.3 fixture byte basis.

### 12. Execution Semantics Need Sharper Production Semantics

The conformance runner now treats `should_execute` as a first-class comparison
field, and `require_new_permit` fixtures use `should_execute: false`. Production
profiles still need a sharper execution gate model so "admitted with
attenuation" is never misread as unconditional execution approval.

The [Execution Evidence Demo](../reference/execution-evidence-demo/README.md)
now exercises a local gate, exact provider input, observed file output and
receipt linkage. It retains an unknown caller outcome after response loss and
can reconcile the original attempt by a read-only query. The
[Vaara reproduction package](interop/vaara-execution-reproduction.md) connects
the same local operation to a pinned stdio proxy and credential gateway.
These same-operator paths leave independent issuer verification, durable
recovery and concurrent execution open.

The [A2A evidence-review package](a2a/evidence-reproduction.md) carries fixed
historical evidence to a recipient without repeating the original operation.
Its R52 review Task can complete while the original effect remains unknown.
Retrieving the known review Task again does not reconcile that effect; a
provider query and initial-`SendMessage` loss recovery remain outside this example.

The [S3 Observation Example](../reference/s3-observation-example/README.md)
connects receipts to the captured request, upload attempt and version-specific
read-back from local SeaweedFS. Its offline assessment uses a receiver-selected
policy accepting the local collector and storage assumptions. Independent
observation, durable recovery and concurrent execution remain open; replaying
the capture does not perform a new upload or authorize a retry.

The [attenuation comparison](../reference/attenuation-control/COMPARISON.md)
tests a typed link from a held proposal through a fresh permit to a new
request and receipt. The Python and TypeScript readers share one repository.
The receiver supplies permit selection and prior closure observations.

The [unused authority experiment](../reference/unused-expiry-handoff/README.md)
checks an unclaimed execution slot against the operator's committed clock
and declared routes. The [16 cases](../reference/unused-expiry-handoff/COMPARISON.md)
include delayed queue workers and a second route outside that clock.
The local store assumes every governed worker uses the same claim check.
It cannot establish independent time or complete history against an
operator that rewrites its store. Unmanaged execution paths, remote
cancellation and general PKI revocation require separate controls.
The two in-repository readers have yet to be compared with independent
implementations exchanging evidence across networks.

Remaining work includes:

- deciding whether future profiles keep `require_new_permit` as an `attenuate`
  outcome with `should_execute: false`, or introduce a deny/defer-style outcome
- evaluating the typed predecessor/successor relationship across independently
  maintained implementations before standardizing the link
  from a `require_new_permit: true` admission receipt to the fresh permit,
  follow-on request, and later admission receipt. The existing generic
  `supersedes` properties in status and standalone attenuation-effect schemas
  do not define or validate that re-admission lineage
- extending execution-gate checks beyond fixture-level admission receipts into
  independently operated adapters and profile-level post-execution validation
- adding more fixtures where an admission decision exists but execution must not
  proceed
- adding more transport-bound fixtures only where they expose a distinct
  MCP/OAuth authority-confusion mode; the current fixtures already cover
  overscope, upstream scope denial, token passthrough, resource-indicator drift,
  MCP tool-class mismatch, and minimal positive controls for those focused
  boundary cases

### 13. Post-Execution Linkage Needs Independent Implementation Evidence

The runner now checks admission receipt id, admission digest, transaction id,
runtime, decision, expiry, admitted effective request hash, and basic
attenuated amount boundaries. That is enough for the v0.3 corpus, but not yet
enough to claim multi-implementation readiness.

The [Receipt Linkage Example](../reference/receipt-linkage-example/README.md)
applies existing core, runner and schema checks to stored receipt pairs.
The [Recipient Assessment API](../reference/recipient-assessment/README.md)
exposes that assessment and the S3 observation assessment through Python and a
JSON CLI. It preserves each evaluator's complete result, unsupported
requirements and source identity. The [receiving application](../reference/receiver-authority-selection/inbox_application.py)
uses that API with a saved S3 pair and a synthetic second transaction.
Preparing an Inbox review job records evaluator source hashes, Python
runtime identity and the selected OpenSSL executable's path and digest
when enabled. A job prepared without OpenSSL cannot resume with it
enabled. The application prepares a new job and retains the earlier report.

[Workflow v2](../reference/recipient-assessment/COMPARISON.md) combines
signed receipts, required records, attenuation, reported effects and a
predecessor slot observation. The Python and TypeScript readers share a
maintainer. The full ledger comparison shares Python rules as well.
Independent evidence is still needed for each intake route, the actual
external effect and the completeness of the saved history. Detecting
wholesale archive replacement requires a separately retained reference.

The separate [Recipient Signature and Issuer Authority
Example](../reference/recipient-signature-authority/README.md) verifies detached
P-256 / SHA-256 signatures through OpenSSL and evaluates receiver-selected
record-issuing grants while preserving the API result. Its public test keys and
retrospective signatures do not establish real issuer identity, authority at
the original operation, actual write order or a mapping between protocol
identities. General JOSE/PKI, certificate/revocation handling and independent
issuer/key selection remain outside that experimental contract.

The [JCS / ES256 example](../reference/recipient-jcs-signature-authority/README.md)
adds a separate local signing contract for canonical JSON. It reuses the same
receiver-selected authority policy and preserves the existing receipt result.
The [receiver selection comparison](../reference/receiver-authority-selection/COMPARISON.md)
checks Python and TypeScript implementations on compact, integer-only receipt
texts. Its two evaluator versions differ in the checks on reported amounts
and tools. The SQLite application uses the separate raw-byte signature trial.
External issuer mappings and independently maintained readers remain untested.

The separate [Required Record Review](../reference/required-records/README.md)
detects omitted records against an explicit receiver-selected set of operations
or known attempts. Its Python API and JSON CLI keep record coverage, arrival
timing and complete native results separate. Requirements, waivers, cutoff and
collection scope come from the receiver; hashes bind the selected bytes without
establishing that these decisions are authoritative. Activity outside the set,
unknown attempts and completeness of collection remain external questions.
[Recipient Inbox](../reference/recipient-inbox/README.md) adds local SQLite
storage, fixed review inputs, late-arrival reassessment and preserved history.
Its offline controls cover restarts and an evaluator update while retaining old
originals and reports. It remains a trusted local receiving application, with
finite collection limits, explicit rejection and diagnostic truncation. It
provides no remote ingestion service or tamper-resistant audit storage.
The [package intake example](../reference/recipient-inbox/PACKAGE-INTAKE.md)
derives collection status for a selected static local package from reads,
digest checks and registration. Its generated receiver choices do not establish
external collection completeness or independent inventory authority.
[Replaying frozen selections](../reference/receiver-authority-selection/CONTRACT.md#history-and-report-bytes)
checks each revision against its original delivery log prefix, cutoff
and evaluation time. A dated confirmation can resolve an unknown arrival
in a later review without changing the earlier report. An operator who can
replace the complete archive and all its references can also replace that
history. Independent anchoring, inventory governance and a separately
maintained application's upgrade path remain open.

Remaining work includes:

- policy snapshot digest mismatch after an otherwise matching effective request
- side-effect checks beyond simple amount limits
- independent implementation reports that exercise the linkage checks

The [HandoffProbe reconciliation review](interop/handoffprobe-reconciliation-review.md)
records an external comparison and synthetic original-attempt reconciliation
experiment. It informs this boundary but is not a VATE corpus linkage result.

The external SUT contract now separates digest-matched corpus artifact
references from receipt bytes submitted as SUT output. `generated-receipts`
mode verifies local generated
file digests and a bounded semantic projection, including rerunning the case's
post-execution linkage checks against the generated pair. It is not a general
semantic-equivalence engine. The current projection deliberately keeps the
fixed fixture clock and normative request, evidence, policy, attenuation, and
execution fields stable while permitting implementation-specific receipt ids,
verifier or issuer identity, proof packaging, summaries, and correctly
recomputed admission links.

Remaining generated-artifact work includes:

- deciding whether a later profile defines additional non-deterministic fields;
- adding a production schema-validation and signature-proof layer for generated
  artifacts rather than relying on the current dependency-free bounded checks;
- defining a fetch and controlled-origin verification policy, if any, for
  remote publication URIs; and
- collecting a full independent `generated-receipts` result rather than
  treating fixed-vector validation as receipt-generation evidence.

The reference core's local decimal-size bounds are defensive guardrails only.
The v0.3 corpus checks aggregate `max_amount` semantics, currency mismatch, and
finite non-negative amount handling, but it does not require every
implementation to adopt the same local text-length, integer-digit, or
fractional-digit limits.

### 14. Status, Replay, And Runtime Binding Need Broader Context Coverage

The corpus now includes minimum AL2 context checks for representative status
freshness, runtime proof freshness, runtime binding, and replay state cases.
Broader coverage is still needed before treating those checks as a complete
profile.

Remaining work includes:

- more transport-specific status and replay adapters; the corpus now covers the
  exact status freshness max-age boundary with `allow-status-fresh-at-boundary`,
  the one-second-over stale boundary with
  `deny-status-stale-just-over-boundary`, unused replay state with
  `allow-replay-state-unused`, consumed replay state with `deny-replay-detected`,
  and explicit replayed state with `deny-replay-state-replayed`
- durable, atomic consume-once validation at the value-emitting boundary,
  including concurrency and restart behavior; the AP2-style replay fixture
  currently evaluates only a supplied VATE-local replay-state input whose
  consume key is based on a normalized payment-authority fixture digest
- explicit runtime evidence for any claim about internal evaluation order;
  `deny-runtime-proof-stale` and `deny-digest-mismatch-before-policy` cover
  fail-closed fixture expectations, while `compare` checks submitted terminal
  results and required artifact bindings. It does not observe the SUT's gate
  sequence. See the [validation focus boundary](conformance/corpus-format.md#validation-focus-boundary)
- more production-signature algorithm-confusion fixtures; the current
  byte-level JOSE coverage includes `deny-jose-alg-none`,
  `deny-jose-hs256-downgrade`, and `deny-jose-es384-not-allowed`
- more domain-specific attenuation boundary fixtures; the current boundary
  coverage includes unsafe path, max-amount type edge, and negative max-amount
  cases

### 15. Evidence Type Vocabulary Needs Wider Implementation Coverage

The repo now has a machine-readable evidence type and protocol hint registry
for AL2 admission fixtures. The conformance runner checks admission request
references and admission receipt evidence against that vocabulary, including
allowed evidence type / protocol hint combinations.

Remaining work includes:

- carrying the same vocabulary into independent verifier implementations
- deciding how extension evidence types are registered after v0.3
- ensuring trust bundles and policy snapshots refer to the same vocabulary
- adding more negative fixtures for unknown, malformed, or unregistered
  type/hint combinations

AgentKit, AgentBook, World ID, and similar adjacent protocol evidence remain
future interop work. The current direction keeps adjacent artifacts under
generic evidence types plus `protocol_hint` until a profile has a concrete
validation need for a protocol-specific vocabulary expansion.

### 16. Report Integrity Needs External Proof Implementation

The SUT result and implementation report schemas now define publication
metadata and optional external proof references. The runner can write an
implementation report for both reference runs and external SUT comparisons.
The v0.3 package also documents extension-field handling and includes a
corpus-bound byte-level A2A signed Agent Card fixture, but still does not verify
production cryptographic signatures.

In the Recipient Assessment API, `receipt_pair` and `s3_observation` report
`signatures_and_issuer_authority` as unsupported. Under API v2,
[`unified_workflow`](../reference/recipient-assessment/WORKFLOW-CONTRACT.md#detached-proofs-and-issuer-grants)
verifies detached JCS receipt signatures using only caller-supplied keys
and evaluates issuer authority under the supplied grants and algorithm
cutover times. Trust-anchor discovery and verification of external proofs
over report bundles remain open.

Remaining work includes:

- verifying report-bundle proofs carried by detached JWS, signed git tags or
  Sigstore bundles
- publishing real implementation reports under implementer-controlled origins
- deciding whether future profiles require a specific proof format

# VATE documentation guide

Find specification text, machine-readable artifacts, runnable examples and external comparisons below. For a first run, start with the [60-second demo](../README.md#try-it-in-60-seconds). Entries follow `main` unless they name a release or commit. Check [release and profile versions](../README.md#status-and-scope) to identify the applicable artifact line.

- [Specification](#specification)
- [Schemas, registries and corpora](#schemas-registries-and-corpora)
- [Runnable examples](#runnable-examples)
- [Conformance and external implementations](#conformance-and-external-implementations)
- [External records and reviews](#external-records-and-reviews)
- [Crosswalks and boundary notes](#crosswalks-and-boundary-notes)
- [A2A review package](#a2a-review-package)
- [Positioning and background](#positioning-and-background)
- [Releases and citation history](#releases-and-citation-history)
- [Checks and setup](#checks-and-setup)
- [Earlier versions](#earlier-versions)

## Specification

- [AL2 verifier admission profile v0.3](profiles/vate-al2-verifier-admission-profile-v0.3.md):
  the admission request, the three outcomes, the
  [admission-to-handoff conditions](profiles/vate-al2-verifier-admission-profile-v0.3.md#admission-to-handoff-conditions)
  and the
  [post-execution linkage invariants](profiles/vate-al2-verifier-admission-profile-v0.3.md#post-execution-linkage-invariants).
- [Receipt model v0.3](receipt-model-v0.3.md): admission and post-execution
  receipts, and the
  [binding from request to admission to effect](receipt-model-v0.3.md#request-to-admission-to-effect-binding-invariant).
- [Reason codes](reason-codes.md): machine-readable reason codes for AL2
  conformance.
- [Attenuation semantics](attenuation-semantics.md): machine-readable narrowing
  for AL2 conformance.
- [Evidence types](evidence-types.md): evidence type and protocol hint
  vocabulary.
- [Core draft v0.1](verifiable-agent-trust-envelope-spec-v0.1.md): detailed
  requirements and reference architecture. It introduces the shorthand
  `status -> identity -> runtime -> permit -> policy`, which the v0.3 profile
  treats as dependency-aware stages.
  [Section 11](verifiable-agent-trust-envelope-spec-v0.1.md#11-reference-architecture)
  has the admission and handoff diagrams.
- [Verifier validation flow](verifier-validation-flow.md): verifier-side
  validation order.
- Supporting notes: [status network model](status-network-model.md),
  [threat model](threat-model.md), [transport bindings](transport-bindings.md),
  [JWS packaging and status delivery](jws-packaging-and-status-delivery.md),
  [trust-bundle hardening](trust-bundle-hardening.md),
  [extension fields](extension-fields.md) and
  [namespace migration](namespace-migration.md).
- Profiles: [AL2 minimal profile](profiles/al2-minimal-profile.md),
  [AL2 admission interop profile 2026-09](profiles/vate-al2-admission-interop-profile-2026-09.md),
  [JOSE proof profile notes 2026-09](profiles/vate-jose-proof-profile-notes-2026-09.md)
  and the
  [JOSE/JCS proof profile review boundary v0.2](profiles/vate-proof-profile-jose-jcs-v0.2.md).
- Introductions: [VATE in 5 minutes](v0.3-in-5-minutes.md) and the
  [FAQ](../FAQ.md).

## Schemas, registries and corpora

- [`schemas/`](../schemas/): JSON Schemas. Admission and receipts:
  `admission-request`, `admission-receipt`, `post-execution-receipt`,
  `evidence-reference`, `artifact-reference`, `attenuation-effect`,
  `policy-snapshot`. Status and trust: `status-context`, `status-bundle`,
  `status-entry`, `status-event`, `trust-bundle`, `jose-proof-fixture`.
  Conformance exchange: `conformance-corpus`, `sut-result`,
  `conformance-report`, `implementation-report`, `report-bundle-verification`.
  A2A: `a2a-vate-metadata`. Vocabulary and policy: `evidence-vocabulary`,
  `verifier-policy`. v0.1 core objects: `passport-credential`,
  `runtime-proof`, `mission-permit`, `execution-receipt`.
- [`registries/evidence-vocabulary.v0.3.json`](../registries/evidence-vocabulary.v0.3.json):
  evidence types and the protocol hints allowed for each.
- [`conformance/al2-vate-v0.3/`](../conformance/al2-vate-v0.3/README.md): the
  AL2 corpus, with its
  [`corpus.json`](../conformance/al2-vate-v0.3/corpus.json) manifest and
  [case schema](../conformance/al2-vate-v0.3/conformance-case.schema.json).
- [`conformance/request-binding-v1/corpus.json`](../conformance/request-binding-v1/corpus.json):
  the separate purchase request-binding corpus.
- [`conformance/al2-http/`](../conformance/al2-http/): the corpus for the HTTP
  verifier demo.
- [Corpus format](conformance/corpus-format.md),
  [digest basis](conformance/digest-basis.md) and
  [artifact versioning](conformance/artifact-versioning.md): the corpus index,
  the digest terminology and the `2026-09` and historical `2026-07` lines.
- [Conformance and negative tests](conformance-and-negative-tests.md).

## Runnable examples

Each example in `v0.8.0` describes its commands, requirements and limits.

### Admission and request binding

- [60-second demo](../reference/quickstart-demo/README.md): narrates three
  committed corpus cases from fixture receipts.
- [Purchase request binding](../reference/request-binding/README.md): generate
  an admission receipt and check its original request, effective request and
  admission context. See the [contract](../reference/request-binding/CONTRACT.md),
  the [Python API migration](../reference/request-binding/MIGRATION.md) and
  [entry-point coverage](../reference/request-binding/ENTRYPOINTS.md).
- [Attenuation control](../reference/attenuation-control/README.md) separates
  verifier admission from caller acceptance. Replay partial disclosures and
  revised orders, then compare reported effects with the requester's needs.
- [Receiver-selection cases](../reference/request-binding/receiver-selection/README.md):
  six synthetic cases that check whether an admission matches a separately
  saved request and whether a result belongs to that admission.
- [Verifier core](../reference/vate-verifier-core/README.md): dependency-free
  reference verifier core, with its
  [receipt-pair input contract](../reference/vate-verifier-core/LINKAGE.md).
- [Shared-budget examples](../reference/shared-budget-examples/README.md) compare the per-request cap with a proposed shared budget. In the [two-checkout demonstration](../reference/shared-budget-examples/mock-checkout/README.md), the mock merchant selects a separate budget authority that reserves the amount before submission.

### Execution and observed effects

- [Execution Evidence Demo](../reference/execution-evidence-demo/README.md):
  ten local scenarios that trace a file operation from the admission decision
  through a separate provider process to the output files and receipts,
  including response loss and read-only reconciliation.
- [Mock store](../reference/mock-store/README.md): a local merchant that
  distinguishes a committed order, a refusal and an attempt with no recorded
  order, then compares the result with the purchase the receiver selected.
- [S3 Observation Example](../reference/s3-observation-example/README.md):
  replays local SeaweedFS captures and checks the admitted request, recorded
  upload, returned version and observed result under explicit local trust
  assumptions.
- [Dispatch revalidation](../reference/request-binding/DISPATCH.md) and
  [durable state](../reference/request-binding/DURABLE-STATE.md): optional
  Python checks before a local callback, and preserved attempt state.
- [Vaara → VATE reproduction package](interop/vaara-execution-reproduction.md):
  a pinned Vaara stdio proxy and credential-gateway path that checks four
  disclosed evidence cases and can create a new local file-operation capture.

### Receiving, linkage and reassessment

- [Receipt Linkage Example](../reference/receipt-linkage-example/README.md):
  check two stored receipts without running an operation. The result concerns
  the receipt relationship, not proof of execution.
- [Recipient Assessment API](../reference/recipient-assessment/README.md): call
  the receipt-linkage or S3 observation assessment from another application
  through Python or a JSON CLI.
- [Required Record Review](../reference/required-records/README.md): find
  records missing from a receiver-selected set of operations or known attempts.
- [Recipient Inbox](../reference/recipient-inbox/README.md): keep originals
  across restarts and reassess after late delivery. See also
  [package intake](../reference/recipient-inbox/PACKAGE-INTAKE.md) and the
  [late purchase result](../reference/recipient-inbox/purchase-late-result/README.md)
  replay.
- [Fixed historical replay](../reference/historical-runtime/README.md): replay
  saved S3 captures and the original recipient vectors with the source identity
  they recorded.

### Signatures and issuer authority

- [Receiver-selected authority and required records](../reference/receiver-authority-selection/README.md)
  offers a Python and TypeScript [review contract](../reference/receiver-authority-selection/CONTRACT.md)
  for compact receipts and a separate [Inbox application](../reference/receiver-authority-selection/README.md#review-stored-s3-receipts-in-an-application)
  for v0.3 originals. [Compare another reader](../reference/receiver-authority-selection/COMPARISON.md#compare-another-reader)
  on 16 compact archives, including omitted records, grant rotation and evaluator upgrades.
- [Recipient Signature and Issuer Authority Example](../reference/recipient-signature-authority/README.md):
  detached P-256 / SHA-256 signatures and receiver-selected record-issuing
  authority, with public test keys.
- [JCS Signature and Issuer Authority Example](../reference/recipient-jcs-signature-authority/README.md):
  the same separate results for JSON payloads signed under an explicit
  JCS / ES256 contract.
- [Signed runtime evidence](../reference/runtime-jwt/README.md): an optional
  adapter that verifies ES256-signed runtime evidence for admission.
- [Caller authority](../reference/caller-authority/README.md): an optional
  integration that checks an actor-signed purchase instruction and the
  principal's permission and delegation.

### Authority changes, revocation and handoff

- [Post-Admission Runtime-Key Revocation Sample](../reference/post-admission-revocation-sample/README.md):
  eight revocation scenarios with disposable test keys and a fixed clock.
  A separate profile follows the status authority's transition from ES256 to
  ML-DSA-65 with a successor key the receiver preselects or registers through
  its chosen registrar.
- [Recover an agent with a replacement execution key](../reference/runtime-key-recovery/README.md)
  shows how to authorize one new key for the same agent and verify its earlier
  receipts while the old key remains revoked. One run carries two refusals of
  the same file operation across the ES256 cutover. A second run replaces an
  ML-DSA-65 execution key after cutover.
- [Runtime Handoff and Receipt Sample](../reference/runtime-handoff-sample/README.md):
  six local file-creation histories that keep an unknown result unknown when
  execution moves to another runtime.
- [What stops a delayed request after a handoff?](../reference/runtime-handoff-delayed-ticket/README.md)
  Compare the same delivery order with and without a handoff. Check whether
  the old request stops before the next runtime even gets a ticket.
- [Did an earlier request also write the files?](../reference/runtime-handoff-delayed-ticket/attempt-coverage/README.md)
  Account for every issued ticket. See how a late outcome and a new
  approval affect how the AMEP JavaScript verifier assesses a local write.
- [Can another operator take the job after expiry?](../reference/unused-expiry-handoff/README.md)
  Check an unclaimed execution slot, the operator's committed clock and
  queued workers. Compare two readers and two ledger policies on 16 cases.
- [Was the same record shared twice?](../reference/amep/receipt-handoff/README.md)
  See how a saved receipt helps the AMEP JavaScript verifier detect a
  repeat. Compare two histories with identical verdicts to find the
  conflicting signed receipt in one of them.
- [Authority updates](../reference/authority-updates/README.md),
  [Hydra/OpenFGA authority issuer](../reference/authority-issuer/README.md) and
  [macOS Keychain signer](../reference/authority-keychain/README.md): optional
  integrations for signed authority snapshots.
- [Planned local migration](../reference/planned-migration/README.md): move one
  stopped deployment to a new key, program and local stores.
- [AuthZEN recovery and retry vectors](../reference/authzen-receipt-vectors/README.md):
  four cases contributed to the AuthZEN #795 discussion.
- [AMEP comparisons](../reference/amep/README.md) and the
  [ICAM handoff comparison](interop/icam-handoff-comparison.md): outside
  evaluations of those cases.

<a name="records-from-other-systems"></a>

### Receiving records from other systems

These examples use records captured from running systems, published evidence
packets and synthetic inputs generated to test the receiver. For an overview
organized by operational question and who executed each check, see
[External Comparisons, Reuse, and Cross-Format Records](interop/README.md).

- [Vaara recipient example](interop/vaara-recipient-example.md): saved Vaara
  2.17.0 evidence, with native verification and argument binding kept apart
  from receiver-selected call association.
- [MUSUBI set2 recipient sample](../reference/musubi-set2-receiving-sample/README.md):
  request bindings, a pinned settlement calculation and recovery from a saved
  run. Related records: the
  [Horizon Shield #51 verification record](interop/horizon51-set2-replay/README.md),
  the [audit and dataset example](../reference/musubi-set2-receiving-sample/AUDIT-CONTRACT.md)
  with [its verification record](interop/horizon51-set2-audit-receiving/README.md),
  the [witness key](interop/horizon51-witness/README.md) and the
  [signed sidecar swap control](../examples/interop/horizon51-sidecar-swap/README.md).
- WAR receiving checks in the MUSUBI sample:
  [1.4.8 validation](../reference/musubi-set2-receiving-sample/WAR148-VALIDATION.md)
  and [1.4.3 validation](../reference/musubi-set2-receiving-sample/WAR143-VALIDATION.md).
- [NENRIN–VATE S3 Crosswalk Example](../reference/nenrin-s3-crosswalk-example/README.md):
  three fixed cases that compare NENRIN grant and receipt records with the
  captured S3 operation.
- [UIBC v0.3 receiving example](../reference/uibc-v03-receiving-example/README.md):
  22 fixed conditions that separate evidence and seal checks from a
  receiver-selected key match. The
  [earlier UIBC example](../reference/uibc-receiving-example/README.md) stays
  at its original pin.
- [x402 MCP receiving example](../reference/x402-mcp-receiving/README.md):
  retain x402 MCP results when cancellation is unknown or payment reapproval is
  declined.
- [ACS Log Reader](../reference/acs-log-reader/README.md): read ACS capture
  logs while keeping the host's effective decision and the Guardian's answer
  separate.
- [Restoration RB receiving example](../reference/restoration-rb-receiving/README.md):
  compare a Revocation Boundary record with a receiver-selected target and
  local observations. Its three recorded captures, published in
  `agent-evidence-vectors`, are checked against `agent-evidence-verify` in CI.
- [Border relay evidence receiving CLI](../reference/border-receiving-cli/README.md):
  check a CROSSING-002 relay record against a receiver's selected key, relay
  role and request context. The demo generates its own test keys and signed records.
- [DPS/SCITT refund example](interop/dps-scitt-refund/README.md): check which
  of two published packets for the same €120 refund cites the approval the
  receiver selected in advance.
- [OAuth permission-change trial](interop/oauth-persisted-grant-trial.md): ten
  persisted-grant cases with Hydra and OpenFGA.
- [OAuth first-hop revocation trial](interop/oauth-first-hop-revocation-trial.md):
  fourteen Hydra/OpenFGA cases. `v0.8.0` includes the
  [VATE receiving example](interop/oauth-first-hop-vate-example.md), which
  replays saved captures with the `v0.7.0` reader and an earlier revision. See the
  [OpenFGA 1.23.0 observations](interop/openfga-1.23.0/README.md).

### Earlier demos and helpers

- [HTTP verifier demo](../reference/http-verifier-demo/README.md): the
  verifier-centered HTTP example from the v0.1 core.
- [Minimal AL2 demo](../reference/minimal-al2-demo/README.md): an educational
  artifact and status demo.
- [A2A metadata adapter demo](../reference/a2a-metadata-adapter-demo/README.md):
  a dependency-free A2A-shaped metadata adapter.
- [`packages/vate-core-ts`](../packages/vate-core-ts/README.md) and
  [`packages/vate-a2a-ts`](../packages/vate-a2a-ts/README.md): unpublished
  TypeScript reference helpers.

## Conformance and external implementations

- [External SUT quickstart](conformance/external-sut-quickstart.md): produce a
  result file, run `compare`, and check a report bundle.
- [SUT adapter contract](conformance/sut-adapter-contract.md): the result file
  format and comparison rules.
- [One-hour review request](conformance/external-sut-ask-1-hour.md): the
  smallest useful review, on three cases.
- [External implementation call](conformance/external-implementation-call.md):
  the request for result files, generated artifacts and implementation reports.
- [Implementation reporting](conformance/implementation-reporting.md) and
  [report integrity](conformance/report-integrity.md): how to publish one
  implementation run against one corpus snapshot.
- [Three-case result template](../examples/external-sut-template/README.md) and
  the [Pulse bounded-attempt starter](../examples/external-sut-pulse-starter/README.md).
- [Issue #2](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/issues/2):
  the public thread for questions, partial results and report links.
- [Independent implementation evidence](../ROADMAP.md#independent-implementation-evidence)
  in the roadmap: which outside evidence is sought.

A conformance artifact records one implementation run against one corpus
snapshot. The [public claim boundary](public-claim-boundary.md#report-and-command-boundaries)
states what `run`, `compare` and `verify-bundle` each show.

### Review questions

- Is the verifier-side boundary clear?
- Is the semantic `status -> identity -> runtime -> permit -> policy` ordering
  sound after proof, digest, trust, freshness and replay gates fail closed?
- Are permit, receipt, status, attenuation and handoff semantics coherent?
- Can an external implementation produce digest-addressed artifacts, a
  comparison report and an implementation report without treating the Python
  reference runner as the primary specification?
- What should remain core, and what should move into profiles or extensions?

## External records and reviews

These records keep their original inputs and corpus snapshots. Archiving them
in a later release does not evaluate later corpus bytes.

- [External Comparisons, Reuse, and Cross-Format Records](interop/README.md):
  overview of bilateral comparisons, contributor runs, checker reuse, standards
  vectors, cross-format receiving packages, and static crosswalks.
- [ReceiptOS Verify `#5` purchase-linkage comparison](interop/receiptos-purchase-linkage.md):
  pre-committed archive exchange comparing three USD 24.50 post-execution
  reports under a USD 120.00 to USD 25.00 attenuated purchase limit.
- [External SUT run records](conformance/external-sut-run-records.md): the
  Pulse three-case run, the Vaara and Bolyra / x402 one-case partial runs, and
  two AlgoVoi adapter slices.
- [External SUT coverage](conformance/external-sut-coverage.md): native
  execution, reached predicates, submitted checks and unevaluated cases.
- Evidence bundles: [Vaara](conformance/run-records/vaara-2026-09-06/README.md)
  and [Bolyra / x402](conformance/run-records/bolyra-x402-2026-09-07/README.md).
- [AEE-native boundary review](interop/aee-native-boundary-review.md): eight
  executable AEE-native vectors prompted by three pinned VATE cases.
- [HandoffProbe reconciliation review](interop/handoffprobe-reconciliation-review.md):
  a package check and a HandoffProbe-native original-attempt recovery
  experiment.
- [HandoffProbe A2A reproduction report](interop/handoffprobe-a2a-reproduction.md)
  and [Mission A2A reproduction report](interop/mission-a2a-reproduction.md):
  contributor-reported runs of the fixed A2A evidence-review package.
- [Receipt Protocol store reuse](interop/receipt-protocol-store-reuse.md): an
  external storage proof of concept calling VATE's receipt checker, with a
  [Buffer-copy fix recheck](interop/receipt-protocol-store-reuse.md#buffer-copy-fix-recheck).
- [NENRIN mapping and verifier review](interop/nenrin-mapping-verifier-review.md):
  mapping conditions and two upstream result-consistency fixes.
- [Experimental WebMCP review tools](https://vate.rognalia.com/webmcp/): review
  routes and checks of selected starter result fields for browser agents, on
  the project website.

## Crosswalks and boundary notes

A crosswalk compares fields and responsibilities. Mapping an artifact does not
make it valid. For executed cross-system comparisons and receiving packages, see
[External Comparisons, Reuse, and Cross-Format Records](interop/README.md).

- [EVC, ACS and ACLE-MCP responsibility boundaries](interop/adjacent-verifier-boundaries.md)
- [OAP / APort crosswalk](interop/oap-aport-crosswalk.md)
- [Agent Authorization Envelope crosswalk](interop/aae-crosswalk.md)
- [AP2 / UCP commerce crosswalk](interop/ap2-ucp-commerce-crosswalk.md) and
  [AP2 Human Not Present evidence](interop/ap2-human-not-present-evidence.md)
- [Payment Evidence Frame crosswalk](interop/payment-evidence-frame-crosswalk.md)
- [EP-AEC, EP-AEG, APS and CAN crosswalk](interop/ep-aps-can-execution-admission-crosswalk.md)
- [Permission Protocol / APP crosswalk](interop/permission-protocol-crosswalk.md)
- [AgentROA mapping](interop/agentroa-mapping.md)
- [RCL receipt-claim projection](interop/rcl-receipt-claim-projection.md)
- [External evidence vector intake](interop/external-evidence-vector-intake.md)
  and [pins](interop/external-evidence-vector-pins.md)

## A2A review package

The A2A material describes an optional, metadata-only binding that carries VATE
references by digest. It is not an official A2A extension.

- [A2A review package](a2a/README.md): the entry point and read order.
- [A2A extension profile v0.3](a2a/vate-a2a-extension-profile-v0.3.md)
- [A2A metadata binding v0.3](a2a-metadata-binding-v0.3.md)
- The [extension sketch](a2a-v1-extension-sketch-2026-05.md) and
  [maintainer brief](a2a-maintainer-brief-v0.3.md) record earlier discussions.
  Use the [current examples](a2a/vate-a2a-extension-profile-v0.3.md#examples)
  for the admission URI and digest.
- [A2A evidence-review reproduction](a2a/evidence-reproduction.md): three fixed
  historical disclosures exchanged over loopback.
- [Receipt audit walkthrough v0.3.1](receipt-audit-walkthrough-v0.3.1.md)
- [A2A issue update draft, May 2026](a2a-issue-update-2026-05.md), kept as a
  historical record.

## Positioning and background

- [Public claim boundary](public-claim-boundary.md): the wording rules for this
  repository.
- [Known gaps](known-gaps.md) and the [roadmap](../ROADMAP.md), including
  [next technical work](../ROADMAP.md#next-technical-work) and
  [later work](../ROADMAP.md#later).
- [Non-goals](non-goals.md)
- [Close adjacent work](close-adjacent-work-2026-04.md): Agent Permission
  Protocol, Open Agent Passport / APort, Agent Passport System, AgentROA and
  the Agent Auth / AIP drafts.
- [Ecosystem positioning, May 2026](ecosystem-positioning-2026-05.md)
- Standards and ecosystem landscape:
  [April 2026](standards-and-ecosystem-landscape-2026-04.md) and
  [May 2026](standards-and-ecosystem-landscape-2026-05.md)
- [Use cases](use-cases.md): three background scenarios from the v0.1 framing.
- [Delegated identity composition example](delegated-identity-composition-example.md)
- [Changelog](../CHANGELOG.md), [contributing](../CONTRIBUTING.md) and
  [security policy](../SECURITY.md)

## Releases and citation history

Cite the [`v0.8.0` GitHub tag](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.8.0)
while Zenodo archival is pending. For archived releases, cite the version DOI
for the snapshot you used. The concept DOI
[10.5281/zenodo.19839768](https://doi.org/10.5281/zenodo.19839768) identifies
the software series across all versions. The technical report has its own DOI,
[10.5281/zenodo.22685689](https://doi.org/10.5281/zenodo.22685689).
The [report source](https://zenodo.org/api/records/22685689/files/vate-technical-report-source.zip/content)
includes the manuscript and build script.
[Supplement S1](https://zenodo.org/api/records/22685689/files/vate-technical-report-supplement-s1.zip/content)
contains two saved repository self-test reports, checksums and reproduction commands.
The [Zenodo record in JSON](https://zenodo.org/api/records/22685689) lists the files and their checksums.

| Version | Snapshot | Version DOI | Records |
| --- | --- | --- | --- |
| [`v0.8.0`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.8.0) | January 2, 2027. Signed recipient workflows, reauthorization and handoff pre-release. | Pending Zenodo archival ([series DOI](https://doi.org/10.5281/zenodo.19839768)) | [Notes](release-notes/v0.8.0.md), [verification](release-gate-v0.8.0.md) |
| [`v0.7.0`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.7.0) | November 18, 2026. Purchase request binding and authority lifecycle pre-release. Source commit `d96d31a2ecadca90a5c79cb8d3668e5390ee0177` | [10.5281/zenodo.24330626](https://doi.org/10.5281/zenodo.24330626) | [Notes](release-notes/v0.7.0.md), [verification](release-gate-v0.7.0.md) |
| [`v0.6.0`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.6.0) | October 24, 2026 UTC (October 25 JST). Receiving, reassessment and runtime-key revocation pre-release. Source commit `b7e4081949b4b8b147bebbcf7ce92791107ac1d2` | [10.5281/zenodo.23626404](https://doi.org/10.5281/zenodo.23626404) | [Notes](release-notes/v0.6.0.md), [gate](release-gate-v0.6.0.md) |
| [`v0.5.0`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.5.0) | October 14, 2026. Execution-evidence and recipient-review pre-release | [10.5281/zenodo.23378498](https://doi.org/10.5281/zenodo.23378498) | [Notes](release-notes/v0.5.0.md), [gate](release-gate-v0.5.0.md) |
| [`v0.4.1`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.4.1) | September 9, 2026. AP2 replay-input and implementation-record maintenance pre-release | [10.5281/zenodo.22680789](https://doi.org/10.5281/zenodo.22680789) | [Notes](release-notes/v0.4.1.md), [gate](release-gate-v0.4.1.md) |
| [`v0.4.0`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.4.0) | September 1, 2026. GitHub discussion-draft pre-release for the `2026-09` artifact line | [10.5281/zenodo.22218860](https://doi.org/10.5281/zenodo.22218860) | [Notes](release-notes/v0.4.0.md), [gate](release-gate-v0.4.0.md) |
| `v0.3.2` | Archived July 6, 2026. External review portability and reproducibility patch | [10.5281/zenodo.21226254](https://doi.org/10.5281/zenodo.21226254) | [Notes](release-notes/v0.3.2.md) |
| [`v0.3.1`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.3.1) | Archived May 14, 2026. Credibility and reviewability patch | [10.5281/zenodo.20173995](https://doi.org/10.5281/zenodo.20173995) | [Notes](release-notes/v0.3.1.md) |
| [`v0.3.0`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.3.0) | Archived May 10, 2026. AL2 verifier admission hardening snapshot | [10.5281/zenodo.20107413](https://doi.org/10.5281/zenodo.20107413) | [Notes](release-notes/v0.3.0.md), [gate](release-gate-v0.3.0.md) |
| `v0.2.0` | Archived May 5, 2026. Review snapshot | [10.5281/zenodo.20043166](https://doi.org/10.5281/zenodo.20043166) | [Notes](release-notes/v0.2.0.md), [gate](release-gate-v0.2.0.md) |
| `v0.1.0` | Discussion draft | [10.5281/zenodo.19839769](https://doi.org/10.5281/zenodo.19839769) | |

For changes on `main` after a release, cite the repository URL and the exact
commit SHA together with the latest applicable tag or version DOI.
[CITATION.cff](../CITATION.cff) carries the current software citation in
machine-readable form.

Releases from `v0.4.0` on use the `2026-09` artifact line. The archived
`v0.3.2` snapshot and the results produced against it use `2026-07` and stay
with their recorded tag or commit; see
[artifact versioning](conformance/artifact-versioning.md#historical-2026-07-validation-lane).

## Checks and setup

From the repository root, run the dependency-free repository check.

```bash
python3 scripts/check_repo.py
```

Strict JSON Schema validation and several reference examples need the pinned
`jsonschema` package from [`requirements-dev.txt`](../requirements-dev.txt). This
setup keeps the virtual environment outside the repository:

```bash
python3 -m venv ../verifiable-agent-trust-envelope-draft-venv
. ../verifiable-agent-trust-envelope-draft-venv/bin/activate
python3 -m pip install -r requirements-dev.txt
python3 scripts/check_repo_strict.py
```

Some example READMEs call `.venv/bin/python` from a `.venv` in the repository
root instead; follow the setup given there.

The TypeScript packages under [`packages/`](../packages/) are unpublished
reference helpers for digest descriptors, artifact references, the
request-binding receiver check and A2A metadata shapes:

```bash
npm ci --ignore-scripts
npm run ts:check
npm run ts:test
```

- [External SUT quickstart](conformance/external-sut-quickstart.md): the full
  `compare`, implementation report and `verify-bundle` commands.
- [Purchase request binding](../reference/request-binding/README.md#use-the-ordinary-runner):
  the same three commands on the four-case request-binding corpus.
- [Contributing](../CONTRIBUTING.md#checking-github-actions-workflows): the
  workflow check used by CI.

## Earlier versions

These documents are kept for records that cite them.

- v0.2: [VATE in 5 minutes](v0.2-in-5-minutes.md),
  [AL2 verifier admission profile](profiles/vate-al2-verifier-admission-profile-v0.2.md),
  [receipt model](receipt-model-v0.2.md),
  [A2A metadata binding](a2a-metadata-binding-v0.2.md),
  [A2A maintainer brief](a2a-maintainer-brief-v0.2.md),
  [A2A extension profile](a2a/vate-a2a-extension-profile-v0.2.md) and the
  [v0.2 corpus](../conformance/al2-vate-v0.2/README.md).
- `2026-07` artifact line:
  [AL2 admission interop profile](profiles/vate-al2-admission-interop-profile-2026-07.md)
  and [JOSE proof profile notes](profiles/vate-jose-proof-profile-notes-2026-07.md).

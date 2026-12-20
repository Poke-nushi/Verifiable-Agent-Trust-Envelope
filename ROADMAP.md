# Roadmap

This public roadmap describes current technical direction and open work for the
VATE discussion draft.

For public wording rules, see
[docs/public-claim-boundary.md](docs/public-claim-boundary.md). Jump to
[next technical work](#next-technical-work) or
[independent implementation evidence](#independent-implementation-evidence), or
see [CHANGELOG.md](CHANGELOG.md) and
[Releases and citation history](docs/README.md#releases-and-citation-history)
for dated release changes and archived version DOIs.

## Current Direction

### Post-v0.7.0 Work On `main`

[`v0.7.0`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.7.0)
([`10.5281/zenodo.24330626`](https://doi.org/10.5281/zenodo.24330626)) is the
latest tagged release archive. Subsequent work on `main` can be cited by commit
and retains the `VATE-AL2-Verifier-Admission-v0.3` semantic profile, the
`2026-09` artifact line, the
[76-case AL2 corpus](conformance/al2-vate-v0.3/corpus.json), and the
[four-case `request-binding-v1` corpus](conformance/request-binding-v1/corpus.json):

- **Conformance runner verification and comparison hardening**: the
  [reference runner](scripts/vate_conformance.py) directly verifies
  `admission.digest` and the selected admitted request hash on linkage success
  cases (warning rather than reporting an unverified match when custom
  `linkage_checks` omit either check), separates pre-scoring fatal stops from
  per-case failures when comparison prerequisites break in `compare`, and
  preserves existing valid reports when an invocation fails before producing a
  replacement ([external SUT quickstart](docs/conformance/external-sut-quickstart.md)).
  Repository regression tests in [scripts/check_repo.py](scripts/check_repo.py)
  also check explicit effective-request-hash coverage across shipped
  linkage-success fixtures.
- **Post-quantum status migration and execution-key recovery**: the
  [post-admission runtime-key revocation sample](reference/post-admission-revocation-sample/README.md)
  adds status-authority signature migration from `ES256` to `ML-DSA-65`
  (OpenSSL 3.5 or later) and offline archive audits of signed revocation notices.
  [Runtime-key recovery](reference/runtime-key-recovery/README.md) shows how a
  receiver authorizes one replacement execution key for an agent across and
  after the `ML-DSA-65` cutover, replays signed `ES256` and `ML-DSA-65` status
  sequences ([STATUS-REPLAY.md](reference/runtime-key-recovery/STATUS-REPLAY.md),
  [ML-DSA-REPLAY.md](reference/runtime-key-recovery/ML-DSA-REPLAY.md)), and
  verifies earlier receipts while keeping the revoked key blocked.
- **Cross-runtime handoff, attempt accounting, and external verifier comparisons**:
  [delayed-ticket handoff](reference/runtime-handoff-delayed-ticket/README.md)
  and [attempt coverage](reference/runtime-handoff-delayed-ticket/attempt-coverage/README.md)
  trace delayed requests refused before successor ticket issuance and account
  for every issued ticket. Pinned external comparisons replay cross-runtime
  [AuthZEN handoff vectors](reference/authzen-receipt-vectors/README.md) and
  duplicate-receipt histories with the [AMEP verifier](reference/amep/README.md)
  ([receipt-handoff](reference/amep/receipt-handoff/README.md)), while a
  separate pinned record compares case-3 confirmed-nonexecution handoff with
  [ICAM](docs/interop/icam-handoff-comparison.md).
- **Order, budget, and cross-format recipient reconciliation**:
  [mock store reconciliation](reference/mock-store/README.md) (lost checkout
  responses, signed merchant vs. observer reports, and
  [partial-capture notice replay](reference/mock-store/partial-capture/README.md)),
  [shared-budget examples](reference/shared-budget-examples/README.md),
  [A2A Task purchase-receipt replay](reference/a2a-task-evidence-purchase/README.md),
  offline [ADC evidence bundle verification](reference/adc-verifier/CONTRACT.md),
  [DPS/SCITT refund recipient selection](docs/interop/dps-scitt-refund/README.md),
  [six purchase receiver-selection vectors](reference/request-binding/receiver-selection/README.md),
  [purchase Inbox late-result replay](reference/recipient-inbox/purchase-late-result/README.md),
  [OAuth first-hop VATE receiving replay](docs/interop/oauth-first-hop-vate-example.md),
  [OpenFGA 1.23.0 interoperability observations](docs/interop/openfga-1.23.0/README.md),
  and the corrected [UIBC v0.3 Ed25519 receiver check](reference/uibc-v03-receiving-example/README.md).

Each local sample and pinned comparison evaluates its stated inputs and trust
assumptions without altering archived release pins or establishing general
protocol equivalence or production key custody.

<a name="v070-release"></a>
<a name="planned-local-migration"></a>
<a name="v060-receiving-reassessment-and-runtime-key-revocation"></a>
<a name="v050-execution-evidence-and-recipient-review"></a>
<a name="available-execution-and-review-evidence"></a>

### Active Baseline From `v0.7.0` And Prior Releases

Current `main` builds on capabilities introduced across `v0.5.0` through
[`v0.7.0`](docs/release-notes/v0.7.0.md) ([release verification](docs/release-gate-v0.7.0.md)):

- **Request byte binding, authority snapshots, and local migration**:
  [purchase request binding](reference/request-binding/README.md)
  (`vate-request-binding-v1`), optional signed
  [authority updates](reference/authority-updates/README.md) with
  [Hydra/OpenFGA snapshot issuance](reference/authority-issuer/README.md) and a
  [macOS Keychain signer](reference/authority-keychain/README.md), and
  [planned local migration](reference/planned-migration/README.md) for moving
  one stopped Python deployment (`6758476` pin) to a new authority key and
  stores under a single administrator and host.
- **Execution evidence and recipient assessment**:
  [Execution Evidence Demo](reference/execution-evidence-demo/README.md) (local
  file-write admission, provider input, output files, and response-loss
  reconciliation), [Runtime Handoff Sample](reference/runtime-handoff-sample/README.md),
  [Receipt Linkage Example](reference/receipt-linkage-example/README.md),
  [S3 Observation Example](reference/s3-observation-example/README.md),
  [Recipient Assessment API](reference/recipient-assessment/README.md),
  [Recipient Inbox](reference/recipient-inbox/README.md)
  ([package intake](reference/recipient-inbox/PACKAGE-INTAKE.md)),
  [Required Record Review](reference/required-records/README.md), and
  experimental detached-signature and reporting-authority wrappers
  ([P-256 / SHA-256](reference/recipient-signature-authority/README.md),
  [JCS / ES256](reference/recipient-jcs-signature-authority/README.md)).
- **Pinned cross-format receiving and reproduction records**:
  [Vaara → VATE execution reproduction](docs/interop/vaara-execution-reproduction.md)
  and [Vaara recipient example](docs/interop/vaara-recipient-example.md),
  [MUSUBI set2 receiving sample](reference/musubi-set2-receiving-sample/README.md)
  ([Horizon Shield #51 replay](docs/interop/horizon51-set2-replay/README.md)),
  [NENRIN–VATE S3 crosswalk](reference/nenrin-s3-crosswalk-example/README.md)
  (retrospective synthetic NENRIN records over the captured S3 run),
  [UIBC v0.3 receiving example](reference/uibc-v03-receiving-example/README.md)
  (retaining the earlier UIBC 0.2 pin separately),
  [OAuth persisted-grant](docs/interop/oauth-persisted-grant-trial.md) and
  [first-hop delegation revocation](docs/interop/oauth-first-hop-revocation-trial.md)
  trials, [A2A loopback evidence-review reproduction](docs/a2a/evidence-reproduction.md),
  contributor-reported reproductions ([HandoffProbe reconciliation](docs/interop/handoffprobe-reconciliation-review.md)
  and [A2A](docs/interop/handoffprobe-a2a-reproduction.md),
  [Mission A2A](docs/interop/mission-a2a-reproduction.md)), and
  [Receipt Protocol store reuse](docs/interop/receipt-protocol-store-reuse.md)
  (an external storage proof of concept calling VATE's checker, including the
  [Buffer-copy fix recheck](docs/interop/receipt-protocol-store-reuse.md#buffer-copy-fix-recheck)).
  See the [documentation guide](docs/README.md#runnable-examples) for the full
  index of runnable packages and boundary notes.

Local demos use one operator and explicit local trust assumptions; contributor
reproductions and checker-reuse records are distinct from independent VATE
verifier conformance runs, and independent issuer authenticity across live
networks remains outside their scope.

### Next Technical Work

- **Reference-runner modularization:** building on the
  [`scripts/vate_inputs.py`](scripts/vate_inputs.py) extraction, split
  [scripts/vate_conformance.py](scripts/vate_conformance.py) into smaller
  standard-library modules separating corpus snapshot loading, semantic and
  linkage evaluation, and report generation/verification while preserving the
  existing CLI commands (`index`, `run`, `compare`, `verify-bundle`),
  `2026-09` report schemas, and corpus digests.
- **Independent receiver selection, collection inventories, and signer authority:**
  exercise [Recipient Assessment API](reference/recipient-assessment/README.md),
  [Recipient Inbox](reference/recipient-inbox/README.md),
  [Required Record Review](reference/required-records/README.md), and the
  [detached-signature / issuer-authority examples](reference/recipient-signature-authority/README.md)
  inside another receiving application using independently selected issuer/key
  policies and collection requirements, including evaluator or inventory updates
  that preserve earlier reports.
- **Cross-operator revocation, key recovery, and queue-backed handoff:**
  evaluate [post-admission runtime-key revocation](reference/post-admission-revocation-sample/README.md),
  [`ES256` to `ML-DSA-65` status migration and execution-key recovery](reference/runtime-key-recovery/README.md),
  and [delayed-ticket runtime handoffs](reference/runtime-handoff-delayed-ticket/README.md)
  with an independently operated provider or queue-backed worker—distinguishing
  queue message intake from provider work acceptance, and establishing operation
  identity and old-worker exclusion under separate operator controls. Remote
  cancellation, general PKI revocation, and independent proof of time or
  complete history remain open (see [known gaps](docs/known-gaps.md)).
- **Cross-format source evolution and A2A / external SUT evaluation:**
  test how recipients maintain mappings when native receipt formats or evidence
  semantics change (reusing the documented contracts in
  [MUSUBI set2](reference/musubi-set2-receiving-sample/README.md),
  [NENRIN S3](reference/nenrin-s3-crosswalk-example/README.md),
  [UIBC v0.3](reference/uibc-v03-receiving-example/README.md),
  [Receipt Protocol store reuse](docs/interop/receipt-protocol-store-reuse.md#connection-conditions),
  and the [A2A evidence-review package](docs/a2a/evidence-reproduction.md)),
  keeping fixed replay bundles distinct from live multi-operator integrations.

### Current Scope

Immediate out of scope:

- production JOSE/JCS or PKI verification in the reference conformance runner;
- official A2A extension claims;
- AP2 profile expansion;
- AgentKit, AgentBook, World ID, or other adjacent-protocol-specific evidence
  vocabulary expansion;
- a machine-readable attenuation primitive registry;
- certification, endorsement, badge, or production-readiness language;
- broad schema redesigns unrelated to external reviewability;
- dependency additions, package publication, or production proof verification
  without an explicit separate review decision.

Current work retains the `VATE-AL2-Verifier-Admission-v0.3` semantic profile and
the [public claim boundary](docs/public-claim-boundary.md).

## Independent Implementation Evidence

The [coverage guide](docs/conformance/external-sut-coverage.md) distinguishes
native execution, reached predicates, and unresolved VATE comparisons for Pulse,
Vaara, and Bolyra / x402. Those partial records remain tied to their original
inputs and corpus snapshots.

The recorded AlgoVoi evidence in
[external SUT run records](docs/conformance/external-sut-run-records.md)
includes an initial three-case starter bundle and an eight-case bundle from the
same implementation line (overlapping on `attenuate-max-amount`) evaluated
against the 72-case `v0.3.2` snapshot; it does not evaluate the current
76-case corpus and is not a second independent SUT.

Useful external evidence includes:

- SUT result files from implementations other than the repository reference
  runner ([external SUT quickstart](docs/conformance/external-sut-quickstart.md),
  [one-hour review](docs/conformance/external-sut-ask-1-hour.md));
- generated artifacts or controlled artifact bundles from the implementer;
- [implementation reports](docs/conformance/implementation-reporting.md) tied to
  the same corpus snapshot;
- `compare` reports showing expected, failed, skipped, or unsupported cases;
- local `verify-bundle` reports checking the corpus, SUT result, conformance
  report, and implementation report digest chain
  ([report integrity](docs/conformance/report-integrity.md));
- reviewer feedback in
  [issue #2](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/issues/2)
  on decision semantics, reason codes, artifact binding, post-execution linkage,
  and adjacent protocol boundaries.

A passing `compare` report means that one submitted SUT result matched one
corpus snapshot under the repository comparison rules. A passing `verify-bundle`
report establishes local bundle digest integrity even when the underlying
comparison failed. Neither implies production readiness, endorsement,
certification, official compatibility, or future compatibility.

## Later

- selective-disclosure or VC-oriented packaging profile
- richer capability claim registry and extension points
- formal `AID` abstraction guidance
- clearer public-facing alternatives for `v0.1` mnemonic aliases after external
  feedback
- AL3 and AL4 profiles
- physical AI / `ABS` extensions
- stronger status discovery and federation guidance
- production proof verification only after a separate dependency and security
  review decision

<a name="release-and-review-references"></a>
<a name="completed-v031-credibility-and-reviewability-patch"></a>
<a name="completed-v030-hardening"></a>

## Earlier Releases And Archived Snapshots

[Releases and citation history](docs/README.md#releases-and-citation-history)
lists every tagged discussion-draft snapshot (`v0.1.0` through `v0.7.0`) and
its Zenodo version DOI, with links to release notes and verification gates where
available. See [CHANGELOG.md](CHANGELOG.md) for dated changes, the
[v0.3.1 receipt audit walkthrough](docs/receipt-audit-walkthrough-v0.3.1.md),
and the [A2A metadata review package](docs/a2a/README.md).

Releases from `v0.4.0` onward use the `2026-09` machine-readable conformance
artifact line. Archived `v0.3.0`–`v0.3.2` snapshots and results produced against
them use the historical `2026-07` artifact line and remain tied to their exact
tag, commit, schema, and corpus digest without relabeling; see
[artifact versioning](docs/conformance/artifact-versioning.md#historical-2026-07-validation-lane).

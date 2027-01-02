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

<a name="post-v070-work-on-main"></a>

### v0.8.0 release

[`v0.8.0`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.8.0)
([10.5281/zenodo.25900111](https://doi.org/10.5281/zenodo.25900111)) is the current
discussion-draft pre-release baseline. It retains the
`VATE-AL2-Verifier-Admission-v0.3` semantic profile and the `2026-09`
artifact line. The [76-case AL2 corpus](conformance/al2-vate-v0.3/corpus.json)
has a [new digest](docs/conformance/artifact-versioning.md#current-decision)
for the corrected A2A admission reference. The
[four-case `request-binding-v1` corpus](conformance/request-binding-v1/corpus.json)
is unchanged. See the [release notes](docs/release-notes/v0.8.0.md) and
[release verification](docs/release-gate-v0.8.0.md).

#### Recipient Workflow v2

The [Python API](reference/recipient-assessment/README.md#review-a-signed-workflow)
and [TypeScript core](packages/vate-core-ts/README.md#review-a-signed-workflow)
review v0.3 receipts across an ES256 to ML-DSA-65 change. Each revision
records which operations were due, which issuers could sign, and which
constraints and handoff observations applied.

In the [workflow comparison](reference/recipient-assessment/COMPARISON.md),
both readers and the in-repository plain ledger `L-Full` match 16/16
reference dispositions with the same rules and observations.
`L-Conventional` matches 6/16. Checking submitted receipt pairs against a
key ring misses, for example, the receiver's cutoff for new ES256 receipts.

#### Receiver checks and reference runner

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
- **Reference-runner modularization** separates corpus loading, receipt
  evaluation, report generation and bundle verification across
  [12 layered modules](scripts/_vate_conformance/). The
  [receipt linkage example](reference/receipt-linkage-example/README.md)
  reuses three of these modules. The four commands (`index`, `run`,
  `compare`, `verify-bundle`) and `2026-09` report formats are unchanged.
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
- **Cross-runtime handoff, revocation-boundary captures, and external verifier comparisons**:
  [delayed-ticket handoff](reference/runtime-handoff-delayed-ticket/README.md)
  and [attempt coverage](reference/runtime-handoff-delayed-ticket/attempt-coverage/README.md)
  trace delayed requests refused before successor ticket issuance and account
  for every issued ticket. Pinned external comparisons replay cross-runtime
  [AuthZEN handoff vectors](reference/authzen-receipt-vectors/README.md) and
  receipt-retrieval histories with the [AMEP verifier](reference/amep/README.md)
  ([receipt-handoff](reference/amep/receipt-handoff/README.md)), compare case-3
  confirmed-nonexecution handoff with [ICAM](docs/interop/icam-handoff-comparison.md),
  and recheck published [Restoration RB receiving](reference/restoration-rb-receiving/README.md)
  captures (`draft-gilda-audit-restoration-evidence-00` §5.5, in
  `agent-evidence-vectors`) against `agent-evidence-verify` in CI.
- [**Attenuation control**](reference/attenuation-control/README.md)
  distinguishes a narrower authority envelope, partial disclosure or term
  omission, and a hold for a fresh permit. The examples check caller
  acceptance, derive reported state changes and identify unmet requester needs.
  A [14-case comparison](reference/attenuation-control/COMPARISON.md)
  checks in-repository Python and TypeScript reader parity, follows held
  proposals through reauthorization and compares two ledger projections
  using synthetic adjacent evidence.
- [**Unused authority and handoff**](reference/unused-expiry-handoff/README.md)
  separates queue intake from acceptance in a local SQLite execution slot.
  The [16-case comparison](reference/unused-expiry-handoff/COMPARISON.md)
  checks Python and TypeScript decisions about recovery, retry and transfer.
  An in-repository plain ledger with the same rules and the first operator's
  committed clock, route inventory and slot claims matches 16/16 actions.
  The conventional ledger matches 8/16. Without the slot claim, it can
  mistake work in progress for an unused ticket.
- [**Receiver-selected authority and required records**](reference/receiver-authority-selection/README.md)
  checks which receipts were due, who could issue them and whether they
  match the selected operations. Python and TypeScript replay prior reports
  under their original policies and evaluator versions. An in-repository
  plain ledger with the same records, history and rules matches
  [16/16 dispositions](reference/receiver-authority-selection/COMPARISON.md).
  Checking only the latest submissions against a key ring matches 7/16
  without the receiver's required records, deadlines, grants or prior reports.
  The [receiving application](reference/receiver-authority-selection/inbox_application.py)
  exercises the recipient API and SQLite Inbox on saved and synthetic S3 receipts.
- **Order, budget, and cross-format recipient reconciliation**
  - [Six purchase receiver-selection vectors](reference/request-binding/receiver-selection/README.md)
    and [late-result replay](reference/recipient-inbox/purchase-late-result/README.md)
    link a purchase to the selected approval. [Purchase reauthorization](reference/request-binding/PURCHASE-REAUTHORIZATION.md)
    checks whether a new approval resolves a specific hold.
    [Report delivery](reference/request-binding/FOLDER-SHARING.md) checks
    each access grant and notification after a handoff.
  - The [mock store](reference/mock-store/README.md) reconciles lost checkout
    responses, distinguishes merchant and observer signatures and replays
    [partial-capture notices](reference/mock-store/partial-capture/README.md).
    [Shared-budget examples](reference/shared-budget-examples/README.md)
    compare per-order limits with reservations before checkout.
  - The [order handoff](reference/mock-store/ORDER-HANDOFF.md),
    [lookup handoff](reference/mock-store/LOOKUP-HANDOFF.md) and
    [supplier change](reference/mock-store/SUPPLIER-CHANGE.md) examples
    check order deadlines, permission to pay for a lookup and whether the
    first supplier can still accept an order.
  - In [ReceiptOS Verify `#5`](docs/interop/receiptos-purchase-linkage.md),
    both maintainers committed to archive hashes before comparing purchase
    linkage. Pinned receiving checks cover [A2A Task purchase receipts](reference/a2a-task-evidence-purchase/README.md),
    [DPS/SCITT refund packets](docs/interop/dps-scitt-refund/README.md),
    [OAuth first-hop delegation revocation](docs/interop/oauth-first-hop-vate-example.md)
    ([OpenFGA 1.23.0 observations](docs/interop/openfga-1.23.0/README.md)),
    offline [ADC benchmark bundles](reference/adc-verifier/CONTRACT.md) and the
    corrected [UIBC v0.3 Ed25519 verifier](reference/uibc-v03-receiving-example/README.md).

Each local example and comparison covers the stated inputs, trust
assumptions and software versions. Archived results retain their original pins.

<a name="v070-release"></a>
<a name="planned-local-migration"></a>
<a name="v060-receiving-reassessment-and-runtime-key-revocation"></a>
<a name="v050-execution-evidence-and-recipient-review"></a>
<a name="available-execution-and-review-evidence"></a>

<a name="active-baseline-from-v070-and-prior-releases"></a>

### Earlier releases

The [`v0.7.0` release](docs/release-notes/v0.7.0.md) is archived at
[`10.5281/zenodo.24330626`](https://doi.org/10.5281/zenodo.24330626).
Its [verification record](docs/release-gate-v0.7.0.md) identifies the earlier
AL2 snapshot. `v0.8.0` builds on the following work from `v0.5.0` through `v0.7.0`.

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
- **Pinned cross-format receiving, checker reuse, and reproduction records**:
  external storage-to-checker reuse in
  [Receipt Protocol](docs/interop/receipt-protocol-store-reuse.md) (including
  its [Buffer-copy fix recheck](docs/interop/receipt-protocol-store-reuse.md#buffer-copy-fix-recheck));
  cross-format receiving and replay packages across
  [Vaara](docs/interop/vaara-recipient-example.md),
  [MUSUBI set2 / Horizon Shield `#51`](reference/musubi-set2-receiving-sample/README.md),
  [NENRIN S3](reference/nenrin-s3-crosswalk-example/README.md),
  [UIBC](reference/uibc-v03-receiving-example/README.md), and
  [Hydra/OpenFGA delegation trials](docs/interop/oauth-first-hop-revocation-trial.md);
  and [A2A loopback evidence reproduction](docs/a2a/evidence-reproduction.md)
  with contributor-reported runs from
  [HandoffProbe](docs/interop/handoffprobe-a2a-reproduction.md) and
  [Mission](docs/interop/mission-a2a-reproduction.md). See
  [External Comparisons, Reuse, and Cross-Format Records](docs/interop/README.md)
  for the full index by operational question and execution provenance, and the
  [documentation guide](docs/README.md#runnable-examples) for runnable setup
  notes.

### Next Technical Work

1. **Compare all three attenuation modes with independently maintained
   issuers and readers.** Use the [reader comparison](reference/attenuation-control/COMPARISON.md#compare-another-reader)
   to check replay, permit lineage and reported effects against the same
   snapshot. Test which additional observations each implementation needs
   with records from adjacent protocols, including
   [A2A evidence](docs/a2a/evidence-reproduction.md).
2. **Test expiry and handoff with independently maintained readers across
   networks.** Compare [the same 16 inputs](reference/unused-expiry-handoff/COMPARISON.md#compare-another-reader)
   first. Then have separate operators exchange clock, slot and
   [ticket coverage](reference/runtime-handoff-delayed-ticket/attempt-coverage/README.md)
   records while requests are in flight. Check which routes can still
   accept work after a stop, [revocation](reference/post-admission-revocation-sample/README.md)
   or [execution-key recovery](reference/runtime-key-recovery/README.md).
   Remote cancellation, general PKI revocation and independent proof of
   time or complete history remain open (see [known gaps](docs/known-gaps.md)).
3. **Let independent receivers select issuer authority and required records.**
   Have a separately maintained application [compare its reports](reference/receiver-authority-selection/COMPARISON.md#compare-another-reader)
   on the fixed inputs. Then use its own [issuer grants](reference/recipient-signature-authority/README.md)
   and [collection requirements](reference/required-records/README.md).
   Check whether it can reproduce previous decisions after a real policy
   or evaluator change and detect replacement of the archive using a
   report reference retained outside the [inbox](reference/recipient-inbox/README.md).
4. **Compare a separately maintained workflow reader.** Start with the
   [16 dispositions](reference/recipient-assessment/COMPARISON.md), then
   compare requirement reasons and complete report digests. Retain the first
   report digest outside the archive and check replay after rotating keys
   and adding a late delivery.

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
76-case corpus and is not a second independent SUT. For bilateral scenario
comparisons, external checker reuse, standards working-group contributions, and
cross-format receiving packages outside `compare`, see
[External Comparisons, Reuse, and Cross-Format Records](docs/interop/README.md).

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
- guidance on formal identifier abstraction (`AID`)
- clearer public-facing alternatives for `v0.1` mnemonic aliases after external
  feedback
- AL3 and AL4 profiles
- physical body extensions (`ABS`) for physical AI
- stronger status discovery and federation guidance
- production proof verification only after a separate dependency and security
  review decision

<a name="release-and-review-references"></a>
<a name="completed-v031-credibility-and-reviewability-patch"></a>
<a name="completed-v030-hardening"></a>

## Earlier Releases And Archived Snapshots

[Releases and citation history](docs/README.md#releases-and-citation-history)
lists discussion-draft snapshots from `v0.1.0` through `v0.8.0`, with release
notes, verification records and Zenodo version DOIs where available.
See [CHANGELOG.md](CHANGELOG.md) for dated changes, the
[v0.3.1 receipt audit walkthrough](docs/receipt-audit-walkthrough-v0.3.1.md),
and the [A2A metadata review package](docs/a2a/README.md).

Releases from `v0.4.0` onward use the `2026-09` machine-readable conformance
artifact line. Archived `v0.3.0`–`v0.3.2` snapshots and results produced against
them use the historical `2026-07` artifact line and remain tied to their exact
tag, commit, schema, and corpus digest without relabeling; see
[artifact versioning](docs/conformance/artifact-versioning.md#historical-2026-07-validation-lane).

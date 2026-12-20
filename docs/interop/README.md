# External Comparisons, Reuse, and Cross-Format Records

This directory and its companion `reference/` packages record how VATE's
admission, attenuation, handoff, and post-execution linkage rules interact with
other implementations, standards discussions, and evidence formats.

## Reading These Records

External work in this repository falls into four distinct evidence classes:

1. **[Bilateral comparisons, contributor runs, and component reuse](#bilateral-comparisons-contributor-runs-and-component-reuse)** —
   an external maintainer or contributor executed their own verifier or suite,
   exchanged pre-committed output digests, contributed runnable comparison
   fixtures, participated in threshold witnessing, or called VATE's checker from
   their own code.
2. **[Standards discussions and external draft citations](#standards-discussions-and-external-draft-citations)** —
   test vectors contributed by VATE to standards working-group threads and
   citations of pinned VATE reproduction records in external drafts.
3. **[VATE-operated cross-format receiving packages](#vate-operated-cross-format-receiving-packages)** —
   maintainer-operated packages (in `reference/`, `docs/interop/`, or pinned
   standalone download archives) that verify captured records, published
   packets, or pinned verifiers from adjacent systems under explicit local trust
   assumptions.
4. **[Static crosswalks and pinned vector slices](#static-crosswalks-and-pinned-vector-slices)** —
   field-and-responsibility comparisons and non-normative vector pins that carry
   no external execution output.

Each executed or pinned record applies only to its named revisions and input
digests—and corpus snapshot where `compare` was used—under the
[public claim boundary](../public-claim-boundary.md). None implies
certification, endorsement, production readiness, or general protocol
equivalence.

---

## Bilateral Comparisons, Contributor Runs, and Component Reuse

| Operational question | Counterpart / scope | Who ran what | Key observation and boundary | Record |
| --- | --- | --- | --- | --- |
| When three `$24.50` reports cite the same `$25` admission receipt (narrowed from `$120`), which report directly names the approved `$25` request? | **ReceiptOS Verify `#5`** (`v0.7.0`, Dec 2026) | Both maintainers pre-committed output ZIP SHA-256 digests on 8 shared JSON inputs before exchanging archives; VATE verified digests/JSON without running incoming JS, while ReceiptOS's package also used VATE code for auxiliary diagnostics. | VATE `matched` / `not_assessed` / `mismatch` aligned with `ReceiptOS-side reader` `MATCHING` / `ABSENT` / `CONFLICTING` (and experimental Verify v2 adapter `VERIFIED` / skipped / `CONTRADICTED`), separating whether the hash comparison ran from hash inequality; stock ReceiptOS CLI rejects raw VATE pairs (`SCHEMA_MISMATCH`). | [ReceiptOS `#5` linkage](receiptos-purchase-linkage.md) |
| After a lost response or interrupted worker, how do retry prevention and mandate-violation checks compare—and what do saved receipt retrieval histories detect? | **AMEP** (`openid/authzen#795` cases 1–3 & receipt handoff, Nov–Dec 2026) | AMEP's maintainer contributed pinned evaluations (`#138`, `#139`, `#142`) and added operation approvals (`AMEP #24`) plus held-approval rules and five vectors (`AMEP` spec 5.10, [`56759a2`](https://github.com/stafordtituss/amep/commit/56759a2)) after case-2 comparison; VATE added attempt-coverage and receipt-retrieval handoff replays (`#177`, `#182`). | Covers cases 1–3 (case 4 was not evaluated in those runs): where VATE keeps interrupted work `unresolved` and refuses a new ticket before rerun, AMEP evaluates what the evidence shows if a rerun proceeds (`violated`, `I8`, after a partial write; held `unresolved` when prior execution is unknown). Saved retrieval histories separate second-execution detection from conflicting signed receipts returned across handoff. | [AMEP comparisons](../../reference/amep/README.md), [attempt coverage](../../reference/runtime-handoff-delayed-ticket/attempt-coverage/README.md), [receipt handoff](../../reference/amep/receipt-handoff/README.md) |
| When an earlier worker's status is unknown, what provider and host evidence lets a verifier rule out residual write paths before handoff? | **ICAM** (`openid/authzen#795` case 3, Nov 2026) | Nika Novak built and executed two ICAM SQLite fixtures (`A` and `B`) and submitted `ICAM_VATE_REVIEW_01.zip`; VATE reran `A` in an isolated Ubuntu VM, replayed `B` from submitted records, and verified 5 Ed25519 signatures. | Under the inspected host configuration, identical primary rejection payloads led to `conditional_continuation` (`A`, all SQLite write paths fenced) vs. `hold_same_logical_effect` (`B` or withheld launch evidence); fresh PDP/PEP reservation and signed receipt registration remain separate integration work. | [ICAM handoff comparison](icam-handoff-comparison.md) |
| Do two independent readers written from the same revocation-boundary draft reach the same record verdict on published post-revocation captures? | **Probity AI (`agent-evidence-vectors` / `agent-evidence-verify`)** ([`Restoration Evidence -00` §5.5](https://www.ietf.org/archive/id/draft-gilda-audit-restoration-evidence-00.txt), Nov–Dec 2026) | Three VATE captures (`eaa47be4`) were published as `vate-rb-receiving-captures` in PyPI `agent-evidence-vectors`; Sankalp Gilda contributed [PR `#141`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/pull/141) to recheck the pinned set in CI against both VATE's reader and `agent-evidence-verify` across package releases. | All three cases (`no_commit`, `commit_observed`, `not_established`) reproduce VATE's retained report fields and types (excluding `reader_source` digest/length) and match `agent-evidence-verify`'s RB record verdict and reason; signature verification, issuer authority, evidence sufficiency, and permission to resume remain `not_assessed`. | [Restoration RB receiving](../../reference/restoration-rb-receiving/README.md) |
| How do VATE admission/receipt boundary cases translate into native acceptance and rejection predicates in an external evidence corpus? | **Probity AI AEE (`probityai/agent-evidence-vectors`)** (8 vectors, Aug 2026) | Contributed and merged by Sankalp Gilda into AEE conformance suite revision 26 ([`PR #4`](https://github.com/probityai/agent-evidence-vectors/pull/4)), followed by a case-1 control correction (`suiteRevision 27` at `297636c`) confirmed by VATE. | Five accepting and three rejecting AEE-native vectors run on AEE's own verification rails without vendoring AEE vectors into the VATE corpus. | [AEE boundary vectors](aee-native-boundary-review.md) |
| Can an external storage implementation reuse VATE's receipt-linkage checker directly after round-trip storage? | **Receipt Protocol** (store POC, Oct 2026) | External developer wired `store-poc` to VATE's checker (`R17`); VATE maintainer replayed unmodified scripts, reported a mutable-Buffer finding, and rechecked the upstream fix (upstream `hhh7666/receipt-protocol` is no longer publicly reachable on GitHub as of Dec 2026; VATE [issue `#2`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/issues/2#issuecomment-6097856240) retains the reported run). | Retrieved receipts preserved exact bytes and `matched` / `POST_EXEC_RUNTIME_MISMATCH` verdicts after the Buffer-copy fix. Reuses VATE's checker rather than implementing an independent VATE verifier. | [Receipt Protocol reuse](receipt-protocol-store-reuse.md) |
| How do external verifiers and submitted adapters compare against VATE's AL2 conformance corpus via `compare`? | **Pulse** (3 AP2 cases), **Vaara** (1 stale-status case), **Bolyra / x402** (1 audience case), **AlgoVoi** (3- & 8-case slices) (Jul–Sep 2026) | Candidate-executed native verifier + mapper (`Pulse`); maintainer- and candidate-supplied native runs replayed by VATE (`Vaara`, `Bolyra / x402`); submitted adapter slices on 72-case `v0.3.2` (`AlgoVoi`). | Pulse matched 2/3 cases and returned `deny` where VATE expects `attenuate` on amount overrun; Vaara and Bolyra matched on refusal decisions while failing `compare` on reason-code, named-check, or reference differences. Pinned to named snapshots only. | [External SUT run records](../conformance/external-sut-run-records.md), [SUT coverage](../conformance/external-sut-coverage.md) |
| How do caller grants differ from verifier admission receipts, and what does threshold witnessing attest in an external pilot? | **NENRIN & Horizon `#51` Witness** (Sep–Dec 2026) | NENRIN mapping review + two upstream `nenrin-verify@0.2.3` fixes, contributor-supplied retrospective S3 artifacts & CI PR (`#171`), and threshold-2 Ed25519 witness acknowledgements in Horizon `#51`. | Distinguishes NENRIN `grant_ref` from VATE `admission.digest`; witness acknowledgements attest receipt and publication of named items without attesting settlement or work quality; S3 NENRIN records are retrospective over the captured run. | [NENRIN verifier review](nenrin-mapping-verifier-review.md), [NENRIN S3 crosswalk](../../reference/nenrin-s3-crosswalk-example/README.md), [Horizon `#51` witness](horizon51-witness/README.md) |
| How does a per-request cap compare with a shared budget across two orders? | **Shared-Budget Examples** (Nov–Dec 2026) | External contributor PR (`#152`) extended with a local mock-checkout budget authority covering sequential and concurrent order arrivals (`#159`). | Distinguishes per-request `attenuate` from pre-dispatch shared-budget reservation without changing the core v0.3 receipt schema. | [Shared-budget examples](../../reference/shared-budget-examples/README.md) |
| Can external contributors reproduce VATE's response-loss reconciliation and loopback A2A evidence-review tasks? | **HandoffProbe** & **Mission** (Sep–Oct 2026) | Contributor-reported runs of VATE's fixed packages plus a HandoffProbe-native synthetic attempt-recovery fixture. | Reproduced the separation between A2A review-Task completion and original operation outcome; contributor package runs are distinct from `compare` SUT evaluations. | [A2A evidence package](../a2a/evidence-reproduction.md), [HandoffProbe reconciliation](handoffprobe-reconciliation-review.md), [HandoffProbe A2A](handoffprobe-a2a-reproduction.md), [Mission A2A](mission-a2a-reproduction.md) |

---

<a name="standards-working-group-vectors-and-external-citations"></a>

## Standards Discussions and External Draft Citations

- **OpenID AuthZEN `#795` recovery and retry vectors**:
  [AuthZEN receipt vectors](../../reference/authzen-receipt-vectors/README.md)
  package four local runtime-handoff cases (lost-response recovery, interrupted
  accepted work, confirmed nonexecution vs. live worker, and non-reopening under
  a new permit; 8 variants, 17 snapshots) contributed by VATE to
  [`openid/authzen#795`](https://github.com/openid/authzen/issues/795#issuecomment-6687673563).
- **IETF Individual Internet-Draft citation
  ([`draft-kondoju-evc-02` §12.6](https://datatracker.ietf.org/doc/html/draft-kondoju-evc-02#section-12.6))**:
  cites VATE's pinned
  [`Bolyra / x402` reproduction record](../conformance/run-records/bolyra-x402-2026-09-07/README.md)
  in its implementation-status section while preserving its one-partial-case,
  two-control scope
  ([summary](../conformance/external-sut-run-records.md#bolyra--x402-one-case-partial-external-sut-run)).

External verifier evaluations of the `#795` vectors ([AMEP](../../reference/amep/README.md),
[ICAM](icam-handoff-comparison.md)) and dual-reader CI checks for
[`draft-gilda-audit-restoration-evidence-00` §5.5](../../reference/restoration-rb-receiving/README.md)
appear in the [bilateral table above](#bilateral-comparisons-contributor-runs-and-component-reuse).

---

## VATE-Operated Cross-Format Receiving Packages

These maintainer-operated packages (in `reference/`, `docs/interop/`, or pinned
standalone download archives) evaluate captured outputs, published packets, or
pinned external verifiers to show what a receiver can check locally and what
still requires separate receiver-selected context:

- **Approval selection for refunds, A2A tasks, and payment reapproval**:
  - [DPS/SCITT refund recipient selection](dps-scitt-refund/README.md): identifies
    which of two published `€120` refund packets cites the approval selected in
    advance by the receiver.
  - [A2A Task purchase-receipt replay](../../reference/a2a-task-evidence-purchase/README.md):
    verifies purchase receipts cited by A2A Tasks alongside pinned
    `capsule-evidence` / `scitt-cose` artifacts.
  - [x402 MCP receiving example](../../reference/x402-mcp-receiving/README.md):
    retains x402 MCP outcomes when cancellation is unknown or payment reapproval
    is declined.
- **Settlement, datacenter benchmark, and S3 governance bundles**:
  - [MUSUBI set2 receiving sample](../../reference/musubi-set2-receiving-sample/README.md),
    [Horizon Shield `#51` replay](horizon51-set2-replay/README.md), and
    [audit/dataset receiving](horizon51-set2-audit-receiving/README.md): check
    request bindings, pinned settlement calculations, WAR 1.4.3 / 1.4.8 records,
    and saved-run recovery against published Horizon `#51` originals.
  - [Offline ADC evidence bundle verifier](../../reference/adc-verifier/CONTRACT.md):
    classifies fixed 21-case Agentic Datacenter (`verification-v1`) benchmark
    packs and weekly draws offline from submitted records (enrolled in
    [`agentic-datacenter#124`](https://github.com/agentic-datacenter/agentic-datacenter/pull/124),
    with VATE CI's attested `21/21` case-classification run checked and listed on
    ADC's verification track in
    [`agentic-datacenter#195`](https://github.com/agentic-datacenter/agentic-datacenter/pull/195);
    does not inspect a live plant).
- **Delegation revocation and persisted OAuth grants (`Hydra` + `OpenFGA`)**:
  - [OAuth permission-change trial](oauth-persisted-grant-trial.md) (10 real
    Hydra/OpenFGA persisted-grant cases and optional VATE linkage).
  - [OAuth first-hop delegation revocation trial](oauth-first-hop-revocation-trial.md)
    (14 Hydra/OpenFGA first-hop revocation and guard-control cases), its
    [post-v0.7.0 VATE receiving replay](oauth-first-hop-vate-example.md), and
    [OpenFGA 1.23.0 observations](openfga-1.23.0/README.md).
- **Seal verification, call association, and relay or advisory logs**:
  - [UIBC v0.3 receiving example](../../reference/uibc-v03-receiving-example/README.md):
    22 conditions separating evidence and Ed25519 seal verification from a
    receiver-selected key match (keeping the earlier
    [UIBC 0.2 example](../../reference/uibc-receiving-example/README.md) at its
    original pin).
  - [Vaara → VATE execution reproduction](vaara-execution-reproduction.md) and
    [Vaara 2.17.0 recipient example](vaara-recipient-example.md): separate native
    argument/signature checks from receiver-selected call association across
    repeated calls.
  - [Border relay CROSSING-002 CLI](../../reference/border-receiving-cli/README.md)
    and [ACS Log Reader](../../reference/acs-log-reader/README.md) (separating
    host enforcement from Guardian advisory answers).

---

## Static Crosswalks and Pinned Vector Slices

Crosswalks compare fields and responsibility splits without executing an external
implementation; mapping an artifact does not establish validity or equivalence:

- **Verifier and governance boundaries**:
  [EVC, ACS, and ACLE-MCP](adjacent-verifier-boundaries.md),
  [EP-AEC, EP-AEG, APS, and CAN](ep-aps-can-execution-admission-crosswalk.md),
  [Permission Protocol / APP](permission-protocol-crosswalk.md),
  [Agent Authorization Envelope (AAE)](aae-crosswalk.md),
  [OAP / APort](oap-aport-crosswalk.md), and
  [AgentROA](agentroa-mapping.md).
- **Commerce and receipt-claim projections**:
  [AP2 / UCP commerce crosswalk](ap2-ucp-commerce-crosswalk.md),
  [AP2 Human Not Present evidence](ap2-human-not-present-evidence.md),
  [Payment Evidence Frame (PEF)](payment-evidence-frame-crosswalk.md), and
  [RCL receipt-claim projection](rcl-receipt-claim-projection.md).
- **Pinned external vector slices**:
  [External evidence vector intake](external-evidence-vector-intake.md) and
  [pinned slices](external-evidence-vector-pins.md) (AlgoVoi PEF v1,
  `execution_ref` v1, and AP2 OMH v0, plus RCL).

---

## Recording New External Work

To keep external records current without blurring claim boundaries:

1. **Record completed exchanges only**: add an entry once source revisions,
   scope limits, and any exchanged input/output digests are fixed publicly. Do
   not list open inquiries or unconfirmed proposals.
2. **Keep `compare` corpus runs separate**: external SUT submissions evaluated
   with `scripts/vate_conformance.py compare` belong in
   [External SUT Run Records](../conformance/external-sut-run-records.md) (and
   [External SUT Coverage](../conformance/external-sut-coverage.md) when native
   predicate reachability is analyzed).
3. **Classify by execution provenance**: place bilateral runs, external suite
   merges, witness records, and checker reuse in the first section, and place
   VATE-operated receiving packages in the third section—stating who executed
   each step, what matched or diverged, and what remained unverified.
4. **Use this index as the cross-project catalog**: add one question-led entry
   here (and runnable setup notes in [docs/README.md](../README.md) when
   applicable) while keeping [ROADMAP.md](../../ROADMAP.md) focused on thematic
   summaries.

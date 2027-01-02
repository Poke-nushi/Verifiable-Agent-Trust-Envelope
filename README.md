# Verifiable Agent Trust Envelope

<a name="the-problem"></a>
VATE is a domain-neutral protocol draft for systems that decide whether an AI agent may change a resource.
Before updating a record, placing an order, writing storage, approving a work order, or allocating compute,
the receiving system (the consequence-owning relying party) checks the agent’s authority against its own
policy and issues a portable admission receipt with its decision: **`allow`**, **`attenuate`**, or **`deny`**.

With **`attenuate`**, the receiver records a narrower boundary—the original and effective request hashes,
the applied changes, and the effective constraints—and states whether execution may proceed under those
bounds or must stop until a fresh permit arrives. When an outcome report arrives later, a receiver can
check whether it links to the exact operation that was approved.

- [Try the 60-second demo](#try-it-in-60-seconds) to inspect `allow`, `attenuate`, and `deny` and verify the attenuated example below.
- [Integrate or check receipts](#repository-map) using the JSON Schemas, verifier core, and recipient assessment CLI/API.
- [Compare your verifier](#compare-an-implementation) against the published test corpora, [inspect external comparisons](#reviewer-entry-points), or report a differing case.

<picture>
  <source media="(max-width: 680px)" srcset="docs/figures/vate-overview-mobile.png">
  <img src="docs/figures/vate-overview.png" alt="Three areas of responsibility show Supplied basis (one concrete request and digest-addressed evidence references), Consequence-owning relying party (local VATE admission across integrity, authority, and policy emitting a portable admission receipt with allow, attenuate, or deny, where attenuate binds original and effective request hashes, narrowed bounds, and whether a fresh permit is required), and Implementation plus outcome (an implementation-owned handoff gate that stops on deny, failed checks, or a required fresh permit, a target operation attempt, and when available, linked outcome evidence matching receipt ID and digest, transaction, runtime, and effective request hash).">
</picture>

<a name="purchase-cap-example"></a>
<a name="how-a-store-narrows-a-purchase-limit"></a>

## One concrete case: attenuating a limit and checking a later result

In the [purchase-cap bundle](reference/request-binding/examples/purchase-cap/), an agent requests a
**$120.00 spending limit** on a **$24.50 order** (`original_request_hash`: `c1a39c78…027b`). The
[store’s policy](reference/request-binding/examples/purchase-cap/policy.json) caps single-order limits at
**$25.00** and denies orders above $25.00. Keeping the $24.50 item unchanged, the store emits an
`attenuate` receipt with `effective_request_hash` `702626db…d1e4` and `require_new_permit: false`
(under `vate-request-binding-v1`, a receiver recomputes both hashes from the operation bytes and recorded
change).

When a **$24.50** execution report arrives later, the amount alone fits under both $120.00 and $25.00.
Holding the admission receipt fixed,
[recipient checks](reference/recipient-assessment/README.md#read-the-result-alongside-the-receipts)
compare `execution.effective_request_hash` alongside the admission digest and execution context:

| Reported `effective_request_hash` | Verdict | Next check |
| --- | --- | --- |
| `702626db…d1e4` ($25.00 approval) | `matched` | Receipts agree on the narrowed request; confirm fulfillment from the store’s records. |
| `c1a39c78…027b` ($120.00 request) | `mismatch` | Preserve both receipts and investigate why the report cites the unapproved wider request. |
| Missing or unreadable | `not_assessed` | Obtain the complete original report; never fill a missing hash from the admission receipt. |

The [bundled check](reference/request-binding/README.md) reads the expected request, unsigned admission
receipt, and synthetic post-execution receipt from the same directory without sending an order; in an
integration, compare receipts against an independently saved request as shown in the
[receiver-selection cases](reference/request-binding/receiver-selection/README.md).

A separate [four-case `request-binding-v1` corpus](conformance/request-binding-v1/corpus.json) exercises
`allow`, `attenuate` (`require_new_permit: false` and `true`), and `deny` under the same byte-binding
contract, while the main [76-case AL2 corpus](conformance/al2-vate-v0.3/README.md) checks admission
(evidence digests, trust anchors, freshness, replay, tool allowlists, target resources, approval gates,
record updates, and storage writes)—including 14 post-execution linkage cases—without requiring
operation-preimage reconstruction.

## Try it in 60 seconds

Clone the repository and run the quickstart and byte-binding checks on macOS or Linux with Python 3.10 or later (standard library only):

```bash
git clone https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope.git
cd Verifiable-Agent-Trust-Envelope
python3 reference/quickstart-demo/run_demo.py
python3 reference/request-binding/example.py check \
  --bundle reference/request-binding/examples/purchase-cap \
  --expected-admission-request reference/request-binding/examples/purchase-cap/admission-request.json
```

`run_demo.py` prints three AL2 corpus fixtures (an allowed customer-record update, an attenuated limit,
and an evidence-digest denial). Its attenuated fixture prints:

```text
Decision      : ATTENUATE (narrowed, not rejected)
  requested   : USD 120.00
  effective   : USD 25.00 (PAYMENT_TOKEN_LIMIT)
```

`request-binding/example.py check` then verifies the purchase-cap bundle traced above—recomputing both
request hashes from the preimage files, reproducing receipt generation, and checking its matching synthetic
post-execution receipt—and prints the verification result as JSON.

To trace a non-commerce write end to end through a live local provider process,
[run the file-write execution demo](reference/execution-evidence-demo/README.md) and compare the bytes
the provider received and wrote against the approved request.

<a name="what-this-draft-adds"></a>

## What VATE records

1. The [admission request](schemas/admission-request.schema.json) names the actor, the principal it acts
   for, the runtime, the action, and its target. It carries a declared input hash and digest-addressed
   evidence references.
2. The verifier issues an [admission receipt](schemas/admission-receipt.schema.json) with its decision
   (`allow`, `attenuate`, or `deny`), policy basis, reason codes, and validity window.
   [Attenuation semantics](docs/attenuation-semantics.md) require `attenuate` receipts to bind the
   original and effective request hashes, the structured changes, the canonical effective constraints,
   and an explicit `require_new_permit` flag. When `require_new_permit` is `true`, the narrowed request
   cannot proceed on this receipt.
3. A [post-execution receipt](schemas/post-execution-receipt.schema.json) reports the outcome of an
   attempt. The receiver matches the admission receipt’s ID and digest, the transaction, the runtime,
   and the effective request hash under the profile’s
   [linkage conditions](docs/profiles/vate-al2-verifier-admission-profile-v0.3.md#post-execution-linkage-invariants).

<a name="what-this-draft-does-not-replace"></a>
<a name="close-adjacent-work"></a>

## How VATE fits alongside A2A, MCP, and OAuth

A2A can carry a task, MCP can carry a tool call, OAuth can authorize access, and AP2 or VCs can supply
payment or credential evidence. Each retains its own validation rules, and VATE never widens upstream
authority. VATE records the admission decision of the system responsible for the change and links that
decision to later outcome evidence. [Protocol mappings](docs/README.md#crosswalks-and-boundary-notes) ·
[External comparisons](docs/interop/README.md) · [Threat model](docs/threat-model.md)

<a name="choose-a-reference-path"></a>

## More examples

- **Authority revoked or rotated after approval**:
  [Recheck runtime-key revocation before accepting work](reference/post-admission-revocation-sample/README.md),
  keep earlier revocations enforced across the
  [ES256 to ML-DSA-65 status-signature migration](reference/post-admission-revocation-sample/README.md#run-the-status-signature-migration-scenarios),
  or [recover an agent with a replacement execution key](reference/runtime-key-recovery/README.md) while
  keeping the revoked key blocked.
- **Handoffs and lost responses**:
  [Keep unknown outcomes unknown across a runtime handoff](reference/runtime-handoff-sample/README.md),
  [stop a delayed request before the next runtime gets a ticket](reference/runtime-handoff-delayed-ticket/README.md),
  [check whether a queued job can move to another operator after expiry](reference/unused-expiry-handoff/README.md),
  or [reconcile a lost response against a mock merchant’s order](reference/mock-store/README.md).
- **Purchases across a signing-key migration**: [Review a signed workflow](reference/recipient-assessment/README.md#review-a-signed-workflow)
  where an ES256 admission lowers the spending limit to USD 25 and an ML-DSA-65
  receipt reports USD 24.50. Check who could sign each record and whether
  the reported effects include the expected change.
- **Late results and signer authority**:
  [Choose required receipts and issuer grants](reference/receiver-authority-selection/README.md)
  and reproduce earlier reports after a delivery or policy change.
  [Reassess saved records when a missing result arrives later](reference/recipient-inbox/README.md), and
  [check detached signatures and receiver-selected issuer authority separately](reference/recipient-signature-authority/README.md).

[All runnable examples](docs/README.md#runnable-examples) ·
[Browse samples by question](https://vate.rognalia.com/samples/)

## Compare an implementation

Choose the test cases for the question you want to answer.

- For admission decisions and receipt linkage, use the
  [AL2 corpus](conformance/al2-vate-v0.3/corpus.json) (76 cases at `v0.8.0`).
- To test the same purchase-binding contract across four `allow`, `attenuate`, and `deny` cases (with case
  IDs separate from the standalone bundle above), use the
  [four-case `request-binding-v1` corpus](conformance/request-binding-v1/corpus.json).
  Its [comparison procedure](reference/request-binding/README.md#use-the-ordinary-runner)
  checks the receipt against request bytes supplied by your implementation.

For signed transaction reviews, [compare a recipient workflow reader](reference/recipient-assessment/COMPARISON.md)
on 16 separate scenarios. Start with one decision per case. Add reasons or
report digests to locate differences in policy, linkage or replay.

For the AL2 comparison, evaluate your verifier on the cases listed in `corpus.json` (or start with the
three-case [external SUT template](examples/external-sut-template/README.md)) and save its decisions and
artifact references in the [SUT result format](schemas/sut-result.schema.json). From the repository root,
replace `my-results.json` with your result file:

```bash
reports=$(mktemp -d) &&
printf 'Report directory: %s\n' "$reports" &&
python3 scripts/vate_conformance.py compare \
  --corpus-root conformance/al2-vate-v0.3 \
  --sut-results my-results.json \
  --report "$reports/compare.json"
```

Check the exit status of `compare`. On a nonzero exit, check any messages
on standard error and look for a new report. Read its `fatal_errors` and
case failures. If scoring stopped, all counts are zero; zero failures in
an empty report do not mean the submission passed.
If the runner could not write the report, check the
[output guidance](docs/conformance/external-sut-quickstart.md#primary-compare-flow)
before retrying.

The report compares submitted results with one corpus snapshot. In the default mode
(`corpus-fixture-validation`), it checks submitted artifact references against committed fixture bytes.
An implementation that emits its own receipts can also supply those receipt bytes (`generated-receipts`,
selectable globally or per case) for additional digest, bounded-semantic, and linkage checks alongside
required input references; the runner does not authenticate authorship or provenance. Record the git tag
or commit and the corpus digest with the result.
[External verifier quickstart](docs/conformance/external-sut-quickstart.md) ·
[Comparison rules](docs/conformance/sut-adapter-contract.md)

<a name="review-questions"></a>

<a name="reviewer-entry-points"></a>
<a name="review-a-case"></a>

## External comparisons and case review

Pinned external records compare VATE's admission, handoff, and post-execution rules with other specifications and verifiers:

- **Runtime handoff (`openid/authzen#795` with AMEP and ICAM)**: Using the file-write recovery and retry vectors contributed to
  [`openid/authzen#795`](reference/authzen-receipt-vectors/README.md), pinned evaluations with
  [AMEP](reference/amep/README.md) and [ICAM](docs/interop/icam-handoff-comparison.md) compare confirmed
  nonexecution, prevented vs. hypothetical retries, and SQLite write-path fencing.
- **Revocation-boundary and evidence suites (`Probity AI` / `Restoration Evidence -00`)**: Three post-revocation file-write captures for
  [`draft-gilda-audit-restoration-evidence-00` §5.5](reference/restoration-rb-receiving/README.md), published as
  `vate-rb-receiving-captures` in [`agent-evidence-vectors`](https://pypi.org/project/agent-evidence-vectors/), run in CI
  against both VATE's reader and [`agent-evidence-verify`](https://pypi.org/project/agent-evidence-verify/)
  ([PR `#141`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/pull/141)), alongside eight VATE-prompted
  boundary vectors in the [AEE suite](docs/interop/aee-native-boundary-review.md).
- **Attenuated request linkage and corpus `compare` (`ReceiptOS Verify #5` and external SUT runs)**: In
  [ReceiptOS Verify `#5`](docs/interop/receiptos-purchase-linkage.md), pre-committed output archives separated three
  `$24.50` reports citing one narrowed `$25.00` receipt (`matched`, `not_assessed`, and `mismatch`); in bounded
  [AL2 `compare` runs](docs/conformance/external-sut-run-records.md), frozen native verifiers agreed on tested refusal
  decisions (while surfacing reason-code and check gaps) and, in Pulse's three-case run, showed where a binary `deny`
  differs from `attenuate`.

See [External Comparisons, Reuse, and Cross-Format Records](docs/interop/README.md) for the full catalog across file, SQLite, S3, datacenter, refund, OAuth, and purchase scenarios.

A single counterexample or a partial run is useful. The
[one-hour review](docs/conformance/external-sut-ask-1-hour.md) suggests three starting
cases. Share the case, the version you tested, and where the decisions differ in
[issue #2](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/issues/2). For
sensitive security reports, use the
[private reporting instructions](SECURITY.md#reporting).

## Status and scope

[`v0.8.0`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.8.0)
([release notes](docs/release-notes/v0.8.0.md)) is the current discussion-draft pre-release. Its
[AL2 verifier admission profile](docs/profiles/vate-al2-verifier-admission-profile-v0.3.md)
is `VATE-AL2-Verifier-Admission-v0.3`. Its machine-readable formats use the `2026-09`
artifact line. The [release verification record](docs/release-gate-v0.8.0.md) pins both
test corpora and their digests. Later work on `main` can be cited by commit.

The draft and reference software are for technical review and are not production-ready.
The conformance runner validates receipt semantics, digest-bound artifact references, and linkage offline.
Separate reference examples above check detached signatures under named local profiles and observe local
file or mock-store state, while production PKI/JOSE validation and live cross-network state confirmation
remain outside their scope. See
[known gaps](docs/known-gaps.md) and the [roadmap](ROADMAP.md) for open items and current work.

## Verification

The [reference runner](scripts/vate_conformance.py) has four commands. `index` builds a corpus manifest and
computes its digest. `run` checks the repository's committed fixtures. `compare` checks a submitted
implementation result against a named snapshot. `verify-bundle` checks the local digest chain connecting
the corpus, result, and reports.
[Run the checks and set up strict schema validation](docs/README.md#checks-and-setup).

<a name="read-this-in-5-minutes"></a>
<a name="further-reading"></a>
<a name="related-documents"></a>

## Repository map

- [VATE in five minutes](docs/v0.3-in-5-minutes.md), the [FAQ](FAQ.md), and the
  [project website](https://vate.rognalia.com/) introduce the protocol.
  [Watch the overview](https://vate.rognalia.com/#overview).
- The [AL2 profile](docs/profiles/vate-al2-verifier-admission-profile-v0.3.md),
  [receipt model](docs/receipt-model-v0.3.md),
  [attenuation semantics](docs/attenuation-semantics.md), [JSON Schemas](schemas/), and
  [evidence vocabulary](registries/evidence-vocabulary.v0.3.json) define the artifacts an
  implementer works with.
- The dependency-free [verifier core](reference/vate-verifier-core/README.md) provides domain-neutral
  receipt-pair linkage checks and reference admission (`VateVerifier.admit` defaults to the purchase-cap
  byte-binding profile; other operation domains supply their own validated adapter).
- Use the [Recipient Assessment API](reference/recipient-assessment/README.md)
  from Python or the command line to review signed workflows, stored receipt
  pairs or S3 observation bundles.
- The [documentation guide](docs/README.md) and
  [external comparisons index](docs/interop/README.md) catalog runnable examples, bilateral comparisons,
  protocol mappings, and release history.

## Technical report

[*VATE: Verifier-Side Admission and Evidence Linkage for AI Agent Actions*](https://doi.org/10.5281/zenodo.22685689),
by Takao Sato, describes the model and four external implementation case studies. Its
evaluation used the fixed `v0.4.0` snapshot.
[Download the PDF](https://zenodo.org/api/records/22685689/files/vate-technical-report.pdf/content)
· [Source and supplements](https://zenodo.org/records/22685689)

<a name="technical-report-1"></a>
<a name="software-snapshots"></a>

## How to cite

Cite the [`v0.8.0` GitHub tag](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.8.0)
for this discussion-draft pre-release and the [concept DOI](https://doi.org/10.5281/zenodo.19839768)
for the software series. The version DOI [`10.5281/zenodo.24330626`](https://doi.org/10.5281/zenodo.24330626)
identifies the archived `v0.7.0` release. For the model and its evaluation, cite the
[technical report](https://doi.org/10.5281/zenodo.22685689).
[Citation metadata](CITATION.cff) · [Release history](docs/README.md#releases-and-citation-history)

<a name="authoring-note"></a>

## Maintainer and support

Takao Sato ([Poke-nushi](https://github.com/Poke-nushi)) maintains VATE. AI tools assisted
with drafting, review, and reference implementation. The maintainer is responsible for the
published work.

[Support development on GitHub Sponsors](https://github.com/sponsors/Poke-nushi).

## License

The specification and reference code use the [Apache License 2.0](LICENSE). The technical
report's text and original tables use CC BY 4.0. Its build script and Supplement S1 use
Apache-2.0.

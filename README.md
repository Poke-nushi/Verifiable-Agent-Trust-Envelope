# Verifiable Agent Trust Envelope

<a name="the-problem"></a>
VATE is a protocol draft for systems that decide whether an AI agent may change a resource.
Before updating a customer record or placing an order, the system checks the agent’s
authority and applies its own policy. It issues a portable admission receipt identifying
the request, the evidence it used, and its reasons for allowing, narrowing or denying the action.

Another system can match the receipt to the request it expected. If a result arrives later,
the receiver can check whether it refers to the operation that was approved.

- [Try the 60-second demo](#try-it-in-60-seconds) to see all three decisions.
- [Compare your verifier](#compare-an-implementation) against the published test cases.
- [Report a different decision](#reviewer-entry-points) or share a partial result.

<a name="purchase-cap-example"></a>

## How a store narrows a purchase limit

An agent asks a store for a **$120 spending limit** on a **$24.50 purchase**. The
[store’s policy](reference/request-binding/examples/purchase-cap/policy.json) caps the
request at **$25**. The order amount stays $24.50. The store’s receipt records the change
and identifies both versions of the instructions by hash.

<picture>
  <source media="(max-width: 680px)" srcset="docs/figures/purchase-cap-mobile.png">
  <img src="docs/figures/purchase-cap.png" alt="For a $24.50 purchase, the store narrows the spending limit from $120 to $25. Each set of instructions matches its own hash in the VATE admission receipt. Applying the recorded change to the original instructions reproduces the approved version.">
</picture>

A receiver starts with the request it expected. It checks that the receipt refers to that
request, applies the recorded change to the original instructions, and compares the result
with the approved instructions. Changing the purchase amount as well as the spending limit
would fail this check.

[Run the purchase check](reference/request-binding/README.md) or
[inspect the request and receipt](reference/request-binding/examples/purchase-cap/).
The example reads the expected request and unsigned receipt from the same bundle. The
[receiver-selection cases](reference/request-binding/receiver-selection/README.md)
use a separately saved request. Both check which instructions match. No purchase is sent.
Trusting the issuer and confirming that the store filled an order each require separate evidence.

## Try it in 60 seconds

Clone the repository and run the demo with Python 3.10 or later.

```bash
git clone https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope.git
cd Verifiable-Agent-Trust-Envelope
python3 reference/quickstart-demo/run_demo.py
```

The demo reads three fixed receipts offline. It shows an allowed customer-record update, a
narrowed purchase limit, and a denial when an evidence digest does not match. The second
case prints these lines.

```text
Decision      : ATTENUATE (narrowed, not rejected)
  requested   : USD 120.00
  effective   : USD 25.00 (PAYMENT_TOKEN_LIMIT)
```

To follow an operation through execution,
[run the file-write example](reference/execution-evidence-demo/README.md). A separate
local provider writes the file. You can compare the bytes it received and the file it
created with the approved request.

<a name="what-this-draft-adds"></a>

## What VATE records

1. The [admission request](schemas/admission-request.schema.json) names the actor, the
   principal it acts for, the runtime, the action and its target. It carries a declared
   input hash and digest-addressed evidence references.
2. The verifier issues an [admission receipt](schemas/admission-receipt.schema.json) with
   its decision, policy, reasons and validity window. Narrowing (`attenuate`) records the
   original and effective request hashes, the changes and the effective constraints. If a
   fresh permit is required, the narrowed request cannot proceed on this receipt.
3. A [post-execution receipt](schemas/post-execution-receipt.schema.json) reports the
   outcome of an attempt. The receiver can match the admission receipt’s ID and digest,
   the transaction, the runtime and the effective request hash. The profile defines the
   [linkage conditions](docs/profiles/vate-al2-verifier-admission-profile-v0.3.md#post-execution-linkage-invariants).
   To establish a change at the target, the receiver also needs evidence from a source it
   trusts, such as the provider's order record.

<a name="what-this-draft-does-not-replace"></a>
<a name="close-adjacent-work"></a>
A2A can carry a task, MCP can carry a tool call, OAuth can authorize access, and AP2 can
supply payment evidence. Each retains its own validation rules. VATE records the decision
of the system responsible for the change. That system controls whether and what to
dispatch. [Protocol mappings](docs/README.md#crosswalks-and-boundary-notes) ·
[Threat model](docs/threat-model.md)

<a name="choose-a-reference-path"></a>

## More examples

- **Was the order recorded after the response was lost?**
  [Check the mock merchant's order](reference/mock-store/README.md).
- **Did a runtime key lose authority after approval?**
  [Recheck a revocation before the provider accepts work](reference/post-admission-revocation-sample/README.md).
- **Can a receiver still enforce revocations when status notices switch to post-quantum signatures?**
  In the [ES256 to ML-DSA-65 migration sample](reference/post-admission-revocation-sample/README.md#run-the-status-signature-migration-scenarios),
  the receiver continues to reject new requests from a runtime key it recorded as revoked before the switch.
- **What changes when a missing result arrives later?**
  [Reassess the saved records](reference/recipient-inbox/README.md).
- **Who signed this record, and did the receiver authorize that signer to issue it?**
  [Check the signature and issuer authority separately](reference/recipient-signature-authority/README.md).

[More runnable examples](docs/README.md#runnable-examples) ·
[Browse samples by question](https://vate.rognalia.com/samples/)

## Compare an implementation

Choose the test cases for the question you want to answer.

- For admission decisions and receipt linkage, use the
  [AL2 corpus](conformance/al2-vate-v0.3/corpus.json) (76 cases at `v0.7.0`).
- To check the original and approved purchase instructions shown above, use the
  [separate four-case corpus](conformance/request-binding-v1/corpus.json).
  Its [comparison procedure](reference/request-binding/README.md#use-the-ordinary-runner)
  checks the receipt against request bytes supplied by your implementation.

For the AL2 comparison, save your verifier’s decisions and artifact references in the
[SUT result format](schemas/sut-result.schema.json). From the repository root, replace
`my-results.json` with your result file. Use a fresh directory for each
attempt so you can tell which report belongs to this comparison.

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
case failures. If scoring stopped, all counts are zero. Zero failures in
an empty report do not mean the submission passed.
If the runner could not write the report, check the
[output guidance](docs/conformance/external-sut-quickstart.md#primary-compare-flow)
before retrying.

The report compares submitted results with one corpus snapshot. In the default mode it
checks the submitted references against fixture bytes. An implementation that produces its
own receipts can submit those bytes for additional checks. Record the tag or commit and
the corpus digest with the result.
[External verifier quickstart](docs/conformance/external-sut-quickstart.md) ·
[Comparison rules](docs/conformance/sut-adapter-contract.md)

<a name="review-questions"></a>

<a name="reviewer-entry-points"></a>

## Review a case

In
[Pulse's three-case comparison](docs/conformance/external-sut-run-records.md#pulse-three-case-bounded-external-sut-run),
two decisions matched. On the amount-overrun case, VATE expected a narrower authorization.
Pulse denied the request. The record includes the fixed versions, the mapping and the
original results for all three cases.

A single counterexample or a partial run is useful. The
[one-hour review](docs/conformance/external-sut-ask-1-hour.md) suggests three starting
cases. Share the case, the version you tested and where the decisions differ in
[issue #2](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/issues/2). For
sensitive security reports, use the
[private reporting instructions](SECURITY.md#reporting).

## Status and scope

[`v0.7.0`](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.7.0)
is the published discussion-draft pre-release. Its
[AL2 verifier admission profile](docs/profiles/vate-al2-verifier-admission-profile-v0.3.md)
is `VATE-AL2-Verifier-Admission-v0.3`. Its machine-readable formats use the `2026-09`
artifact line. The [release verification record](docs/release-gate-v0.7.0.md) pins both
test corpora and their digests. Later work on `main` can be cited by commit.

The draft and reference software are for technical review and are not production-ready.
See [known gaps](docs/known-gaps.md) for open questions about proof verification and
deployment, and the [roadmap](ROADMAP.md) for current work.

## Verification

The [reference runner](scripts/vate_conformance.py) has three commands. `run` checks the
repository's committed fixtures. `compare` checks a submitted implementation result
against a named snapshot. `verify-bundle` checks the local digest chain connecting the
corpus, result and reports.
[Run the checks and set up strict schema validation](docs/README.md#checks-and-setup).

<a name="read-this-in-5-minutes"></a>
<a name="further-reading"></a>
<a name="related-documents"></a>

## Repository map

- [VATE in five minutes](docs/v0.3-in-5-minutes.md) and the
  [project website](https://vate.rognalia.com/) introduce the protocol.
  [Watch the overview](https://vate.rognalia.com/#overview).
- The [AL2 profile](docs/profiles/vate-al2-verifier-admission-profile-v0.3.md),
  [receipt model](docs/receipt-model-v0.3.md), [JSON Schemas](schemas/) and
  [evidence vocabulary](registries/evidence-vocabulary.v0.3.json) define the artifacts an
  implementer works with.
- Use the [Recipient Assessment API](reference/recipient-assessment/README.md)
  from Python or the command line to check whether a post-execution receipt
  links to a given admission receipt.
- The [documentation guide](docs/README.md) indexes examples, external run records,
  protocol mappings and release history.

## Technical report

[*VATE: Verifier-Side Admission and Evidence Linkage for AI Agent Actions*](https://doi.org/10.5281/zenodo.22685689),
by Takao Sato, describes the model and four external implementation case studies. Its
evaluation used the fixed `v0.4.0` snapshot.
[Download the PDF](https://zenodo.org/api/records/22685689/files/vate-technical-report.pdf/content)
· [Source and supplements](https://zenodo.org/records/22685689)

<a name="technical-report-1"></a>
<a name="software-snapshots"></a>

## How to cite

Cite the [technical report](https://doi.org/10.5281/zenodo.22685689) for the model and its
evaluation, the [version DOI](https://doi.org/10.5281/zenodo.24330626) for the exact
`v0.7.0` software, or the [concept DOI](https://doi.org/10.5281/zenodo.19839768) for the
software series. [Citation metadata](CITATION.cff) ·
[Earlier releases](docs/README.md#releases-and-citation-history)

<a name="authoring-note"></a>

## Maintainer and support

Takao Sato ([Poke-nushi](https://github.com/Poke-nushi)) maintains VATE. AI tools assisted
with drafting, review and reference implementation. The maintainer is responsible for the
published work.

[Support development on GitHub Sponsors](https://github.com/sponsors/Poke-nushi).

## License

The specification and reference code use the [Apache License 2.0](LICENSE). The technical
report's text and original tables use CC BY 4.0. Its build script and Supplement S1 use
Apache-2.0.

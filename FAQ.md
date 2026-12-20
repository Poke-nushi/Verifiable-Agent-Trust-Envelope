# Verifiable Agent Trust Envelope FAQ

## What Is This Draft In One Sentence?

Verifiable Agent Trust Envelope (VATE) is a domain-neutral protocol draft in which the system responsible for a target resource checks an AI agent's authority before a risky change, emits a portable `allow`, `attenuate`, or `deny` admission receipt, and links that decision to later outcome evidence.

## What Public Claims Are Safe?

See the [public claim boundary](docs/public-claim-boundary.md) before describing conformance runs, adapter comparisons, or repository artifacts in public reports or issues.

The short summary is:

- VATE is a discussion-draft verifier-side admission and receipt profile.
- It records `allow`, `attenuate`, or `deny` decisions for risky AI-agent actions and checks post-execution receipt linkage.
- It composes with A2A, MCP, OAuth/OpenID, AP2, VCs, workload identity, and status inputs as digest-addressed evidence sources.
- It is not production-ready, not a certification program, not an endorsement, and not an official A2A extension.
- It is not an A2A core proposal or a universal trust layer.

## What Exact Moment Is This Repo About?

The focal boundary has two connected steps:

1. **Before execution**: an external agent asks a consequence-owning relying party to change a resource (such as updating a record, placing an order, writing storage, approving a work order, or allocating compute). The relying party checks integrity, current authority, and local policy against digest-addressed evidence references and emits a portable [admission receipt](docs/receipt-model-v0.3.md) with `allow`, `attenuate`, or `deny` before handoff.
2. **When outcome evidence arrives**: a receiver checks a [post-execution receipt](docs/receipt-model-v0.3.md) against the admission receipt ID and digest, transaction, runtime, and admitted `effective_request_hash`—and, when a byte-binding contract such as the [purchase-cap bundle](reference/request-binding/examples/purchase-cap/) (`vate-request-binding-v1`) applies, also recomputes the original and effective operation hashes from the canonical operation bytes and, for `attenuate`, verifies that applying the recorded change reproduces the effective operation.

The earlier [v0.1 core draft](docs/verifiable-agent-trust-envelope-spec-v0.1.md) summarized evaluation as `status -> identity -> runtime -> permit -> policy`; the active [AL2 v0.3 profile](docs/profiles/vate-al2-verifier-admission-profile-v0.3.md) retains that mental model while replacing the fixed linear order with dependency-aware stages, machine-readable admission receipts, and post-execution linkage invariants.

## Why Isn't A Valid Token Enough?

Because a valid token does not necessarily answer every question that matters for a higher-risk state change at the receiving system.

The relying party may still need to verify and record:

- which actor is acting and on whose behalf (`principal`)
- whether the executing runtime proof is fresh and bound to the request
- whether authority is scoped to this action and target right now
- whether recent status has revoked or narrowed that authority after token issuance
- whether the action can proceed only under narrower bounds (`attenuate`), or must stop until fresh approval arrives (`require_new_permit: true`)
- which exact effective request hash a later outcome report must match

For low-risk reads or simple calls, an existing token may be sufficient. VATE addresses changes where the consequence-owning receiver needs an explicit admission record and later outcome linkage.

## Is This Draft Trying To Replace A2A, MCP, OAuth, Or Verifiable Credentials?

No.

- `A2A` handles task discovery, messaging, and delegation flow between agents.
- `MCP` handles tool and resource invocation surfaces.
- `OAuth / OpenID` handle delegated authorization, federation, and event signaling.
- `AP2 / VCs / workload identity` supply payment mandates, portable credentials, and runtime trust anchors.
- `VATE` records what the consequence-owning receiver evaluated across those inputs (`allow`, `attenuate`, or `deny`) and links that decision to post-execution outcome evidence.

Each adjacent protocol retains its own validation rules, and VATE never widens upstream authority. See [Protocol mappings](docs/README.md#crosswalks-and-boundary-notes) and [External comparisons, reuse, and cross-format records](docs/interop/README.md).

## Why Not Just Use MCP Plus OAuth Or OpenID?

Because those layers handle invocation, delegated access, and federation rather than a portable verifier-side admission receipt and post-execution linkage record.

- `MCP` carries the tool or resource call.
- `OAuth / OpenID` carry authorization grants, identity claims, and revocation or shared-signals events.
- `VATE` records the receiver's concrete decision on one operation—including structured narrowing (`attenuate`) and whether handoff may proceed—and binds later execution reports to the admitted effective request hash.

## Isn't This Just Another Passport Protocol?

Close adjacent work exists across agent identity, delegation tokens, and execution receipts, and reviewers should compare boundaries directly.

- VATE does not claim to be the first work on agent identity or authorization.
- Its focus is the receiver-side decision and linkage boundary across digest-addressed evidence inputs, structured attenuation, handoff gating, and post-execution outcome comparison.
- Boundary notes and runnable cross-format comparisons are indexed in [external comparisons, reuse, and cross-format records](docs/interop/README.md), [protocol mappings](docs/README.md#crosswalks-and-boundary-notes), and [close adjacent work (2026-04)](docs/close-adjacent-work-2026-04.md).

<a name="why-this-draft-if-salesforce-already-has-headless-360-agent-fabric-or-trusted-agent-identity"></a>

## How Does VATE Differ From Agent Platforms, Gateways, Or Control Planes?

Agent platforms, API/MCP gateways, orchestration fabrics, and enterprise identity propagators govern how agents are hosted, routed, and authenticated inside or across platforms. VATE defines portable admission and outcome-linkage artifacts that can travel across different platforms, runtimes, and receivers without requiring one shared control plane.

This repository is **not** trying to become:

- an agent hosting platform
- an orchestration control plane
- an MCP or A2A connector suite
- a commercial gateway product

Gateways, platforms, and target services can consume upstream tokens or credentials, emit VATE admission receipts at their consequence boundary, or verify VATE receipt pairs later.

## Is This Draft Still Too Broad?

The active implementation and conformance scope is narrow:

- the target is `AL2` verifier-side admission and post-execution linkage for external state-changing actions
- the [AL2 v0.3 profile](docs/profiles/vate-al2-verifier-admission-profile-v0.3.md) defines the admission request, the `allow` / `attenuate` / `deny` receipt rules, handoff gating, and post-execution linkage invariants
- domain-specific byte reconstruction (such as `vate-request-binding-v1` for purchase caps), transport adapters (such as metadata-only [A2A references](docs/a2a/README.md)), and cryptographic signature/authority wrappers remain modular profiles or reference packages rather than mandatory core dependencies

If a concept does not serve that verifier-side decision and linkage boundary, it belongs outside the core profile.

## What Is In The Core Today?

Active technical work centers on `VATE-AL2-Verifier-Admission-v0.3` (`2026-09` artifact line):

- JSON Schemas in [`schemas/`](schemas/) for `admission-request`, `admission-receipt`, `post-execution-receipt`, digest-addressed `evidence-reference` and `artifact-reference`, `policy-snapshot`, status objects, A2A metadata references, and conformance report bundles
- normative profile notes for [AL2 admission](docs/profiles/vate-al2-verifier-admission-profile-v0.3.md), [Receipt Model v0.3](docs/receipt-model-v0.3.md), [Attenuation Semantics](docs/attenuation-semantics.md), [Reason Codes](docs/reason-codes.md), and the [evidence vocabulary](registries/evidence-vocabulary.v0.3.json)
- the [76-case AL2 conformance corpus](conformance/al2-vate-v0.3/corpus.json), the separate [four-case `request-binding-v1` corpus](conformance/request-binding-v1/corpus.json), and the standard-library [reference conformance runner](scripts/vate_conformance.py) (`index`, `run`, `compare`, `verify-bundle`)
- the dependency-free [verifier core](reference/vate-verifier-core/README.md) and the [Recipient Assessment API](reference/recipient-assessment/README.md)

The earlier [v0.1 core discussion draft](docs/verifiable-agent-trust-envelope-spec-v0.1.md) (`APC` passport credential, `ARP` runtime proof, `AMP` mission permit, `AER` agent evidence receipt—named execution receipt in `v0.1.0`—and `ASN` status signaling) and its educational demos remain preserved in the repository for architectural continuity.

## What Is Still Future Work?

The current repository does not freeze:

- production PKI, JOSE/JCS, or hardware-backed cryptographic verification in the reference runner
- selective-disclosure or VC-native presentation profiles
- a global capability-claim or attenuation-primitive registry
- formal `AID` identifier abstraction or physical-system (`ABS`) profiles
- full cross-organization conformance coverage across independently maintained verifiers

Local reference packages already exercise [detached signatures and receiver-selected issuer authority](reference/recipient-signature-authority/README.md), [`ES256` to post-quantum `ML-DSA-65` status-signature migration](reference/post-admission-revocation-sample/README.md#run-the-status-signature-migration-scenarios), [execution-key recovery](reference/runtime-key-recovery/README.md), [cross-runtime handoffs](reference/runtime-handoff-sample/README.md), and [missing required records](reference/required-records/README.md). See [known gaps](docs/known-gaps.md) and the [public roadmap](ROADMAP.md#next-technical-work).

<a name="what-does-attenuated-mean"></a>

## What Does `attenuate` (And `attenuated` Status) Mean?

In an [AL2 v0.3 admission receipt](docs/attenuation-semantics.md), **`attenuate`** is the verifier's decision to admit a request only under narrower bounds rather than issuing a flat approval or flat rejection. Every `attenuate` receipt binds:

- `original_request_hash` and `effective_request_hash`
- structured `changes` (recording `op`, `path`, and machine-readable `reason_code`, plus `from` / `to` values or withheld-reason visibility where applicable)
- canonical `effective_constraints` (such as lowered spending caps, narrower `tool_allowlist`, restricted `target_resource`, shortened `expires_at`, or approval constraints)
- an explicit `require_new_permit` boolean: when `false`, only the narrowed effective request may enter the implementation's handoff gate; when `true`, the receipt records the narrowed terms and stops handoff until fresh authorization arrives

When a `post_execution_receipt` arrives later, recipient checks compare `execution.effective_request_hash` against `attenuation.effective_request_hash`. For example, if a `$120.00` purchase cap is attenuated to `$25.00` and a `$24.50` execution report arrives, the amount fits numerically under both limits, so hash linkage is what distinguishes an outcome bound to the `$25.00` approval (`matched`) from one citing the unapproved `$120.00` request (`mismatch`) or missing the link (`not_assessed`).

Separately, in upstream [status notices](docs/status-network-model.md), **`attenuated`** status indicates that an issued credential or permit has not been fully revoked by its status authority, but remains usable only under a restricted `effect` (such as lower limits, fewer tools, reduced redelegation depth, or stricter approval rules).

## How Should Pairwise Identifiers Work?

VATE prefers pairwise subject and principal identifiers where practical so that verifiers do not force one globally correlatable alias across unrelated relying parties.

The current schemas model decoded JSON payloads rather than a final selective-disclosure envelope. An illustrative pairwise presentation shape is:

```json
{
  "presentation": {
    "subject_alias": "agent:pairwise:verifier-x:4f9c",
    "principal_alias": "user:pairwise:verifier-x:ab12",
    "aud": "https://verifier.example/mcp"
  }
}
```

When cross-verifier unlinkability is required, presentations omit shared upstream identifiers (or bind them only through verifier-scoped or selective-disclosure proofs).

## Are Receipts Always Signed By The Runtime?

No.

In the v0.3 two-phase receipt model:

- **`admission_receipt`** is issued before execution by the consequence-owning verifier (`verifier.id` identifies the verifier).
- **`post_execution_receipt`** reports an execution attempt, cancellation, or failure afterward (`issuer.id` and `issuer.role` identify the reporting party; depending on the deployment, the report may come from an executing runtime/agent, a target service or merchant acting in a `verifier` role, or an observer—recorded under the `agent` role in the mock-store trial).

In the preserved v0.1 `AER` model (`reference/minimal-al2-demo/`), `issuer_role` likewise distinguishes `runtime`, `verifier`, and `broker`. Default receipt-linkage checks in the reference runner and [Execution Evidence Demo](reference/execution-evidence-demo/README.md) operate on unsigned JSON records and do not authenticate who signed a receipt; detached cryptographic signatures and receiver-selected reporting authority are checked as separate layers in [Recipient Signature and Issuer Authority](reference/recipient-signature-authority/README.md) and [Mock Store order reporting](reference/mock-store/README.md#who-reported-the-order).

## Where Can I Inspect Execution Evidence?

Choose the runnable package that matches the boundary you want to inspect:

- [Execution Evidence Demo](reference/execution-evidence-demo/README.md): trace a local file write across admission, provider input bytes, output files, and receipts, including response loss and read-only reconciliation.
- [Mock Store](reference/mock-store/README.md): reconcile a lost checkout response, partial capture notices, and signed merchant vs. observer reports against a local store's order state.
- [Vaara → VATE reproduction package](docs/interop/vaara-execution-reproduction.md): replay saved disclosures or run a local capture through a pinned stdio proxy and credential gateway under explicit same-operator bounds.
- [Receipt Linkage Example](reference/receipt-linkage-example/README.md), [S3 Observation Example](reference/s3-observation-example/README.md), and [Recipient Assessment API](reference/recipient-assessment/README.md): evaluate stored receipt pairs (`matched`, `mismatch`, `not_assessed`) or SeaweedFS object-version captures from Python or a JSON CLI.
- [Post-Admission Runtime-Key Revocation](reference/post-admission-revocation-sample/README.md), [Runtime-Key Recovery](reference/runtime-key-recovery/README.md), [Runtime Handoff Sample](reference/runtime-handoff-sample/README.md), and [Recipient Inbox](reference/recipient-inbox/README.md): trace key revocation after approval (including `ES256` to `ML-DSA-65` status migration), replacement execution keys, cross-runtime handoffs, and late-arriving results.

These packages evaluate supplied records under stated local trust assumptions; they do not authenticate real-world issuers by themselves or authorize retries.

<a name="is-the-reference-demo-production-ready"></a>

## Is The Reference Software Production-Ready?

No.

The reference conformance runner, verifier core, and runnable examples are discussion-draft review and interoperability aids. The conformance runner validates comparison-relevant artifact structure, digest-bound references, bounded admission and attenuation rules, and receipt linkage offline (with full JSON Schema Draft 2020-12 validation in [scripts/check_repo_strict.py](scripts/check_repo_strict.py)), while dedicated local examples also observe live local file writes, SeaweedFS object versions, or mock-store order state under explicit local trust assumptions. Production PKI/JOSE validation, hardened key custody, live cross-network cancellation, and federation trust discovery remain outside their scope. See [known gaps](docs/known-gaps.md).

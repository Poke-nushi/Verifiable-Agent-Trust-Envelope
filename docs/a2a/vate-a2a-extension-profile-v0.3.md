# VATE A2A Extension Profile v0.3

## Status

This independent community draft defines an optional **Profile** for
A2A v1.0. It carries digest-bound references to a VATE admission
request, the verifier's decision and a later execution report. The
extension URI and the VATE AL2 profile use version v0.3.

[Try the saved admission example](README.md#try-the-same-report-with-two-clients)
to see how a client checks a report against its own earlier choice.

## Problem

An agent asks to perform an action that changes an external system.
A verifier may allow the request, narrow its scope or deny it. A relying
party needs to know which decision applied to the action an agent later
reports. A2A can carry the references needed to check that relationship.

Discovery metadata, credentials, signed Agent Cards, authorization
evidence and payment mandates can inform the verifier's decision.
The receiving application chooses what evidence and issuers to trust.

## Non-Goals

Payment processing, verifier policy, identity registries, trust scores,
receipt storage and production signature verification remain outside
this profile.

## Extension Class

Under the A2A [extension categories](https://a2a-protocol.org/latest/topics/extensions/#scope-of-extensions),
the Agent Card advertises support and the profile defines how to
interpret metadata in requests and responses. A Data-only extension
would end at the Card. All three VATE phases use existing A2A methods
and Task states.

## Extension URI

Use this exact URI for v0.3.

```text
https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/a2a/admission/v0.3
```

This is a repository-scoped draft namespace.
A persistent namespace such as `w3id.org` can be considered only after namespace
control, redirect behavior, external review, and implementation-report evidence
exist. See [Namespace Migration](../namespace-migration.md).

## Agent Card Declaration

An A2A Agent Card can advertise optional VATE support with this entry
in `capabilities.extensions`.

```json
{
  "uri": "https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/a2a/admission/v0.3",
  "description": "Carries digest-bound VATE admission and receipt references in A2A metadata.",
  "required": false,
  "params": {
    "profiles": [
      "VATE-AL2-Verifier-Admission-v0.3"
    ],
    "accepted_reference_modes": [
      "reference_plus_digest"
    ],
    "supported_phases": [
      "admission_requested",
      "admission_issued",
      "post_execution_receipt_issued"
    ]
  }
}
```

See the [complete Card](../../examples/a2a/agent-card-v1-vate-extension.example.json)
and the [Card for the two HTTP calls](../../reference/a2a-admission-replay/fixtures/exchange/card.json).
A declaration advertises support. It gives no authority to perform a write.

## Activation

For A2A v1.0 over HTTP, the client selects a supported interface and
requests the exact extension URI on each call where it needs the
profile. For example, the client sends these headers on both
`SendMessage` and `GetTask`.

```http
A2A-Version: 1.0
A2A-Extensions: https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/a2a/admission/v0.3
```

The agent can ignore an unsupported optional extension. The A2A
[activation guide](https://a2a-protocol.org/latest/topics/extensions/#extension-activation)
recommends listing activated extensions in the response header.
Omission of that header alone does not invalidate a Message in the
example below. Check the Message itself. If the agent explicitly
excludes this URI, the version differs or the required references are
unavailable, a client cannot rely on this exchange for a VATE decision.
Do not switch to another URI implicitly. The application decides whether
it can continue ordinary A2A processing without VATE.

## Metadata Placement

For a Message using this profile, include the extension URI in
`extensions` and put the [metadata object](../../schemas/a2a-vate-metadata.schema.json)
under that same URI in `metadata`.

```text
metadata["https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/a2a/admission/v0.3"]
```

Keep full receipts, evidence and policy outside the metadata. A relay
can carry the references without selecting an admission or evaluating
the policy. A receiver making a decision must agree with its peer on
the location of the references and the digest basis.

The [recorded HTTP+JSON exchange](receiving-a-saved-admission.md#two-exchanges-for-one-business-task)
uses `message` in the request, `task.status.message` in the working
response and `status.message` in the retrieved Task. Its single-attempt
ordering and client storage rules apply to that example. They add no
fields or required parameters to v0.3.

## Metadata Object

Use the [v0.3 schema](../../schemas/a2a-vate-metadata.schema.json).
Every object contains `profile`, `phase`, `transaction_id`,
`assurance_level`, `issuer`, `issued_at` and the
[phase-specific references](#receipt-phases). The profile is
`VATE-AL2-Verifier-Admission-v0.3` at assurance level `AL2`.

Optional fields include `decision` for admission results, `expires_at`,
`policy_snapshot`, `evidence_refs`, `extensions` and `annotations`.

## Artifact Reference Rules

An artifact reference contains `type`, `uri`, `media_type` and a
`digest` with `alg` and `value`. The schema checks that the URI
has an absolute URI shape. The verifier still applies its retrieval
policy and checks the media type, size, digest and trust requirements.

For the v0.3 AL2 corpus, digest-bound references use SHA-256 with lowercase
hexadecimal values. A pure pointer without a digest may be useful as advisory
discovery metadata, but it is not enough for AL2 conformance-facing evidence.

The digest covers the referenced artifact bytes or the profile-defined
canonical JSON bytes. Agree on the basis before verification. The URI alone
does not identify which to use. See the [per-field rules for the saved
admission example](receiving-a-saved-admission.md#which-bytes-to-compare).
An unknown basis cannot establish a match.

The v0.3 A2A metadata schema keeps the core object closed. Future or
deployment-specific data belongs under explicit `extensions` or `annotations`
fields, not beside normative fields. Unknown extension data must not grant
authority unless a profile registers and validates it.

## Receipt Phases

- `admission_requested` references the admission request. The client
  asks for a verifier decision.
- `admission_issued` references the admission receipt. The Message may
  repeat the decision (`allow`, `attenuate` or `deny`) and may reference
  a policy snapshot.
- `post_execution_receipt_issued` references both the admission receipt
  and the post-execution receipt. A client can then check which admission
  the agent cites.

## Attenuation Example

A verifier narrows a purchase limit from USD 120 to USD 25. The
admission receipt records the change and binds the original and
effective operations. The Message carries a reference to that receipt.

To assess a reported USD 30 purchase, first check that the report
belongs to the admission the client accepted. If it does, USD 30
exceeds the new limit. If the report belongs to another admission,
it cannot establish an excess against this one. The [receiving rules](receiving-a-saved-admission.md)
give the checks for this example.

When the decision basis is sensitive, keep the protected material
outside A2A metadata and use an opaque or withheld reason where the
receipt profile permits it.

## Failure Mapping

A missing required extension is an A2A capability failure. A verifier
can reject malformed metadata with a validation error or
`SCHEMA_INVALID`, deny a digest mismatch with `DIGEST_MISMATCH` and
`FAIL_CLOSED`, or reject stale status evidence under its freshness rules.

These outcomes add no Task states. An audit of a past report may stop
with insufficient evidence while the A2A Task remains completed.

## Security Requirements

The verifier must fail closed or deny when it cannot validate a reference
needed for the decision. Check the metadata schema, digest, media type,
issuer and trust anchors. Enforce status, freshness and replay windows.
Verify the audience, action, resource, transaction and runtime bindings,
any narrowed constraints and the link to the execution report.

Dereferencing artifacts must be safe for the verifier environment. A URL in A2A
metadata is untrusted input until scheme, host, media type, digest, size, and
policy constraints have been applied.
The [reference adapter demo](../../reference/a2a-metadata-adapter-demo/README.md) validates
the VATE metadata object and digest descriptor shape before resolving the
referenced `local:` admission request.

If a deployment uses JOSE/JCS proof packaging, treat that as future production
proof work, not as a claim made by this v0.3 metadata profile. For the
non-normative production-proof review boundary carried forward for v0.3, see
[VATE JOSE/JCS Proof Profile v0.2](../profiles/vate-proof-profile-jose-jcs-v0.2.md)
and [VATE JOSE Proof Profile Notes 2026-09](../profiles/vate-jose-proof-profile-notes-2026-09.md).
No normative v0.3 production JOSE/JCS proof profile exists yet. The current AL2
corpus still uses dependency-free byte-level proof fixtures only.

## Open Review Questions

- Should a future profile describe digest-bound attenuation proposal artifacts
  for interactive attenuation review, or keep all narrowing represented only as
  final admission receipt semantics?
- If interactive attenuation is supported, should acceptance be represented as a
  follow-up A2A interaction with the same context and a new
  `admission_requested` reference, rather than as new VATE metadata phases or
  inline proposal bodies?
- Which conformance cases would be needed to fail closed when a proposal is
  ignored, expired, or accepted with an `effective_request_hash` that does not
  match the admitted effective request?

## Examples

For one continuous exchange with its original files, use the
[saved admission example](../../reference/a2a-admission-replay/README.md).

The following are individual illustrations. In particular, the request
uses example values and cannot supply the original request for a replay.

- [Agent Card](../../examples/a2a/agent-card-v1-vate-extension.example.json),
  [request](../../examples/a2a/metadata-admission-requested.json) and
  [request with signed Card evidence](../../examples/a2a/metadata-admission-requested-with-signed-agent-card.json).
- [Admission metadata](../../examples/a2a/metadata-admission-issued.json)
  and [report metadata](../../examples/a2a/metadata-post-execution-issued.json)
  both identify the [narrowed admission](../../examples/receipts/admission-attenuate-max-amount.example.json).
- [Allow](../../examples/receipts/admission-allow.example.json),
  [denial for a digest mismatch](../../examples/receipts/admission-deny-digest-mismatch.example.json)
  and [post-execution success](../../examples/receipts/post-execution-success.example.json)
  illustrate individual receipts.

## Placement questions

- Which Message locations can a client retain when a Task changes
  state between calls?
- Can a client distinguish a replay of the same issuance from a
  second admission for the same Task?
- Which additional digest rules, if any, would a receiver need to
  reproduce the checks across implementations?

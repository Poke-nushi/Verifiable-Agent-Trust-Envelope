# VATE admission and receipt references for A2A

A client orders a USD 24.50 item. A verifier lowers the spending limit
from USD 120 to USD 25. The client saves the admission it accepts.
When the agent reports the purchase, **does the report refer to that
same admission?**

The optional [VATE v0.3 profile](vate-a2a-extension-profile-v0.3.md)
carries references to the request, admission and execution report in
A2A v1.0 metadata. The client can keep the originals outside the Task
and check the report when it arrives.

## Try the same report with two clients

Admissions **R** and **R′** have the same ID, request and limit. R′
expires one second earlier. Both cover the execution time. The client
compares the digest in the report with a digest of the **whole
admission** it saved, so that one change matters.

| Case | Client saved | Report cited | USD 24.50 check |
| --- | --- | --- | --- |
| S1 | R | R | Within limit |
| S2 | R | R′ | Not assessed |
| S3 | R′ | R′ | Within limit |

S2 and S3 receive the **same completed Task and report bytes**. Only S3
saved the admission those records identify. A client that checked just
the receipt ID or the amount would miss the difference.

From the repository root, with the [Python environment](../../reference/a2a-admission-replay/README.md#run-the-example)
ready, replay these three cases offline.

```sh
.venv/bin/python -IB reference/a2a-admission-replay/check.py --example
```

[Run all the examples or compare your own reader](../../reference/a2a-admission-replay/README.md).
They also distinguish a report that is still missing, a report for another
Task and a reported amount above the limit. USD 24.75 is within the limit
but differs from the order.

## Use the profile

1. **Advertise and request the extension.** Declare its URI in the
   [Agent Card](../../examples/a2a/agent-card-v1-vate-extension.example.json).
   A client opts in on each request using
   [`A2A-Extensions`](vate-a2a-extension-profile-v0.3.md#activation).
2. **Carry the references.** Place the [metadata object](../../schemas/a2a-vate-metadata.schema.json)
   under the extension URI. A relay can forward these references without
   making the verifier's decision. The [profile](vate-a2a-extension-profile-v0.3.md#receipt-phases)
   describes what each phase carries.
3. **Check the records locally.** For the purchase example, follow the
   [receiving rules](receiving-a-saved-admission.md) from the initial
   `SendMessage` through `GetTask`. The [inputs](../../reference/a2a-admission-replay/vectors.json)
   and [expected results](../../reference/a2a-admission-replay/expected.json)
   are separate so another reader can apply the same rules.

This is an independently maintained community draft for A2A v1.0.
VATE adds no A2A methods or states. Admission depends on the verifier's
policy, evidence and trust in the issuer. A Card declaration or a
completed Task alone grants no authority to act. Checking a report does
not establish that a payment settled.

## Execution evidence for review

The following examples address a different question. Once the Task
is complete, what can a receiver establish about the original action?

- The [September HTTP reproduction](evidence-reproduction.md) uses
  three historical `allow` admissions. It checks 131 received files in
  separate evidence-review Tasks, with its own digest rules. The
  example above follows a narrowed admission on the original business Task.
- [Check the purchase receipt cited by a completed Task](../../reference/a2a-task-evidence-purchase/README.md)
  combines a separate Task evidence proposal with a VATE receipt pair.
- The [execution evidence demo](../../reference/execution-evidence-demo/README.md)
  and the [Vaara reproduction](../interop/vaara-execution-reproduction.md)
  illustrate local observations and recovery after a lost response.
  The [HandoffProbe review](../interop/handoffprobe-reconciliation-review.md)
  examines evidence for the original action and attempt.

## Other implementation resources

- [Metadata binding](../a2a-metadata-binding-v0.3.md),
  [individual metadata examples](vate-a2a-extension-profile-v0.3.md#examples),
  [receipt audit walkthrough](../receipt-audit-walkthrough-v0.3.1.md) and
  [payment evidence crosswalk](../interop/payment-evidence-frame-crosswalk.md).
- The [AL2 corpus](../../conformance/al2-vate-v0.3/corpus.json)
  covers VATE checks separately. Use its `run` command for repository
  fixtures and [`compare`](../conformance/external-sut-quickstart.md)
  for a [system under test](../conformance/sut-adapter-contract.md).
  [`verify-bundle`](../conformance/report-integrity.md) checks the digest
  chain of one submission and its reports.
- The repository includes two unpublished TypeScript packages for
  internal use. They cover
  [VATE reference shapes](../../packages/vate-core-ts/README.md) and
  [A2A metadata and activation headers](../../packages/vate-a2a-ts/README.md).
- A2A publishes the [extension model](https://a2a-protocol.org/latest/topics/extensions/),
  [governance guide](https://a2a-protocol.org/latest/topics/extension-and-binding-governance/)
  and [protocol specification](https://a2a-protocol.org/latest/specification/).

## Open question for implementers

Can your client retain the admission Message and the chosen receipt
before a later status replaces the Message? If your binding only
exposes a completed Task, which record could establish that earlier choice?

For earlier placement discussions see the [extension sketch](../a2a-v1-extension-sketch-2026-05.md),
[maintainer brief](../a2a-maintainer-brief-v0.3.md) and
[historical issue draft](../a2a-issue-update-2026-05.md).

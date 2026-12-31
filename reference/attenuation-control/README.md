# Decide whether to proceed after attenuation

A retail verifier admits seven of ten requested sales fields. It allows
one store's figures and excludes data about other stores. The caller can
accept the seven fields for a store-level check or decline before execution
if it needs peer sales. Even a successful disclosure of all seven fields
leaves a district ranking incomplete.

[Run the examples](run_examples.py) with Python 3.10 or later from the
repository root. The examples use the standard library, the local
[request binding reader](../request-binding/request_binding.py) and the
[AL2 receipt rules](../../scripts/_vate_conformance/receipt_rules.py).

```sh
python3 -I -B -S reference/attenuation-control/run_examples.py --check
```

To write the same ten bundles to a new or empty directory, run

```sh
python3 -B reference/attenuation-control/run_examples.py --output /tmp/vate-attenuation-examples
```

## Compare the decisions

Each [bundle](examples/) contains an admission request, the original operation,
a receipt and an assessment. A candidate operation accompanies every decision
except denial. A synthetic post-execution receipt appears only in cases that
report execution.

| Compare | What to inspect |
| --- | --- |
| [Order with a lower cap](examples/guardrail-cap-narrow.json) | The limit falls from USD 1,000 to USD 30. The order and the reported charge remain USD 25. |
| [Seven requested](examples/permitted-fields-allow.json) and [ten requested](examples/partial-disclosure-accepted.json) | The same seven fields reach the caller. Only the second request needs attenuation. For one omitted field, the verifier withholds the omission reason. |
| [Ranking incomplete](examples/partial-disclosure-purpose-split.json) and [caller declines](examples/partial-disclosure-declined.json) | The same admission leaves the verifier gate open. Requiring peer sales before execution changes the caller's decision. |
| [No releasable fields](examples/no-fields-denied.json) and [revised quantity](examples/substantive-term-hold.json) | Denial has no candidate. The proposal for 60 of 100 units returns to the principal for a fresh permit. The verifier gate stays closed in both cases. |
| [Copied ledger row](examples/unapplied-term-raw-echo-trap.json) | A credit entry repeats the requested delivery date. AL2 linkage passes, but there is no transition showing a date change. |
| [Unchanged date](examples/unapplied-term-unchanged-date.json) | AL2 linkage passes and the report includes a transition. Its before and after dates are identical, so the promised change failed. |
| [Explicit omission](examples/unapplied-term-declined.json) | The verifier removes the date change from the proposal. The caller requires both the credit and the new date, so it declines before execution. |

## Read an assessment

1. Check `admission_layer.pass` and `verifier_gate_open`. A valid denial or
   hold passes the record check and closes the gate.
2. Check `caller_acceptance_layer.caller_should_execute` against the caller's
   own policy. Only an explicit `true` indicates acceptance.
3. Read `execution_effect_layer.pass` for report validity and `outcome` for
   completion. A valid cancellation report contributes no verified effects.
4. Read `purpose_layer.missing_for_purpose` to see what the requester still
   needs. The [contract](CONTRACT.md) defines the inputs, comparison rules
   and the distinction between an omitted report and failed verification.

## Follow a hold or compare readers

The [comparison](COMPARISON.md) follows the 60-unit proposal through a new
permit and admission. A changed delivery date or a still-executable earlier
attempt stops the order. The same package compares the Python and TypeScript
readers and two ledger projections across 14 cases with synthetic adjacent
evidence. It includes an [input and result format for other readers](COMPARISON.md#compare-another-reader).

```sh
python3 -I -B -S reference/attenuation-control/lineage_comparison.py --check
```

The [Python](attenuation_control.py) and
[TypeScript](../../packages/vate-core-ts/src/attenuation-control.ts) readers
compare supplied records offline. The examples neither dispatch an order nor disclose store data.
Issuer identity, evidence authenticity and observations of external state
require separate verification. This optional contract leaves the
[AL2 v0.3 corpus](../../conformance/al2-vate-v0.3/) and the
[purchase-cap contract](../request-binding/CONTRACT.md) unchanged.

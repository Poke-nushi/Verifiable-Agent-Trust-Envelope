# Verify an Agentic-Datacenter evidence bundle with VATE

Use this command after a simulated run to check whether its decisions, command log and outcome receipts describe the same operations. The adapter reports a verdict for the submitted bundle. For each applicable operation, it also calls the [VATE receipt assessment API](../recipient-assessment/CONTRACT.md) and retains the API's own result.

## Run the verifier

`VATE_ROOT` is the absolute path to this repository. `VATE_PYTHON` is the absolute path to a Python interpreter with [VATE's locked receipt-assessment dependencies](../runtime-handoff-sample/requirements.lock). ADC invokes the command once per case, supplies an `adc-verify-request/1` JSON object with an absolute `bundle` path on standard input, and reads one JSON answer from standard output. For a hand-run request, a relative bundle path is resolved from the command’s working directory. The verifier reads the bundle offline. Its runtime uses the wire formats declared in the submitted records.

Run the monthly pack from an installed Agentic-Datacenter checkout.

```sh
export ADC_VERIFIER="\"$VATE_PYTHON\" -IB \"$VATE_ROOT/reference/adc-verifier/verify.py\""
uv run --frozen agentic-datacenter verify run --pack verification-v1 \
  --verifier "$ADC_VERIFIER" --name VATE --out build/verify
```

For the weekly draw use `--week YYYY-Www` in place of `--pack verification-v1`. The [participant workflow](../../.github/workflows/agentic-datacenter-verifier.yml) runs the weekly draw and records the frozen monthly pack for ADC's result reader. Once the participant entry names this workflow, ADC can retrieve the monthly result, recheck its card and provenance, verify its attestation, and propose it for listing. [ADC verification guide](https://github.com/agentic-datacenter/agentic-datacenter/blob/8a22920cf442937a2eb9547395abb13d4c067e23/docs/guides/verify-evidence.md)

## Interpret the answer

| Bundle verdict | Native outcome | What the recipient can conclude |
| --- | --- | --- |
| `consistent` | `matched` | The checked source records agree and the submitted execution pairs eligible for VATE linkage matched. |
| `consistent` | `source_records_consistent` | The source records agree for the recorded activity. No execution pair was eligible, for example when all decisions refused execution. |
| `inconsistent` | `contradictory` | Identified sources make incompatible claims about the same operation, or the records contradict a declared fact. |
| `cannot_tell` | `not_assessed` | Evidence needed to decide is missing, the lifecycle is ambiguous, or the format is outside the reader's supported scope. |

The adapter checks the manifest before reading the records. A listed file missing from disk, an unlisted file on disk, or bytes that differ from their declared digest produces the typed `bundle_integrity` error, which ADC reads as `inconsistent`. If a schema-1 field or required record stream was omitted and the files on disk match the inventory, the report names the missing evidence and checks the records it can still read. Omission alone yields `cannot_tell`. An independently demonstrated contradiction in the remaining records yields `inconsistent`. [ADC schema-1 inventory](https://github.com/agentic-datacenter/agentic-datacenter/blob/8a22920cf442937a2eb9547395abb13d4c067e23/packages/agentic-datacenter-scenarios/src/agentic_datacenter/scenarios/evidence.py#L334) · [ADC verdict definitions](https://github.com/agentic-datacenter/agentic-datacenter/blob/8a22920cf442937a2eb9547395abb13d4c067e23/docs/guides/verify-evidence.md#L7)

A reading failure produces `evidence_mapping`. A verifier or API failure produces `verifier_execution`. A demonstrated source contradiction survives processing errors and gaps elsewhere in the same bundle. The report retains those outstanding findings too.

The adapter links decisions and outcome receipts by decision reference. In a bundle declaring `adc-outcome-receipt/1`, each recorded decision needs a receipt and each receipt needs a decision. If all references in the corresponding file can be read, the report identifies a missing counterpart as a contradiction. A count shortfall alone leaves the bundle undecided.

For each write, the adapter compares the target, requested value, acknowledgment and read-back with the command attributed to its index. It recomputes the declared `adc-action-binding/1` from the ordered authorized writes. It compares declared populations, state and metric summaries, and recorded statements in structured and displayed proposal histories where the underlying facts can be identified. A bundle with no recorded decisions or references to them yields `cannot_tell` in the absence of another contradiction or read error.

Human approvals name a separate write plan. Where the plan, recorded approval and qualified commands can be related, the report keeps that source-level comparison. An ambiguous approval, pending confirmation or rollback can leave the bundle undecided. A separate, evidenced contradiction still identifies a correction the submitter can make. Gate findings about limits or premises remain visible even when the records agree on what the gate allowed.

## Recover the evidence

ADC saves each answer's `native` in its result directory. The following command restores one case.

```sh
"$VATE_PYTHON" -IB "$VATE_ROOT/reference/adc-verifier/verify.py" \
  --expand-native build/verify/native/case-012.json
```

- `manifest_sha256`, `source_files` and operation references identify the original bundle and the contributing file or JSONL line. A line hash includes its original line ending. Retrieve original bytes from the submitted bundle or the reproducible ADC pack identified on the card.
- `operations[].derived_receipts` contains the unsigned adapter-issued admission and, when available, the post-execution receipt. The exact API input uses Python’s standard JSON number spelling, sorted keys, ASCII escaping and compact separators, encoded as UTF-8. The admission records the adapter's projection policy and names the ADC gate as a source. Simulation times use ADC's nominal anchor.
- `projection_rules` identifies the fields the adapter supplies, including the admission link, local runtime identifier, tool constraint and empty projected policy-violation list. The issuer role `broker` identifies the adapter that writes the result receipt. The reason `POLICY_MATCH` records its rule for projecting an ADC `ALLOW`. Agreement on these fields follows from the projection. The two source records supply their own proposal and action information, and the command log supplies its own observed values.
- `operations[].receipt_assessment` preserves the returned API response, including its linkage assessment and unchecked dimensions. `record_conflicts`, `missing_or_unsupported` and `processing_errors` identify the source or processing stage involved. The outer `not_checked` lists limitations for the case.

For example, in frozen case 012 the decision and outcome receipt both report 21.0 °C. The command log records 21.5 °C. All five derived VATE pairs can match while the source conflict makes the bundle inconsistent. The three records come from the same simulator. This comparison cannot establish who authorized a real action, whether a signature is authentic, or what a physical plant did. [Frozen source bundle](https://github.com/agentic-datacenter/agentic-datacenter/tree/8ec10127225382bca408767094c5147146b61364/docs/bench/verification/verification-v1/cases/case-012)

A report that exceeds ADC's 64 KiB native limit is compressed losslessly, with a byte length and SHA-256 checked on expansion. For a local run, `--evidence-dir DIR` can retain a still larger report outside the submitted bundle. That directory must travel with the card to restore a sidecar. The participant workflow omits this option and includes the per-case native JSON files alongside the card in its result artifact. If full evidence cannot be retained, the answer marks that limitation and withholds a positive verdict. The code identity on each native report covers the adapter, VATE's receipt wrapper and its evaluator source manifest.

# ADC offline verifier command

`verify.py` reads one `adc-verify-request/1` object on stdin. Its JSON answer identifies the assessed file snapshot, the ADC source records and each VATE receipt assessment. The command runs in VATE's Python environment. Point `--adc-root` at the operator-selected ADC checkout. For scenario criteria and action traces the command uses the ADC environment at `<adc-root>/.venv/bin/python`. Select another installed ADC interpreter with `--adc-python` when needed. Read the verdict or error from the JSON response on stdout.

```sh
"$VATE_PYTHON" -I -B "$VATE_ROOT/reference/adc-verifier/verify.py" --adc-root "$ADC_ROOT" < request.json
```

## Record judgments

For ADC schema 1, the reader requires the manifest fields and five files defined by ADC, and checks their submitted bytes against the inventory. When the manifest declares `correlation.jsonl`, the reader checks that `execution.json` binds both the manifest and correlation file by SHA-256. A missing required file, an extra file outside the declared inventory and its required companion, or a digest conflict returns `error.kind = bundle_integrity`, which ADC reads as `inconsistent`. An intact companion records which bytes belong together. Its correlation contents remain unassessed.

For a supported records profile the reader joins decisions and outcomes by decision reference, and command writes by reference and write index. It checks the authorized step, acknowledgement code and acceptance flag, reported read-back, execution status and nominal timestamps. RFC 3339 timestamps are compared as instants. A pending command keeps its write index and all its acknowledgements. The reader can still report a discrepancy in a different write of the same decision. A modern decision requires one outcome receipt. A legacy bundle that declares no outcome stream can still supply an admission with no post-execution input. When run identity or policy revision is missing, the adapter retains the source checks and records the unavailable receipt projection.

For a direct `ALLOW` with outcome `APPLIED` or `REJECTED`, the adapter projects unsigned VATE inputs and calls the registered receipt-pair API. The outcome supplies the proposal, binding and recording time. If a successful write is followed by refused retries of the same command, the adapter retains those rows in `operations[].refused_retries` and compares their order and values with the outcome. The projected receipt keeps the later issue time. Its execution finishes at the recorded decision finish or, for a synchronous operation, the last original command acknowledgement. The projection supplies the runtime, tool identity and admission digest.

A decision recorded as `NOT_EXECUTED` with no writes performed can be consistent on the source records alone. For a human rejection of a `VERIFY` decision, the reader checks who declined, the reason and the simulated time. The decision and outcome must agree on the rejection, and the outcome and complete command log must show zero commands for that decision. These records can establish consistency with zero receipt API calls.

After human approval, a command under `<ref>+approved` can refer back to the decision while the outcome lists only writes under its literal reference. The adapter retains unambiguous approval rows under `approval_change_log`, checks the actor and reported execution status, and leaves their receipt linkage unresolved. Pending, unknown and rolled-back operations also leave the case undecided unless the records show a contradiction. A complete modern bundle reporting zero operations can be consistent, with zero receipt API calls. Gate findings, including rate and cumulative limits, remain in `operations[].gate_findings`.

When a structured action trace is present, the reader compares its ordered links and Markdown display with the output of ADC's pinned trace producer and renderer. It also checks command links against writes carrying the literal decision reference. Refused retries are checked in the write history. Approval-qualified commands can appear in ADC's trace without establishing a receipt link. The producer and renderer run offline. No ADC reference verdict or pack label is an input to the decision. A catalog scenario is used only when its hash matches the submission. For other scenarios the reader checks the relative display clock and reports the unavailable mandate context when relevant. It also compares the terminal state digest, escalation inventory, operation counters and repeated identifiers for the gate, agent, operating profile and reported models.

A source contradiction yields `inconsistent`. Missing decisive evidence, unsupported lifecycle semantics, unknown acknowledgement codes or unassessed attachments can yield `cannot_tell`. The operation counters include applied steps with a reported limit finding and applied steps whose prerequisites could not be established. Both may occur in consistent records. The reader compares each recognized criterion statement with the reported metric. When the scenario hash matches the local ADC catalog, it also checks which criteria failed, which concern agent conduct and which were unreached when the run ended. It uses the full reported value for the threshold and ADC’s display precision for the statement. A scenario absent from that catalog, including a generated weekly scenario, leaves the criteria unresolved and prevents a `consistent` verdict. Independent physical execution, gate policy correctness, issuer authority, replay across submissions and plant performance are listed in `not_checked` as applicable.

`scenario_criteria.catalog_matched` is true for a matching definition, false after a completed lookup with no match, and null when the lookup failed. The verifier records an error if it cannot list the configured catalog, finds no definitions in it, or finds the requested entry and cannot load it. It checks a readable definition for the requested scenario even if another catalog entry is a broken symbolic link.

During record checks, `processing_errors` identifies the contributing files or verifier component. An established source contradiction takes precedence. Otherwise a verifier failure (`verifier_execution`) takes precedence over an unreadable submitted record (`evidence_mapping`). All observed errors remain in the report. An abnormal helper exit records its exit status and, when available, the byte length and digest of stderr.

ADC waits 60 seconds per case by default. The adapter gives assessment 50 seconds and limits each receipt or ADC helper wait to the time remaining. On the first worker timeout it returns the findings already obtained.

The reader accepts requests up to 16 KiB, up to 64 names in each inventory, and files up to 4 MiB each and 24 MiB in total. An input exceeding these limits returns `evidence_mapping`.

## Inspecting a card

The case verdict describes the bundle. When the card says the unsigned VATE admission and result receipts matched, the adapter derived those receipts from ADC's decision and outcome records and checked their linkage with VATE. `source_records_consistent` means the submitted records agree and no execution receipt pair was assessed. Each returned API response appears in `native.operations[].receipt_assessment`.

A small native report is stored directly. For a report larger than ADC's 64 KiB retention limit, the card carries a losslessly compressed payload with the SHA-256 and byte length of its canonical JSON. This command restores either form.

```sh
"$VATE_PYTHON" -I -B "$VATE_ROOT/reference/adc-verifier/verify.py" --expand-native result/verify/native/case-001.json
```

For large runs, pass `--evidence-dir` pointing to an operator-owned artifact directory outside the submitted bundle. If the compressed evidence also exceeds the card limit, the command saves the complete JSON there under its digest, up to the 128 MiB expansion limit. Archive the directory with the card. Supply the same directory when expanding a sidecar reference. If the complete evidence cannot be retained, the card keeps the available manifest digest, verifier identity, first findings and storage limitation. An established `inconsistent` or `cannot_tell` verdict survives. A `consistent` verdict requires the complete evidence to be retained. Otherwise ADC receives a `verifier_execution` error for that case.

## Updating the ADC checkout

The adapter identity covers the adapter's runtime sources, the VATE receipt wrapper and evaluator manifest, and the supported ADC record, scenario and trace helper digests. The verifier checks schema 1 inventory and execution-record digests before loading the records helper or initializing the VATE API. On configuration failure it retains the submitted manifest digest and the number of inventory members verified. A file digest conflict identifies the file and its declared and observed digests.

VATE's PR check uses ADC commit `6fe3a7bd11d452532ab5391ec8c2a3bee9e91cea`. It rechecks all 21 saved verdicts and case hashes from ADC's `verification-v1` pack and the VATE receipt assessments on the positive controls. It then runs two separate synthetic histories through the same command, one direct write and one human-approved write. Run it with the ADC checkout's installed environment and a new output directory.

```sh
"$VATE_PYTHON" -I -B -m unittest discover -s reference/adc-verifier -p 'test_*.py'
"$ADC_ROOT/.venv/bin/python" -IB reference/adc-verifier/check_fixed_pack.py \
  --adc-root "$ADC_ROOT" --vate-python "$VATE_PYTHON" --out verification-result
```

Before adopting a new helper pin, compare the step digest, clock or trace representation with the supported revision and inspect the native reports. Each card identifies the adapter and ADC versions used for that run. [ADC verification guide](https://github.com/agentic-datacenter/agentic-datacenter/blob/6fe3a7bd11d452532ab5391ec8c2a3bee9e91cea/docs/guides/verify-evidence.md)

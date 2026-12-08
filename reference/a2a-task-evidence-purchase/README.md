# Check a purchase receipt cited by an A2A Task

A receiver narrowed a USD 120 purchase request to USD 25. This local example records two alternative histories for that approval using [an unofficial community proposal for A2A task evidence](https://github.com/a2aproject/A2A/issues/2576#issuecomment-7507112019). The A2A SDK retrieves each saved Task with `GetTask`. The Task's purchase artifact cites one VATE post-execution receipt by hash. When the receipt arrives separately, the receiver checks its bytes against the citation. It uses the [VATE Recipient Assessment API](../recipient-assessment/README.md) to check the receipt's link to the approval and compares the reported amount with the limit.

| What the receiver has | Upstream `taskBinding` | `reported_amount` | `not_assessed_reason` |
| --- | --- | --- | --- |
| Cited receipt for USD 24.50 | PASS | `within_limit` | `null` |
| Cited receipt for USD 30.00 | PASS | `over_limit` | `null` |
| Task cites the first receipt, original still missing | PASS | `not_assessed` | `awaiting_receipt` |
| Original receipt arrives for that same saved Task | PASS | `within_limit` | `null` |
| Other purchase history's receipt arrives instead | PASS | `not_assessed` | `receipt_digest_mismatch` |
| Same Task and correct receipt, receiver settings from another capture | PASS | `not_assessed` | `trust_not_verified` |

## Run the two histories

Run the commands below from the VATE repository root with Git, uv and Python 3.12. The example has been tested on x86_64 Linux. On macOS, the wheel-only install requires an Apple Silicon Mac with an arm64 Python interpreter. The [dependency lock](requirements.lock) pins the installed wheels. Capture and replay load the [task-evidence implementation](https://github.com/action-state-group/capsule-evidence/tree/bea7adcf5db7c051e209cbebf4e323395d841bc3/examples/a2a-task-evidence) and `capsule_emit` from the pinned Git checkout.

```sh
work=$(mktemp -d)
src="$work/capsule-evidence"
py="$work/runtime/bin/python"
example=reference/a2a-task-evidence-purchase
git clone --quiet https://github.com/action-state-group/capsule-evidence.git "$src"
git -C "$src" checkout --quiet --detach bea7adcf5db7c051e209cbebf4e323395d841bc3
uv venv --python 3.12 "$work/runtime"
uv pip sync --python "$py" --require-hashes --only-binary :all: "$example/requirements.lock"
"$py" -IB "$example/capture.py" --upstream "$src" --output "$work/purchase"
```

The capture saves the receiver's public verification settings, the two Tasks returned by `GetTask`, and the first five findings above in `results.json`. Each new capture generates fresh signing and witness keys. Run these commands against the same saved Task to replay a late delivery.

```sh
packet="$work/purchase"
"$py" -IB "$example/receive.py" --upstream "$src" --receiver "$packet/receiver.json" \
  --task "$packet/within-task.json"
"$py" -IB "$example/receive.py" --upstream "$src" --receiver "$packet/receiver.json" \
  --task "$packet/within-task.json" --post examples/receipts/post-execution-success.example.json
```

An exit status of 0 means `receive.py` produced a report. Read `reported_amount` for the amount finding. When it is `not_assessed`, read `not_assessed_reason` for the first blocking condition. `receipt_supplied` records whether the receiver supplied `--post`, even if it could not verify the citation. If the CLI cannot read an input file, interpret the saved Task or run the verifier, it exits with status 2 and writes a diagnostic to standard error.

In the replay above, `awaiting_receipt` clears to `null` and the amount changes to `within_limit`. The `task_file_sha256` and `evidence_id` stay the same. To see `over_limit`, pair `over-task.json` with [the USD 30 receipt](../../examples/receipts/post-execution-effective-constraints-exceeded.example.json). To reproduce `trust_not_verified`, make a second capture in a new output directory. Use its `receiver.json` with the first capture's Task and receipt.

Run the regression checks, including replay after moving the files, in the same environment.

```sh
CAPSULE_EVIDENCE_SOURCE="$src" "$py" -IB "$example/test_purchase.py"
```

## What the receiver checks

To replay your own recording in this single-purchase format, pass the saved `GetTask` result to `--task` and your own narrowed purchase admission to `--admission`. The [sample admission](../../examples/receipts/admission-attenuate-max-amount.example.json) shows where to find the Task, context, transaction and amount limit. Use the capture's `$work/purchase/receiver.json` as a template for the field names and value formats. Before recording your Task, fill your own copy with the recorder's `authority` and `producer_key`, the witness endpoint `ts_url` and its `ts_public_key_pem`, and the SHA-256 of your exact admission file (`admission_file_sha256`). Pass that file to `--receiver`.

The purchase application hashes the exact bytes of the post-execution receipt and writes `sha256:<hex>` as the text of its Task artifact. It hashes the UTF-8 bytes of that citation, including the `sha256:` prefix, and gives the recorder the artifact ID (the transaction ID), the name `commerce.purchase`, and the citation hash. The recorder seals those three values in the Task evidence.

For the [USD 24.50 receipt](../../examples/receipts/post-execution-success.example.json), the file hash starts with `258b5995`. The [VATE A2A metadata example](../../examples/a2a/metadata-post-execution-issued.json) identifies the same receipt by hashing its sorted, compact JSON object, which gives `1ea0c0ca…`. Changing only the indentation changes the file hash and preserves the object hash.

The receiver reads the artifact returned by `GetTask`, hashes its citation text, and checks all three values against the evidence payload. It checks that payload against both the recorder's evidence ID and the input digest in the signed capsule. The recorder escapes non-ASCII characters when computing the evidence ID. The capsule verifier uses the JSON Canonicalization Scheme (JCS) for the input digest. A Japanese recording policy name can therefore produce two different, valid hashes.

The receiver also requires `PASS` from the pinned upstream verifier for `contentBinding`, `taskBinding`, `producerSignature`, `localInclusion`, `checkpointSignature`, `identityAuthorityBinding`, and `externalRegistration`. The last two checks use the receiver's recorder and witness settings. For the selected purchase, a capsule input digest mismatch leaves the amount `not_assessed` with the reason `task_evidence_unverified`, even when all seven checks pass.

`awaiting_receipt` means the receiver has selected the purchase, checked the Task reference, evidence and citation, and has a narrowed admission with a usable amount limit. Supply the cited receipt to finish the comparison. For `trust_not_verified`, check the recorder and witness settings. For `receipt_digest_mismatch`, check which original was delivered. A purchase selection mismatch, an unverified Task or citation, or an unusable admission also blocks the comparison before delivery.

When the receipt arrives, the receiver hashes its bytes and compares the digest with the one in the citation. If the bytes match but the file is unreadable as a receipt, the report keeps `received_receipt_matches: true` and gives `vate_inputs_invalid`. Read `vate.input_issues` for the cause. A missing evidence reference on the Task or its evidence artifact gives `task_evidence_unverified`.

VATE checks the receipt's link to the admission using its object-digest rules, then checks the effective request hash and reported side effects. This example compares one purchase in the currency of the approved limit. A different Task, an unsupported amount comparison and a failed linkage check each have a separate reason in the report. `vate.not_checked` lists the limits of the receipt check, including receipt signatures and issuer authority.

The SDK retrieves the stored Task over JSON-RPC through an in-process HTTP transport. The witness runs on loopback. One operator runs this synthetic trial. The amount is a claim in a receipt, and the native verifier reports `outcomeCorroboration: NOT_PRESENT`.

## Rechecking the pinned upstream example

The capture also checks a separate Task saved by the upstream demo. At upstream revision `bea7adc`, the [published positive vector](https://github.com/action-state-group/capsule-evidence/blob/bea7adcf5db7c051e209cbebf4e323395d841bc3/examples/a2a-task-evidence/vectors/positive_vector.json) lists `taskBinding: PASS`. The [script that generated it](https://github.com/action-state-group/capsule-evidence/blob/bea7adcf5db7c051e209cbebf4e323395d841bc3/examples/a2a-task-evidence/run_demo.py#L78-L87) takes the artifact IDs for that check from the evidence payload. This replay reads the response artifact's `artifactId` from the saved `finalTask` returned to the receiver. That artifact has a generated ID, and the evidence records `response` for it, so the same verifier returns `FAIL`. The two IDs and both results are recorded under `upstream_positive_vector`.

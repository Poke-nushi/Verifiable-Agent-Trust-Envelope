# Recipient Assessment API

Call VATE's receipt-pair and S3 observation assessments from another application.
This local Python API and JSON CLI preserve each evaluator's complete result
and identify the API contract, wrapper sources and native evaluator sources.

Choose `receipt_pair` to inspect two stored VATE receipts. Choose
`s3_observation` to connect receipts to the request, attempt and version-specific
read-back in a captured S3 bundle. The latter retains the local SeaweedFS
contract and its receiver-selected trust policy.

## Requirements and CLI

Use a trusted checkout or source archive of this repository, Python 3.10 or
later, and the existing `jsonschema==4.26.0` dependency in
[`requirements-dev.txt`](../../requirements-dev.txt). Keep the source tree
together. S3 assessment requires Linux or macOS. Evaluation is offline; no
storage service or credentials are needed.
If the environment is not yet set up, follow the existing
[Python environment setup](../receipt-linkage-example/README.md#run-the-examples).
Install the dependency in the environment of the Python interpreter running the
API. Its isolated worker ignores `PYTHONPATH` and user-site packages.

For S3 timestamps with 1–6 fractional-second digits, use Python 3.11 or later.
The fixed S3 evaluator on Python 3.10 accepts whole seconds or exactly 3 or 6
fractional digits; other lengths can leave the observation assessment
`insufficient`. Receipt-pair assessment accepts 1–6 fractional digits on all
supported Python versions. Keep received receipt bytes unchanged when selecting
a compatible interpreter.

From the repository root, inspect the receipt pair included in R17:

```bash
.venv/bin/python -B reference/recipient-assessment/vate_recipient.py \
  --api-contract vate-recipient-assessment-api-v1 receipts \
  --admission reference/receipt-linkage-example/inputs/R17/admission.json \
  --post reference/receipt-linkage-example/inputs/R17/post.json
```

Omit a receipt argument when that original is unavailable. Replay the included
S3 captures with their explicitly selected historical evaluator:

```bash
.venv/bin/python -B reference/s3-observation-example/run_examples.py \
  --runtime historical-e845a6a8
```

For new S3 inputs, use this API's `s3` subcommand with `--bundle` and
`--receiver-policy`; keep the policy outside the bundle. The capture, policy
and current evaluator source hashes must agree. The included policy accepts
the archived unsigned collector and source snapshot; it does not authorize
new evaluator bytes. See [historical replay](../historical-runtime/README.md).
Select policy through the receiving application; consistent bundle hashes alone
do not establish that trust. The API's detailed input conditions and error codes
are in [CONTRACT.md](CONTRACT.md).

## Call from Python

Point the import path at this directory in the trusted source tree. The API
resolves its native evaluators internally; the caller does not import the
reference runner or the S3 example's `contract` module.

```python
from pathlib import Path
import sys

root = Path("/path/to/VATE")
sys.path.insert(0, str(root / "reference/recipient-assessment"))
from vate_recipient import AssessmentError, RecipientAssessor

assessor = RecipientAssessor(
    expected_api_contract="vate-recipient-assessment-api-v1",
)
pair = root / "reference/receipt-linkage-example/inputs/R17"
try:
    assessment = assessor.assess_receipts(
        (pair / "admission.json").read_bytes(),
        (pair / "post.json").read_bytes(),
        requested_checks=("receipt_linkage",),
    )
except AssessmentError as error:
    print(error.as_dict())
else:
    print(assessment["native_result"])
```

Use `assess_s3(bundle_path, receiver_policy_bytes)` for S3 assessment. Both
methods accept `requested_checks` to report whether the evaluator supports the
caller's requested capabilities. This does not select or skip native checks;
an empty list still runs the complete native assessment. A recognized but unsupported requirement,
such as `signatures_and_issuer_authority`, remains in
`requested_checks.unsupported` even if the native result is favorable. Unknown
check names raise `AssessmentError`; inspect `capabilities()` for the finite
inventory. A supported capability describes what the evaluator can check, not
whether the supplied evidence passed that check.

Each call uses an isolated Python process with the same interpreter and installed
dependencies. Calls do not alter the caller's module search path or replace its
modules. The process boundary isolates imports; it is not an operating-system
sandbox for untrusted code.

## Read the result

The envelope's `invocation.status: returned` means the native assessor returned
a result. Read `requested_checks.unsupported` and the selected evaluator's
`native_result` before using that result:

| Evaluator | Native result | Meaning |
| --- | --- | --- |
| Receipt pair | `record_linkage: matched` | Implemented relationships between the receipts match. A reported failed operation can also match its admission. |
| Receipt pair | `record_linkage: mismatch` | A checked relationship or reported constraint failed. Inspect `core_result` and `side_effect_check_failures`. |
| Receipt pair | `record_linkage: not_assessed` | Input checks stopped the assessment. Inspect `input_issues`. The result has `core_result: null` and an empty `linkage_checks_run`. |
| S3 observation | `assessment: supported_under_local_assumptions` | The captured request, attempt, receipts and version-specific observation agree under the selected local trust assumptions. |
| S3 observation | `contradictory` / `insufficient` / `unsupported` | The native result retains the distinction between conflicting records, missing or invalid evidence, and unsupported semantics. |

The envelope adds no combined pass value. Receipt `linkage_checks_run` and
`not_checked`, S3 diagnostics, ordered reason codes and `retry_authorized: false`
remain in their original results. See the existing
[receipt interpretation](../receipt-linkage-example/README.md#interpret-the-result)
and [S3 contract](../s3-observation-example/CONTRACT.md#outputs-and-precedence).
These reference assessments do not authenticate signatures or issuers, prove
complete independent execution evidence, or grant permission to execute.

The separate [Recipient Signature and Issuer Authority
Example](../recipient-signature-authority/README.md) calls this API and adds
experimental P-256 / SHA-256 signature and receiver-policy checks alongside its
unchanged result. It does not change this API's capabilities or unsupported
requirements.

## Investigate a purchase report

The report is the post-execution receipt supplied as `post`. The saved
assessment is the recipient's JSON response for the pair.

**Identify the inputs first.** In the saved assessment's top-level `inputs`
object, check `admission` and `post`. Compare each supplied file's length
and SHA-256 with `byte_length` and `raw_sha256`. If either differs,
keep the file separate and ask the sender for the exact bytes used in the
assessment. If `supplied` is false, the assessor received no receipt for that role.

The report's `admission.digest` covers the [admission JSON object](../vate-verifier-core/LINKAGE.md#checked-relationships).
Adding a trailing newline to the admission file changes its raw SHA-256
while leaving that object digest intact.

### Read the result alongside the receipts

The [unsigned v0.7.0 purchase example](../request-binding/examples/purchase-cap/)
lowers the cap from USD 120.00 to USD 25.00. The reported USD 24.50 fits
both. All three reports below refer to the same admission receipt. Only
`execution.effective_request_hash` changes.

The first column gives the CLI's `native_result.record_linkage` and exit
code with `--check receipt_linkage`. The second comes from a separate
comparison with the original and reduced requests.

For that comparison, hash each request using the
[purchase profile's JSON encoding](../request-binding/CONTRACT.md#bytes-and-hashes).
Both [original.json](../request-binding/examples/purchase-cap/original.json)
and [effective.json](../request-binding/examples/purchase-cap/effective.json)
already use that encoding. Adding indentation changes the file's raw SHA-256
while leaving the request hash intact.

| Recipient result (exit) | Report's `execution.effective_request_hash` | Next check |
| --- | --- | --- |
| `matched` (0) | Matches the USD 25.00 request | The receipts agree on the reduced request. Actual execution needs separate evidence. |
| `not_assessed` (2) | Missing | Ask the reporter for the complete original. Never fill in the missing field from the admission. |
| `mismatch` (1) | Matches the USD 120.00 request | Preserve both receipts and ask the issuers why the references disagree. |

**What if the transaction ID also differs?** When the hash is missing,
`native_result.input_issues` reports `schema_invalid` at the parent `execution`
object in `post`. The recipient stops there in both cases, whether the IDs
agree or differ. Compare `request.transaction_id` in the admission with
`execution.transaction_id` in the report. If they differ, ask the sender
to check the pairing as well as supply the complete report. Record the ID
discrepancy as a separate finding. The saved assessment did not detect it.

### Follow up on other findings

- **Input issues.** Check the original receipt at the path in `input_issues`.
  A missing `execution.runtime` points to the same parent `execution` as a
  missing hash. In either case, obtain the complete report and reassess the
  pair. The original call stopped before comparing the request hashes.
- **Request reference.** Compare `execution.effective_request_hash` with
  `attenuation.effective_request_hash` for `attenuate`. If the latter is
  missing, obtain the complete admission. Use `request.input_hash` as the
  admitted hash only for `allow`. A mismatch alone cannot identify the
  USD 120.00 request. Compare the reported hash separately with the
  request hash computed from `original.json`.
- **Transaction.** If the IDs differ, check the pairing even when the
  request hashes agree.
- **Timing and permission.** For `POST_EXEC_ADMISSION_EXPIRED`, check the order
  of the reported start and finish times as well as the admission window. For
  `POST_EXEC_ADMISSION_DENIED`, check the decision and whether a new permit
  was required. Equal hashes cannot establish permission to execute.

Calling the [direct API](../vate-verifier-core/LINKAGE.md#failure-handling-and-result-meaning)
on the parsed purchase receipts bypasses the recipient's input checks. It
returns `POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH` for a missing, malformed
or different hash. If only that code survives, obtain the original inputs and
assessment. The code alone cannot tell you whether two values were compared.
The recipient's `linkage_checks_run` lists groups of checks without recording
each individual comparison.

### Reproduce the purchase cases

With the [Python environment](#requirements-and-cli) set up, run the
[diagnostic tests](test_receipt_diagnostics.py) from the repository root.
They pin the SHA-256 of both inputs for each pair in the table and call
both Python APIs on those pairs and additional controls.

```bash
.venv/bin/python -B -m unittest discover \
  -s reference/recipient-assessment -p 'test_receipt_diagnostics.py' -v
```

To inspect the first CLI result, run

```bash
pair=reference/request-binding/examples/purchase-cap
.venv/bin/python -B reference/recipient-assessment/vate_recipient.py \
  --api-contract vate-recipient-assessment-api-v1 receipts --check receipt_linkage \
  --admission "$pair/admission-receipt.json" --post "$pair/post-execution.json"
```

For the other two, pass separate copies of the report to `--post`. Delete
`execution.effective_request_hash` in one and set it to the admission's
`request.input_hash` in the other. To reproduce the exact bytes, write these
copies as compact UTF-8 JSON with sorted keys and no trailing newline.
To reproduce the combined case, also set `execution.transaction_id` to
`op-other-002` in a copy of the report with the missing hash.

## Reproduce and update

Run the original-input vectors under the fixed historical runtime, then the
current API tests:

```bash
.venv/bin/python -B reference/recipient-assessment/run_vectors.py
.venv/bin/python -B -m unittest discover \
  -s reference/recipient-assessment -p 'test_*.py' -v
```

The first command verifies the fixed e845a6a8 runtime and reproduces the
original native results. The tests use current receipt checks and labelled
synthetic S3 derivatives, retaining their original-input provenance.

The [vector index](vectors.json) points to stored originals and semantic
expectations so another language can consume the inputs without reproducing
Python's import setup. It is an implementation aid alongside the existing
examples, not another normative conformance corpus.

Pin the API contract your application understands and retain the returned
wrapper and evaluator identities with its result. API compatibility and exact
source identity are separate. A wrapper-only update can retain the native
evaluator and result. Native source changes detected by the checks before or
after evaluation are rejected. Keep previous results when evaluating an update,
and rerun the vectors and your application's controls.
[Compatibility rules](CONTRACT.md#compatibility-and-source-identity) describe
source identification, its limits and historical capture provenance.

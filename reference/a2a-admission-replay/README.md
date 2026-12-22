# Replay a saved admission over A2A

Can a client attribute a reported purchase to the admission it saved
earlier? [S2 and S3](../../docs/a2a/README.md#try-the-same-report-with-two-clients)
receive the same Task and report. S2 stops before comparing amounts.
S3 can compare the reported USD 24.50 with the USD 25 limit.

This is a fixed example of the [VATE v0.3 profile](../../docs/a2a/vate-a2a-extension-profile-v0.3.md)
over A2A v1.0 HTTP+JSON. It simulates one order, one business Task
and one execution attempt. No purchase is made.

## Run the example

Use a trusted checkout or source archive of this repository, Python
3.10 or later and the existing [recipient assessment environment](../recipient-assessment/README.md#requirements-and-cli).
Run commands from the repository root. If you need a fresh environment,
the repository includes a [lock file](../runtime-handoff-sample/requirements.lock)
for the same Python dependencies.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --only-binary=:all: --require-hashes -r reference/runtime-handoff-sample/requirements.lock
```

Replay S1–S3 from the saved files. Replay needs no network or credentials.

```sh
.venv/bin/python -IB reference/a2a-admission-replay/check.py --example
```

Read `reported_amount` first. In S2 it is `not_assessed` and `first_stop`
is `selected_admission_mismatch`. In S1 and S3 it is `within_limit` and
`same_as_requested_amount` is true. This last field checks the price
on the order separately from the spending limit.

Run all 33 cases, or inspect the checks that ran for a single case.

```sh
.venv/bin/python -IB reference/a2a-admission-replay/check.py
.venv/bin/python -IB reference/a2a-admission-replay/check.py --detail M5
```

M5 reports USD 30 after the execution window. The receipt checks retain
both reasons. The client cannot attribute the excess to an execution
inside that window. A successful test run means every result matched
its expectation, including the cases that stop early.

## Compare another reader

Use the [receiving rules](../../docs/a2a/receiving-a-saved-admission.md)
and [input table](vectors.json) to evaluate the files in [fixtures](fixtures/).
Keep the client's [settings and originals](fixtures/receiver/) separate
from the [exchange](fixtures/exchange/) and [delivered reports](fixtures/artifacts/).
Use case IDs only to look up inputs and label results.

Write a JSON object with `vector_set` equal to `vate-a2a-saved-admission-v1`
and a `cases` object keyed by all 33 IDs. Each case has the
[three result fields](../../docs/a2a/receiving-a-saved-admission.md#result-for-each-input).
For instance, a report within the limit but at a different price gives
this case value.

```json
{
  "reported_amount": "within_limit",
  "first_stop": null,
  "same_as_requested_amount": false
}
```

Compare your output with the [fixed expectations](expected.json).
This command uses only the Python standard library. It reads JSON,
without importing a VATE evaluator or running the submitting code.

```sh
python3 -IBS reference/a2a-admission-replay/check.py --compare my-results.json
```

The comparison rejects missing, extra or duplicate keys and differences
in values or JSON types. A match covers the submitted results for this
input set. A saved result file alone cannot show how it was produced.

## Which admission does each record cite?

In these four cases the client saved admission **R**. **R′** has the
same ID and spending limit but expires one second earlier. Both cover
the execution time. Compare each record's admission reference with R.

| Case | Completed Task's Message cites | Report cites | Result |
| --- | --- | --- | --- |
| S1 | R | R | Within limit |
| S2 | R′ | R′ | Stop at the Message |
| [S6](fixtures/exchange/shorter-in-report.json) | R | R′ | Stop at the report |
| [S7](fixtures/exchange/shorter-in-message.json) | R′ | R | Stop at the Message |

S6 reuses S2's report. S7 reuses S1's report. In both cases the Message
identifies the correct report bytes, but the two records disagree about
the admission. Checking only the Message misses S6. Checking only the
report misses S7.

Both cases stop at `selected_admission_mismatch` before comparing amounts.
Use `--detail S6` and `--detail S7` to see which checks ran.
P6 keeps S7's Message but withholds the report. The Message already
identifies a different admission, so the client can stop immediately.

## What changes across the cases?

| IDs | What changes |
| --- | --- |
| S1–S4 | S2 and S3 share a delivery. S3 changes the issuing response, saved admission and choice together. S4 has no choice |
| S5 | Only the [selected digest](fixtures/receiver/alternate-choice.json) changes from S1 to S3's value. The issuing response, stored files, byte hashes and report stay as in S1 |
| S6–S7 | The Message and report cite [different admissions](#which-admission-does-each-record-cite) |
| M1–M6, M2-plain | Price, limit boundary, tool, execution time and number of effects. M2 and M2-plain encode the same value as `"25.00"` and `"25"` |
| M7 | The [reported USD 100](fixtures/artifacts/hundred.json) exceeds the saved USD 25 cap even though the original cap was USD 120. Compare the values as decimals |
| T1–T3 | Task or context in the report, Message or retrieved Task |
| T4 | The [report](fixtures/artifacts/other-transaction.json) names another transaction on the same Task and context |
| A1–A2 | The effective operation hash or the client's original request |
| P1–P4 | Report not yet delivered, delivered, unreferenced or different from the reference. P2 reuses S1 to show the state after P1's missing report arrives |
| P5 | The [notice](fixtures/exchange/early-notice.json) dates the report one second before admission. As in P1, the report bytes have yet to arrive |
| P6 | S7's [notice](fixtures/exchange/shorter-in-message.json) arrives without the report. Compare with P1, which can wait |
| D1–D3 | Unknown digest basis, changed stored bytes or reformatted delivery |
| W1–W2 | Identical history with the response extension header omitted, or a competing placement |
| W3 | The [Card](fixtures/exchange/tenant-card.json) lists S1's URL only for tenant `other`. The request has no tenant |

Compare S1 with S5 to check whether your reader uses the saved choice.
Reconstructing the selection from the issuing response would give both
cases the same result. S5 stops at `reference_mismatch` before the
client can compare amounts.

The [unit tests](test_replay.py) also cover failures outside this input
set, including an unusable admission and an execution that began before
the verifier issued the admission.

## Check another implementation's exchange

Reproduce S1 using the same identifiers and artifacts. Supply six files
in a local directory, following the [recorded exchange](fixtures/exchange/).

| File | Contents |
| --- | --- |
| [card.json](fixtures/exchange/card.json) | Agent Card for this interface |
| [send.json](fixtures/exchange/send.json) | SendMessage request body |
| [issued.json](fixtures/exchange/issued.json) | SendMessage response containing a working Task |
| [issued-http.json](fixtures/exchange/issued-http.json) | Method, path, status and relevant headers for the POST |
| [completed.json](fixtures/exchange/completed.json) | GetTask response body, a completed Task |
| [completed-http.json](fixtures/exchange/completed-http.json) | Method, path, status and relevant headers for the GET |

Use the recorded directory first, then replace the final argument with
your own directory. Omit credentials and unrelated headers.

```sh
.venv/bin/python -IB reference/a2a-admission-replay/check.py --check-exchange reference/a2a-admission-replay/fixtures/exchange
```

The check applies the receiving rules to those six files with S1's fixed
client settings, selection and original artifacts. Extra files cannot
change that choice. It exits nonzero on a different result or an input
error. This tests the recorded messages for one scenario. It cannot
establish how a live service negotiates, authenticates or handles retries.

## Record and reopen a local exchange

[The sample sender and client](capture.py) open an ephemeral port on
`127.0.0.1`, perform the two calls and shut down. Use a new directory.
The client validates and saves the initial admission before retrieving
the Task. The Card URL is a logical audience. The example never contacts
that URL or resolves artifact URIs over the network.

```sh
work=$(mktemp -d)
.venv/bin/python -IB reference/a2a-admission-replay/capture.py "$work/order"
.venv/bin/python -IB reference/a2a-admission-replay/check.py --recording "$work/order"
```

Use `--recording` only with your own capture. It reads the six files above
and **trusts your local records** in `settings.json`, `choice.json`,
`request.json`, `original.json`, `effective.json` and `admission.json`.
It assesses the supplied report in `post.json`. To reproduce P1 then P2,
open a copy without `post.json`, add only that file and reopen the copy.
A successful read prints the decision, which can include a stop reason.
There is no expected result for an arbitrary local recording.

## What the files preserve

S1 contains the three unmodified JSON bodies from the loopback exchange
and the HTTP fields used for these checks. Port, connection details and
server clock are excluded. The simulated request, original and effective
operations and admission come from [receiver selection A](../request-binding/receiver-selection/deliveries/A/).
The report identifies this business Task and context. Other inputs
reuse the recording or introduce synthetic variations. The repeated
admission ID in S2 and S3 illustrates a mix-up.

[SHA256SUMS](SHA256SUMS) covers the input table, expectations and all
fixture files. The checker pins that manifest. Keep the source tree
together for replay. These tests are separate from the
[AL2 corpus](../../conformance/al2-vate-v0.3/corpus.json).

```sh
.venv/bin/python -B -m unittest discover -s reference/a2a-admission-replay -p 'test_*.py'
```

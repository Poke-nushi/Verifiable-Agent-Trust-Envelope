# External SUT Quickstart

This quickstart is for implementers who want to compare an external verifier
implementation against the `VATE-AL2-Verifier-Admission-v0.3` corpus.

It is an implementation review aid. It is not certification, endorsement,
production approval, or a general compatibility claim.

## Goal

An external system under test, or SUT, should:

1. Load the committed corpus index.
2. Evaluate each listed case in its own verifier runtime.
3. Emit a SUT result file.
4. Run the repository comparison command.
5. Optionally publish a conformance report, implementation report, and local
   bundle verification report.

Use `compare` for external SUT review. Use `run` only to check this
repository's committed fixtures and reference runner behavior.

If you have questions, a partial result, or a report link to share, use the
public intake thread:

- [issue #2: independent implementation / external SUT review](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/issues/2)

The issue was opened during the v0.3.0 review cycle and remains the intake
thread for the current v0.3.x corpus line.

If you are not ready to write a full adapter, start with the
[one-hour external SUT or corpus review request](external-sut-ask-1-hour.md).
It is intended for lightweight corpus review, unclear-case reports, and draft
or partial SUT result attempts.

## Inputs

Run the commands from a complete checkout or source archive. Keep
`scripts/vate_conformance.py`, `scripts/vate_inputs.py` and the complete
`scripts/_vate_conformance/` directory together with the selected corpus
and reference helpers.

Use these files as the contract surface:

- `conformance/al2-vate-v0.3/corpus.json`
- `conformance/al2-vate-v0.3/conformance-case.schema.json`
- `schemas/sut-result.schema.json`
- `schemas/conformance-report.schema.json`
- `schemas/implementation-report.schema.json`
- `docs/conformance/sut-adapter-contract.md`
- `docs/conformance/report-integrity.md`

The corpus digest in `corpus.json` identifies the exact snapshot. If the corpus
changes, publish a new SUT result rather than editing an old one in place.

For custom corpora, use regular artifact paths or JSON aliases. See
[linked-artifact migration](corpus-format.md#migrating-a-linked-artifact) before
using a corpus that selects individual files through filesystem links.

## Primary Compare Flow

Prepare your SUT result file first. The passing example is:

```text
examples/conformance/sut-results-pass.example.json
```

That example uses `artifact_mode: corpus-fixture-validation`. For cases with
`sut_inputs[]`, its `artifacts.input_artifacts[]` contains only those explicit
inputs. Status context checks always use this explicit input lane; non-status
legacy cases retain their case-derived artifact references. Digest
matching does not establish that an external SUT evaluated the bytes, and none
of these references are claimed as SUT-generated receipts.

Use a fresh output directory outside the corpus and the submission
directory for each comparison. Give the two reports distinct names.
On macOS, avoid names that differ only by case or Unicode normalization.

```bash
reports=$(mktemp -d) &&
printf 'Report directory: %s\n' "$reports" &&
python3 scripts/vate_conformance.py compare \
  --corpus-root conformance/al2-vate-v0.3 \
  --sut-results /path/to/your-sut-results.json \
  --report "$reports/compare.json"
```

Check the exit status of `compare` before using the counts. On a nonzero
exit, look for a new report. If present, check `fatal_errors` and the
individual case failures. With `--report` alone, a stopped comparison
can write its diagnosis to the report and leave standard error empty.
If the runner refused the destination, read standard error and retry
in a fresh directory. Any file already at the refused path belongs to
an earlier attempt.

An empty corpus, unreadable cases, duplicate IDs or unusable shared
inputs stop comparison before the runner reads the submission. For
example, a purchase request and its fixture receipt must name the same
principal. After reading the submission, the runner checks which
receipt each result uses. An unusable fixture selected by that mode
stops comparison before scoring. A submitted order can also reveal a
[contradiction in the purchase case](sut-adapter-contract.md#artifact-roles)
when its content matches the hash fixed by the case.

When comparison stops before scoring, all four counts are zero, `cases`
is empty and `sut_results` is absent. A zero failure count in this report
means no cases were scored. Use `fatal_errors` to decide what to check.

- For `corpus.linkage.<case_id>` or `corpus.fixture.<case_id>`, check that
  the original corpus files are still readable. Send unresolved fixture
  errors to the case author. For example, the author must restore a
  missing policy reference in a fixture before another team can compare
  its own receipt against it.
- For a version, profile or corpus digest mismatch, check which runner
  and corpus the implementation used. To compare against a different
  snapshot, run the implementation on that snapshot and submit new results.
- For an invalid top-level `artifact_mode`, correct the default before
  retrying. It determines which per-case overrides are allowed.
- For a malformed `results` array, correct the submission. Each row must
  be an object with a nonempty `case_id` from this corpus. A duplicate or
  unknown ID stops the entire comparison, even if two rows agree.
- For a permission or I/O error, restore local read access and retry
  with the same files. This applies to the submission, generated receipts
  and purchase files. For `runner input limit`, preserve the original files
  and check the [nesting limit](report-integrity.md#json-nesting-in-the-reference-runner).

Once scoring starts, an omitted result, an invalid per-case mode or
a missing required receipt fails the affected case. An empty array
leaves every case missing. A prohibited path, a difference in a submitted
result or receipt, or a skipped or errored case also counts as a failure.

A warning about an omitted comparison refers to a match between the
fixture records. Check the submitted case separately. Keep standard
error with the report.
Send the warning to the case author. If you maintain the case, add the
[explicit checks](corpus-format.md#linkage-checks) on the next revision.

## Optional Repository Fixture Sanity Check

If you want to confirm the committed repository fixtures and reference runner
before comparing an external SUT result, run:

```bash
reference_reports=$(mktemp -d) &&
printf 'Report directory: %s\n' "$reference_reports" &&
python3 scripts/vate_conformance.py run \
  --corpus-root conformance/al2-vate-v0.3 \
  --report "$reference_reports/run.json"
```

This checks the repository's committed corpus fixtures and reference runner
behavior. It is not an external SUT comparison result. If a linkage
fixture fails, inspect the case's `failures` and `actual_reason_codes`.
A case that correctly detects an expected mismatch passes.

## SUT Result Requirements

Each result entry must report:

- `case_id`
- `status`
- `outcome`
- `should_execute`
- `reason_codes`
- case-specific `checks[]` when the corpus expects them
- required `artifacts` for explicit `sut_inputs[]` or legacy-derived inputs
- `artifact_mode: generated-receipts` plus `generated_artifacts` when claiming
  that the SUT produced its own admission or post-execution receipt bytes

For artifact-backed cases, include digest-bound references. At minimum, those
references carry:

- `uri`
- `media_type`
- `digest.alg` set to `sha-256`
- `digest.value` as lowercase 64-character SHA-256 hex

For each `sut_inputs[]` entry, add one `artifacts.input_artifacts[]`
reference. Copy `artifact` to `case_artifact` and copy `role` and
`media_type` exactly. For `uri`, look up that name in the case's
`artifacts` object and copy the path string exactly.

For example, [the freshness boundary case](../../conformance/al2-vate-v0.3/cases/allow-status-fresh-at-boundary.json)
names `status_context`. Its `artifacts.status_context` value supplies the
full `uri`, `conformance/al2-vate-v0.3/fixtures/status-boundary-context.json`.
Shortening it to `fixtures/status-boundary-context.json` fails comparison.
A custom case can also use a different spelling from the resolved
manifest path. Keep the spelling from the case.

Omit unlisted expected receipts and other sibling fields under `artifacts`. Status
input references and their digest descriptors do not accept extension fields.
Status inputs contain observed facts only; expected VATE reason codes stay in
the case expectation and SUT output. A status case without `sut_inputs[]` is
invalid and does not fall back to the legacy lane. For legacy AL2 context checks,
`artifacts.verification_context[]` also binds the
context fixture back to request, receipt, transaction, runtime, and evidence
sources. For JOSE fixture cases, `artifacts.proof_artifacts[]` records the
proof package, detached payload, and trust bundle artifacts required by the
case.

The JSON Schema checks the portable shape. The `compare` command enforces the
case-dependent artifact requirements and digest matches.
For the digest-basis vocabulary used by raw artifact references, embedded
evidence-object bindings, corpus digests, and report-bundle checks, see
`docs/conformance/digest-basis.md`.

## Starter Case Check Names

For `checks[]`, `compare` matches entries by exact `name` against the selected
case's `expected.checks[]`. A result with different names may describe a
reasonable local check, but it will not satisfy the corpus comparison contract.

For the three starter cases in the one-hour review path, the required check
names are:

- `allow-valid-admission`
  - `decision.outcome`
  - `evidence.verification.result`
  - `policy.policy_version`
- `attenuate-max-amount`
  - `attenuation.original_request_hash`
  - `attenuation.effective_request_hash`
  - `attenuation.changes[0].path`
  - `a2a_metadata.admission_receipt.digest`
  - `a2a_metadata.policy_snapshot.digest`
- `deny-digest-mismatch-before-policy`
  - `decision.outcome`
  - `evidence.verification.failure_reason`
  - `policy.policy_version`

Use the case file's `expected.checks[]` as the source of truth for any other
case.

## Artifact Roles And Origin Boundary

Keep `results[].artifacts` limited to exact corpus artifacts submitted as SUT
inputs. `sut_inputs[]` is authoritative when present; an expected receipt not
listed there is comparison material, not input. Those references remain
byte-identical fixed-vector references even for an independent implementation.
Their URI and media type must also match the case declaration. Do not replace
them with a newly generated receipt digest or add receipt aliases beside
`input_artifacts`. Digest matching alone does not prove that the SUT read or
evaluated the referenced bytes.

When the SUT issues receipt output, set `artifact_mode` to
`generated-receipts` and add `results[].generated_artifacts`. Each generated
reference needs the normal `uri`, `media_type`, and digest fields. If `uri` is a
remote publication URL, also provide a relative `local_path` under the directory
that contains the SUT result so `compare` can read the bytes without fetching
the network. Absolute paths, parent traversal, symlink escapes, and files over
8 MiB are rejected. Generated admission and post-execution
references must use `application/vate-admission-receipt+json` and
`application/vate-post-execution-receipt+json`, respectively.

In generated mode, `compare` verifies the generated file's raw digest, selected
schema-aligned receipt shape checks, and a bounded semantic projection. Independent
receipt ids, verifier or issuer identity, proof packaging, human-readable
summary, and concrete generated admission links may differ where documented.
The admission-link relationship must preserve the case's intended match or
mismatch, and the post-execution `admission.uri` must equal the submitted
generated admission artifact `uri`. Decision visibility fields, ordered reason codes, fixed case clock,
request/evidence/policy/attenuation semantics, and post-execution linkage must
still match the case. Extra or unknown generated receipt roles are rejected.

A top-level `generated-receipts` default cannot be downgraded per case. To mix
the modes, keep the top-level default at `corpus-fixture-validation` and opt
selected cases into `generated-receipts`. Compare and implementation reports
record each effective case mode and aggregate mode counts.

A result that stays in `corpus-fixture-validation` shows only that the submitted
result and corpus fixture digests matched the fixed-vector comparison contract.
It does not establish that the SUT read or evaluated those bytes. A
generated-receipts pass checks additional submitted output bytes, but still does
not prove artifact provenance, controlled publication origin, source
independence, or production signature validation.

When publishing review material, include the SUT result, the generated receipt
artifacts or controlled artifact bundle, and stable maintainer-controlled URIs
where reviewers can inspect the submitted artifacts.

## Implementation Report

To write both reports in a single comparison, use a new directory.

```bash
reports=$(mktemp -d) &&
printf 'Report directory: %s\n' "$reports" &&
python3 scripts/vate_conformance.py compare \
  --corpus-root conformance/al2-vate-v0.3 \
  --sut-results /path/to/your-sut-results.json \
  --report "$reports/compare.json" \
  --implementation-report "$reports/implementation.json" \
  --conformance-report-uri "$reports/compare.json" \
  --implementation-report-uri "$reports/implementation.json"
```

When scoring stops, the runner writes only a diagnostic.
If it cannot safely create a new report, read the last line of standard
error for the current diagnostic. This includes conflicting output names
and destinations inside the submission directory, even when the
SUT result file is missing. Keep any previous implementation report with
its original comparison.

A scored comparison can replace existing reports even when a case fails.
If an input file list is unreadable, choose new destinations outside the
input directories. See [saving reports](report-integrity.md#saving-reports)
for how to handle a write error.

When `compare` writes an implementation report, it copies implementation
identity from the SUT result file. If the report is published, use stable URIs
controlled by the implementer. Keep temporary paths local.

## Bundle Verification

After generating both reports, verify the local digest chain:

```bash
python3 scripts/vate_conformance.py verify-bundle \
  --corpus-root conformance/al2-vate-v0.3 \
  --sut-results /path/to/your-sut-results.json \
  --conformance-report "${reports:?Run compare first}/compare.json" \
  --implementation-report "$reports/implementation.json" \
  --report "$reports/verification.json"
```

`verify-bundle` checks the local digest chain and reopens generated
receipts. See [report integrity](report-integrity.md#rechecking-a-saved-comparison)
for the checks available when a fixture fails under the current runner.
External signatures and publication origin require separate verification.

## Optional TypeScript Helpers

Package-private TypeScript helpers are available for implementers who want a
small example of digest descriptors, artifact references, SUT result entries,
and A2A metadata shape validation:

- `packages/vate-core-ts/README.md`
- `packages/vate-a2a-ts/README.md`

These helpers are not published SDKs, do not fetch remote artifacts, and do not
perform production JOSE/JCS signature verification.

## Publication Checklist

Before sharing an implementation report, confirm:

- the SUT result uses the same corpus digest as the comparison report;
- skipped or unsupported cases are not hidden;
- artifact references are digest-bound where the corpus requires them;
- publication URIs are stable and controlled by the implementer;
- absolute paths in the manifest and reports are intentional and safe to share;
- limitations are explicit;
- the report text does not imply certification, endorsement, production
  readiness, or compatibility with future corpus snapshots.

Share questions, draft results, final report links, or unsupported-case notes in
[issue #2](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/issues/2).
Do not paste secrets, credentials, or sensitive production data into the issue.

## Troubleshooting

For a scored comparison, start with any `sut_results` errors in
`fatal_errors`. Then check the submission in this order.

1. The SUT result `version`, `profile`, and `corpus.digest`.
2. Missing, skipped or errored cases.
3. `outcome`, `should_execute`, and ordered `reason_codes`.
4. Case-specific `checks[]`.
5. Required artifact reference presence and digest values.
6. AL2 `verification_context[]` bindings.
7. JOSE fixture `proof_artifacts[]` references.

For a case failure, inspect that case's `failures` in the report. Fix the
SUT result or implementation behavior, then rerun `compare` against the
same corpus snapshot.

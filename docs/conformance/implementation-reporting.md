# VATE Implementation Reporting

This note defines how an implementation can publish a machine-readable result for the `VATE-AL2-Verifier-Admission-v0.3` conformance corpus.

The purpose is narrow:

- identify the implementation that ran
- identify the exact corpus snapshot
- link to the conformance report emitted by the runner
- summarize passed, failed, and skipped cases
- make limitations explicit

An implementation report is not a badge, endorsement, or production-readiness statement.
It records one run of one implementation against one corpus snapshot.

## Report Shape

Implementation reports follow:

- `schemas/implementation-report.schema.json`

Example:

- `examples/implementation-report.example.json`

For a command-first external SUT path, start with:

- `docs/conformance/external-implementation-call.md`
- `docs/conformance/external-sut-quickstart.md`

The report contains the following fields.

- `implementation` - name, version, language, source, and optional commit or environment
- `corpus` - corpus name, root, case count, artifact count, digest, and manifest
- `conformance_report` - URI, media type, digest, and digest basis of the runner output
- optional `publication` and `proofs` - durable location and external proof references
- `summary` and `case_results` - the result surface a reviewer can compare across implementations

`case_results[]` is a strict projection of the conformance report cases. It
includes `case_id`, expected and actual outcome, expected and actual
`should_execute`, and `pass`.

For request-binding coverage, open the conformance report referenced by
`conformance_report.uri`. Its `request_binding_coverage.required_cases` and
`satisfied_cases` counts show how many cases required and satisfied the
contract. Use `cases[].request_binding_required` to identify those that
required it. An implementation report's pass count alone does not give
these figures.

The portable corpus shape is published separately as:

- `conformance/al2-vate-v0.3/corpus.json`
- `schemas/conformance-corpus.schema.json`

Non-reference implementations should use the corpus index to discover cases and artifacts, then publish their own conformance and implementation reports.

For implementations that do not use the reference runner directly, publish a SUT result file first:

- `schemas/sut-result.schema.json`
- `docs/conformance/sut-adapter-contract.md`

The reference runner can compare that SUT result file against the corpus and emit a standard conformance report.
Use `compare` for external SUT review. Use `run` only to check the repository's
own fixture artifacts and reference runner behavior.

Report publication and integrity guidance is published separately:

- `docs/conformance/report-integrity.md`

## Reference Runner Command

```bash
reference_reports=$(mktemp -d) &&
printf 'Report directory: %s\n' "$reference_reports" &&
python3 scripts/vate_conformance.py run \
  --corpus-root conformance/al2-vate-v0.3 \
  --report "$reference_reports/run.json"
```

The runner writes a conformance report using
`application/vate-conformance-report+json`.

`run` is a repository fixture / reference-runner integrity check. It must not be
cited as an external implementation conformance claim.

## External SUT Implementation Report

An implementation report includes a digest of the conformance report and a digest of the corpus snapshot.
The runner records `conformance_report.digest_basis=json-sorted-no-whitespace`
for its canonical JSON digest.
The corpus digest is computed over the sorted `corpus.manifest` array.
Each manifest entry records a POSIX `/` path and the artifact's raw file SHA-256 digest.
Paths are checkout-relative for internal files, as in the bundled corpora,
and resolved absolute for external files in custom corpora. See the
[source-path rules](corpus-format.md#reference-runner-source-paths) for migration
and the local path information included in shared records.
The committed `corpus.json` uses the same manifest and digest basis.
When the runner scores a submission, the conformance report also records
`sut_results.digest` using the same `json-sorted-no-whitespace` basis.

Check the exit status and the conformance report's `fatal_errors` before
collecting scores. If [comparison stops before scoring](external-sut-quickstart.md#primary-compare-flow),
`compare` omits `sut_results` and issues no implementation report.
Invalid submission timestamps or implementation metadata can still
produce per-case results with an overall `fail`. The implementation
report gives the status. The conformance report explains the error.
Check the submission before sharing these reports. Invalid timestamps
or implementation metadata also fail the
[submission check in the saved bundle](report-integrity.md#rechecking-a-saved-comparison).

Collect only the outputs of the current invocation. The
[comparison guide](external-sut-quickstart.md#implementation-report)
shows how to keep runs separate.

To publish an implementation report for an external SUT comparison, use
`compare` with `--implementation-report`:

```bash
reports=$(mktemp -d) &&
printf 'Report directory: %s\n' "$reports" &&
python3 scripts/vate_conformance.py compare \
  --corpus-root conformance/al2-vate-v0.3 \
  --sut-results examples/conformance/sut-results-pass.example.json \
  --report "$reports/compare.json" \
  --implementation-report "$reports/implementation.json" \
  --conformance-report-uri "https://example.invalid/vate/reports/vate-sut-compare-report.json" \
  --implementation-report-uri "https://example.invalid/vate/reports/vate-sut-implementation-report.json" \
  --publication-controlled-origin "https://example.invalid" \
  --publication-immutability versioned_url
```

The implementation identity is copied from the SUT result file when `compare`
generates the implementation report. `verify-bundle` checks the four required
identity fields and any copied `source`, `commit`, or `environment` against that
SUT result. Other implementation annotations may be report-specific. For a
reference run without a SUT result, identity comes from the command-line options.

For external SUT comparisons, the implementation report records the submitted
SUT result and comparison output. It does not independently prove that the SUT
generated every output artifact referenced by the SUT result. The SUT result's
`artifacts` block records explicit `sut_inputs[]` or legacy case-derived input
references matching submitted corpus fixture digests; an unlisted expected
receipt is not an input. That match does not establish runtime evaluation.
Receipt outputs belong under
`generated_artifacts` with `artifact_mode: generated-receipts`. Compare reports
and their implementation reports carry each effective case mode and aggregate
`artifact_mode_counts`. When
artifact provenance matters, publish those generated files or a controlled
artifact bundle alongside the reports and identify the maintainer-controlled
origin in the publication metadata.

To verify that the local report bundle is still tied together, run:

```bash
python3 scripts/vate_conformance.py verify-bundle \
  --corpus-root conformance/al2-vate-v0.3 \
  --sut-results examples/conformance/sut-results-pass.example.json \
  --conformance-report "${reports:?Run compare first}/compare.json" \
  --implementation-report "$reports/implementation.json" \
  --report "$reports/verification.json"
```

Do not put a self-digest of the implementation report inside the same JSON
object. If a report digest or signature is needed, publish it as an external
manifest or detached proof and reference it from `proofs[]`.

## Review Use

For early interop review, a useful report should answer:

- did the implementation produce the expected `allow / attenuate / deny` outcomes
- did it expose the expected execution gate through `should_execute`
- did it emit the expected ordered reason codes and primary reason projection
- did it preserve machine-readable attenuation fields
- did it fail closed for stale, revoked, replayed, mismatched, or untrusted inputs
- did it validate post-execution linkage

For an unsupported case, report `status: skipped` in the SUT result
and explain the limitation. The runner includes skipped cases in
`summary.failed` and reports their count in `summary.skipped`. For example,
75 passes and one skip give 76 total, one failed and one skipped.
The implementation report status is `fail`. To identify the skipped case,
read its `failures` in the conformance report.

## Comparison Boundary

Two reports are comparable only when they use the same:

- `profile`
- corpus digest
- case set
- expected reason code vocabulary and primary reason projection rules

For independently published reports, check that each implementation
provides its own [minimum publication package](report-integrity.md#minimum-publication-package).
Verify each report against its own submitted results and artifacts.

If the corpus changes, publish a new report rather than editing the old result in place.

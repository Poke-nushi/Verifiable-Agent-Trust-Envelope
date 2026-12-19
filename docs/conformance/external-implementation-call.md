# External Implementation Call

## Status

This is a short call for independent implementation review of the
`VATE-AL2-Verifier-Admission-v0.3` discussion-draft corpus.

It is not a certification program, endorsement process, production approval, or
official compatibility claim.

If a full SUT adapter or implementation report is too much for a first pass,
start with the
[one-hour external SUT or corpus review request](external-sut-ask-1-hour.md).
Partial, failing, or critical review notes are useful when they identify where
the corpus, reason codes, artifact bindings, or report path are unclear.

## What We Are Asking For

The useful next evidence is one non-reference verifier run against the current
AL2 v0.3 corpus snapshot.

For a useful early review, an implementer should publish three things:

1. a SUT result file;
2. generated artifacts or a controlled artifact bundle;
3. an implementation report.

The SUT result file lets this repository run `compare`.
The generated artifacts or bundle let reviewers inspect separately submitted
receipt bytes instead of inferring receipt generation from corpus references.
The implementation report ties the run to one implementation, one corpus
snapshot, and one comparison report.

Use `artifact_mode: generated-receipts` for cases where the implementation
issues its own receipt bytes. For cases with `sut_inputs[]`, keep
`results[].artifacts.input_artifacts[]` limited to that explicit list. Legacy
cases retain their case-derived input references. Put separately generated
outputs under `results[].generated_artifacts`. A
`corpus-fixture-validation` result remains
useful fixed-vector evidence, but it is not generated-receipt evidence.

## Where To Send Questions Or Results

Use
[issue #2](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/issues/2)
as the public intake thread for external SUT review.

That issue is appropriate for:

- questions about how to shape a SUT result file;
- links to draft or final SUT results;
- links to generated artifacts or a controlled artifact bundle;
- implementation report links;
- failed, partial, skipped, or unsupported-case reports;
- review comments on unclear corpus cases, reason codes, artifact binding, or
  report fields.

A passing report is not required for useful review. A partial report is useful
when it identifies the corpus snapshot, attempted cases, limitations, and
which artifacts were produced by the SUT.

Do not paste secrets, private credentials, or sensitive production data into
the issue. When publishing review material, use stable URIs controlled by the
implementer. Keep temporary paths local.

## Minimum Package

Use these files and formats:

- `conformance/al2-vate-v0.3/corpus.json`
- `schemas/sut-result.schema.json`
- `schemas/conformance-report.schema.json`
- `schemas/implementation-report.schema.json`
- `docs/conformance/external-sut-quickstart.md`
- `docs/conformance/report-integrity.md`

At minimum, include:

- implementation name, version, language, and source or stable reference;
- corpus digest from `conformance/al2-vate-v0.3/corpus.json`;
- result entries for the corpus cases the implementation attempted;
- ordered reason codes and `should_execute` values;
- digest-bound artifact references for receipt, context, and proof-package
  cases where the corpus requires them;
- `generated_artifacts` with locally readable bytes for each case claimed under
  `generated-receipts` mode;
- limitations for skipped, unsupported, or intentionally unimplemented cases.

## Compare Flow

Prepare a SUT result file and run:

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

Start each comparison in a fresh output directory. Check the exit status
and [any new report](external-sut-quickstart.md#primary-compare-flow).
A stopped comparison can leave earlier reports untouched. Once this
comparison produces both reports, verify them in the same shell:

```bash
python3 scripts/vate_conformance.py verify-bundle \
  --corpus-root conformance/al2-vate-v0.3 \
  --sut-results /path/to/your-sut-results.json \
  --conformance-report "${reports:?Run compare first}/compare.json" \
  --implementation-report "$reports/implementation.json" \
  --report "$reports/verification.json"
```

Use stable URIs controlled by the maintainer when publishing
reports for external review.

## Review Questions

Useful feedback includes:

- whether the corpus cases are clear enough to implement without reading the
  Python reference runner as the primary specification;
- whether `allow`, `attenuate`, and `deny` outcomes are reproducible from the
  corpus data;
- whether reason codes are specific enough for negative cases;
- whether artifact and digest requirements are practical for external SUT
  outputs;
- whether post-execution linkage checks are understandable and implementable;
- whether any wording implies certification, endorsement, production readiness,
  or official adjacent-protocol adoption.

## Claim Boundary

A passing `compare` report means one submitted SUT result matched one corpus
snapshot under this repository's comparison rules.

It does not mean the implementation is production-ready, endorsed, certified,
generally compatible, or compatible with future corpus versions.

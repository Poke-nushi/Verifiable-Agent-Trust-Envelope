# VATE Report Integrity Guidance

## Status

This note defines the publication and integrity guidance for AL2 v0.3 SUT
results, conformance reports, and implementation reports.

It is not a production signature profile. It gives reviewers enough information
to decide whether one published report is durable, attributable, and tied to the
same corpus snapshot.

## Threats

Report reviewers should assume these failure modes:

- a report was edited after it was generated
- a passing report points to an older or different corpus snapshot
- an implementation identity is copied from another project
- a mutable URL is later replaced with different results
- a conformance report is separated from the SUT result or implementation report
- a result presents its required evaluated corpus fixture references as if they
  proved receipt generation
- a `generated-receipts` result points at bytes that were not locally checked
  against the submitted digest and bounded receipt semantics

## Minimum Publication Package

For an independent implementation review, publish these artifacts together:

- the SUT result file matching `schemas/sut-result.schema.json`
- the SUT-produced artifacts or controlled artifact bundle referenced by the
  SUT result
- the comparison conformance report matching `schemas/conformance-report.schema.json`
- the implementation report matching `schemas/implementation-report.schema.json`
- the corpus digest and, preferably, the exact `corpus.json`
- any detached proof or release signature used by the implementer

In the SUT result, `artifacts` records explicit `sut_inputs[]` or legacy-derived
references whose digests match exact corpus fixtures submitted as evaluated
inputs. An unlisted expected receipt remains comparison material. Digest matching
does not prove runtime evaluation. Receipt output submitted by the SUT belongs in `generated_artifacts` under
`artifact_mode: generated-receipts`. Include each generated file beside the SUT
result; use `local_path` for local comparison and a stable `uri` for publication.

The implementation report should reference the conformance report through
`conformance_report.uri` and `conformance_report.digest`.

## Bundle Verification

To check the local digest chain after [generating both reports](external-sut-quickstart.md#implementation-report),
stay in the same shell. Use the same SUT result file as in `compare`.
For a saved bundle, set `reports` to its directory and use the filenames
from that comparison. Write the verification result to a fresh directory.

```bash
verification=$(mktemp -d) &&
printf 'Verification directory: %s\n' "$verification" &&
python3 scripts/vate_conformance.py verify-bundle \
  --corpus-root conformance/al2-vate-v0.3 \
  --sut-results /path/to/your-sut-results.json \
  --conformance-report "${reports:?Set reports to the comparison directory}/compare.json" \
  --implementation-report "$reports/implementation.json" \
  --report "$verification/verification.json"
```

The output follows:

- `schemas/report-bundle-verification.schema.json`

The verification report includes top-level `status: "pass"` only when every
local bundle check passes. `status: "fail"` means at least one digest, corpus,
summary, implementation, or case-projection check failed.

For external SUT comparison bundles, `verify-bundle` checks:

- the committed corpus index digest and manifest against the recomputed corpus
- the corpus index version, profile, name, root, case-schema path, and digest
  basis against the recomputed canonical identity
- the corpus index `summary.artifact_count` against the recomputed manifest
  length
- the non-empty canonical case set against `corpus.json`, with duplicate,
  missing, and unknown case ids rejected
- the conformance report corpus digest against the recomputed corpus
- the conformance and implementation report envelopes against the
  dependency-free required-field and type contract
- each report's corpus `artifact_count` against the recomputed manifest length
- complete conformance-report coverage of the canonical case set and summary
  counts derived from the reported case results
- conformance case internal consistency: passing cases must carry matching
  expected and actual projections with an empty `failures` array, while failed
  cases must carry at least one failure; primary reason codes are derived from
  their corresponding reason-code arrays
- the SUT result's `corpus.profile` against the active profile and its
  `corpus.digest` against the recomputed corpus
- the conformance report SUT result digest against the supplied SUT result file
- the implementation report's `name`, `type`, `version`, `language`, and copied
  optional `source`, `commit`, and `environment` against the submitted SUT
  identity; other implementation annotations may differ between reports
- each conformance case's actual outcome, execution decision, reason-code
  projection, artifact mode, and non-completed state failure against the
  supplied SUT result
- the implementation report conformance report digest against the supplied
  conformance report file
- the implementation report summary, status, and case projection against the
  conformance report
- the implementation report corpus case count and case-result coverage against
  the canonical case set
- the conformance and implementation report effective artifact mode counts
  against their per-case modes and the supplied SUT result
- for `generated-receipts` cases, the local generated receipt digests, bounded
  receipt semantics, and post-execution linkage

For a reference run, omit `--sut-results`. The conformance report omits
`sut_results`, the implementation report omits `artifact_mode_counts`,
and neither report includes per-case `artifact_mode` fields. If any of
these fields appear, `verify-bundle` requires `--sut-results`.

The command still verifies the corpus, complete canonical case coverage,
summary arithmetic, conformance report, and implementation report chain.
An internally consistent conformance report may contain failed cases and still
form a valid bundle; bundle integrity does not convert a failed comparison into
a passing conformance result.

For example, a wrong outcome in the submitted row can yield a failed
comparison whose saved files still verify. A generated receipt with
the wrong reason codes fails both checks, even if its bytes have stayed
the same. Inspect `sut_results.generated_artifacts.<case_id>` to see
whether the digest, the receipt contents or both failed.

For cases requiring request binding, the recomputed binding assessment must
succeed and match the saved assessment even when another comparison fails.
For an external comparison, supply the saved SUT result with exactly one
row per required case. A `request_binding.<case_id>.recomputed` failure can
mean that the saved assessment was reproduced but the required binding
was never established. Check `details` before investigating file changes.

If a case does not request binding, supplying `request_binding_artifacts`
fails that comparison. The case stays outside the binding counts. An older
report may include a null assessment for this error. The verifier accepts
that entry only when the supplied row reproduces the recorded error.

`verify-bundle` is a local digest-chain verifier. It reads the files supplied on
the command line and compares their canonical JSON digests, corpus digest,
manifest, summaries, and case projections. It does not fetch arbitrary remote
URIs, prove that a URI is maintainer-controlled, or verify external signatures.
For a submitted result, it checks that the report reflects the supplied
rows. It also rechecks generated receipts and recomputes required purchase
bindings as described above. It does not rerun the external SUT or rescore
the submitted rows. Use `compare` for a new assessment.

## Rechecking a Saved Comparison

Keep the original corpus, manifest, submitted files, reports, verification
output and runner source tree together. Record the exact commit and
SHA-256 of `scripts/vate_conformance.py` and its helpers, including
`scripts/vate_inputs.py` and each module in `scripts/_vate_conformance/`
when present. The [artifact label](artifact-versioning.md#comparing-results-across-runner-revisions)
alone cannot identify the runner. To reproduce the original assessment,
use that version with those inputs. Save a new verification result and
standard error separately.

For a `corpus_index.identity` failure, check whether the saved index
uses an [older directory name](corpus-format.md#opening-a-corpus-by-another-name).
A directory alias can explain a name difference even when the corpus
digest matches. Check the other fields before attributing the failure
to the name.

A `corpus.manifest[...]` failure can identify a case definition missing
from the [manifest](corpus-format.md#digest-basis). An older digest alone
cannot establish which version of an unlisted definition was used.
Recover the original case files before trying to reproduce that result.

For a `corpus.linkage.<case_id>` failure, read the diagnostic and
inspect the original case and receipts. A missing `linkage_checks`
list can invalidate the case even when the receipts agree. Check the
admission receipt's reason order against its own decision. If the
case lists checks but omits the effective request hash comparison,
an earlier runner could report a match despite different hashes.
Neither finding alone establishes that a saved file changed or that
the submitter made an error.

For an `al2_context.<case_id>.correspondence` failure in a case without
`sut_inputs`, compare the [evidence type selected by the check](corpus-format.md#al2-context-to-receipt-correspondence)
with the type selected by the context's `source`. A digest match can
identify the exact context file even when the two selections disagree.

A `corpus.fixture.<case_id>` failure identifies an unusable comparison
input in an admission case. Even if a case file is missing, the runner
checks the submitted artifact mode, available generated files, their
digests and receipt structure. When both references are present it also
checks the admission URI. Look for `sut_results.generated_artifacts.result_0`
for the first submitted row if the case cannot be identified. The details
distinguish a changed file from a comparison the runner could not perform.

For example, an older `run` report may record a failed JOSE test because
the case declared the wrong proof outcome or failure reason. The current
runner checks that declaration against the fixture even when the case
requests no individual proof checks. To reproduce the earlier result,
use the original runner and snapshot. To use the case for a new comparison,
resolve the discrepancy first.

If `sut_results.json` fails, the runner could not read the supplied
submission. The verification report omits `artifacts.sut_results` and
cannot confirm the submission digest. Preserve the saved reports and
check the file and the reader limit. Without a readable submission and
a `results` array, the runner cannot tell which purchase rows are missing.
If one row is missing from a readable list, it can still check the others.

If `sut_results.envelope` fails, follow the reported field path. The
runner checks the submitted timestamp, implementation identity, corpus
profile and the shape of supplied artifact references. Each row needs
`status`, `outcome`, `should_execute` and `reason_codes` in the
[SUT result format](sut-adapter-contract.md#sut-result-shape). A row
with status `skipped` or `error` can record a failed comparison in an
intact bundle.

Top-level and per-row `limitations` must be arrays of nonempty strings when present.
Omit `checks` or supply an array. Each entry needs a nonempty `name`,
a boolean `pass` and, if present, nonempty string `details`. An extra
check may report `false`. Only `compare` grades the required checks.

For `implementation_report.envelope`, check the optional `publication`
object and [proof references](#optional-proof-references) against the
[implementation report schema](../../schemas/implementation-report.schema.json).
The runner also applies its RFC 3339 timestamp rules to
`publication.published_at`, allowing zero to six fractional digits.
In a comparison, every entry in `cases` and `case_results` needs an
`artifact_mode`. Older files can fail these checks even when their
digests still match.

Earlier versions could issue scores for duplicate or unknown result
rows, an invalid default mode, or a mismatched version, profile or
corpus digest. A new comparison stops before scoring those submissions.
`verify-bundle` reports the row error under `sut_results.results.structure`
and still checks available generated receipts by row. A local read error
can also stop a new comparison. Restore access before comparing again.
Verifying an older report does not recalculate the scores.

For a purchase case, check for read errors first. A failure under
`sut_results.request_binding_artifacts.read` concerns the submitted files.
A `corpus.fixture.<case_id>.read` or `corpus.linkage.<case_id>.read`
failure concerns a corpus file, including in a reference run.

For a saved external comparison, also check `corpus.manifest[...]` and
`corpus.fixture.<case_id>` for read errors. An unreadable original order
in the corpus can appear there without a separate `.read` entry. The
submitted order can still pass recomputation from its own files. Restore
access and rerun the check before treating a corpus digest mismatch as
evidence that the files changed.

If a corpus read fails, recheck every purchase that needs that file.
The runner applies the failure to those purchases even if a different
case encountered it or another name points to the same file. A purchase
that uses a separate copy can still pass its individual checks.

A filesystem link in a path written in the case to select an artifact is a
different condition. This includes a shared parent in an absolute path.
It invalidates the shared corpus selection before case evaluation, even if
a generated-receipts submission would not consume that fixture receipt.
`run` and `compare` stop without scoring any cases, `index` refuses to rebuild,
and `verify-bundle` fails the corpus check. JSON artifact aliases and links
used only to locate the checkout or corpus retain their meaning. If the bundle
check identifies a link selecting a corpus artifact, ask the case author to
correct that selector. See
[artifact migration](corpus-format.md#migrating-a-linked-artifact).

An invalid source-path origin also stops scoring and fails the saved bundle's
corpus check. Ask the case author to use checkout-relative paths for internal
files and real absolute paths for external files. A relative selector must
stay inside the checkout. The diagnostic identifies the case and field to
change; use the same migration steps before creating new reports.

For a local access error, restore access and retry with the original files.
For a symbolic link in submitted purchase files, restore the original regular
file at the expected path and verify the bundle again. If you need a copy,
ask the case author for a corpus input or the submitter for a submitted file.
Migrating a corpus selector can change the corpus digest; retain old records
with their original version and follow the migration steps for new results.

The binding assessment can stop at the first unmet requirement.
For example, a generated receipt with the wrong digest can stop the
assessment before it reaches a missing member of the submitted manifest.
When the assessment reports a missing file, look for the receipt or
manifest role, or the member name. Check that file against the original
snapshot. Further problems can appear after you restore it.

Older failure messages can include the original directory or operating
system text. A difference in that text alone can make the saved and
recomputed assessments differ, even with an identical copy.

Then inspect `request_binding.<case_id>.recomputed` in the verification
report. Read `details` together with `actual.assessment` and `actual.failures`.

- A purchase can have a successful assessment and still fail this check.
  If another case could not read a shared corpus input later in the same
  verification, the runner keeps the earlier assessment and records the
  read failure in `actual.failures`. It excludes the purchase from the
  recomputed count of satisfied cases.
- If the assessment is null, the runner could not establish a result.
  Check the failure before comparing assessments. For example, a digest
  mismatch on any input declared in `sut_inputs` can stop evaluation,
  even when the purchase needs only the order. Reproducing the same
  failure does not establish binding.
- If the assessment was reproduced but binding failed, check the original
  report. When the same corpus inputs were already invalid at the time
  of a reference run, ask the case author to review the fixture.
- If the assessment differs, compare the supplied files with the saved
  snapshot. A changed corpus request can disagree with an unchanged
  submitted receipt. The assessment alone cannot identify which file
  changed.

`invalid corpus inputs` identifies a problem the runner found in the case.
A submission error can appear alongside it. For example, a missing
result row and a damaged corpus request require separate repairs.

The runner can flag a selected input whose bytes differ at the same path
in the saved and current manifests. The saved manifest must match the
corpus digest in both reports. The comparison can identify a changed file
even if its current JSON cannot be parsed or the purchase still checks
out. For a reference run, check the purchase manifest and the members
it names as well. Recover changed files from the original snapshot and
retry. The absence of a file name in `details` does not establish that
the file is unchanged.

Both receipt modes use the corpus request. The runner can check that
request even if a missing or duplicate row prevents it from selecting
a receipt. Fixture mode uses the corpus admission receipt. Generated
mode uses the submitted admission receipt.
A damaged fixture receipt can therefore fail the bundle while the
generated purchase still checks out, unless the case separately requires
that fixture as a submitted input reference.

A damaged title, `linkage_checks` entry or expected result still fails
the bundle. The runner can independently check whether the purchase
files reproduce the saved assessment if the case ID is unique and the
case still identifies the required contract and inputs. If the case or
those selectors are missing, the runner cannot infer the requirement
from the saved assessment. Other cases retain their own checks.

If the author corrects a fixture, generate a new index and a separate set
of results for the revised corpus.

When exchanging custom cases with a team using v0.7.0, use
`"artifact": "admission_receipt"` in the `admission_digest` check.
That runner can resolve an alias or path to the fixture admission even
when a submitter supplies a newly issued pair. This can reject a valid
pair during comparison or bundle verification. Confirm the selector
identifies the same admission object before changing it. Preserve the
original bundle. Rebuild the index, submit results for the new snapshot
and regenerate both reports. A selector change alone does not require
reissuing the receipt pair.

## JSON Nesting in the Reference Runner

For reproducible checks across Python versions, the runner reads up to
800 nested objects and arrays in an input document. The outer container
counts as one. The purchase contract keeps its own depth limit of 64.
An index adds two levels around a case. The runner allows for that
structure when it reads the index, just as it allows for the levels
added by saved reports. A submission or generated receipt that exceeds
the runner's input limit stops comparison without a score. Keep the
original runner and input files with historical reports that exceed
these limits. Trimming an extension can change the digest.

## Saving Reports

Omit unused CLI options. An empty or whitespace-only string stops the
command before it prepares files. The runner preserves surrounding
whitespace in other values. Strings in exchanged JSON follow the schema's
length rules.

Choose a fresh directory outside the corpus and submission directories.
For repeat runs, use an empty file or an earlier output of the same kind
and version. For example, `run` and `compare` can update a conformance
report. Give `verify-bundle` a separate verification report path.
If the runner refuses a destination, it preserves any file there.
For example, if a generated receipt is missing, `verify-bundle` can
leave an earlier successful result in place. Check the exit status and
retry with a new output path to save the current diagnostic.
For `compare`, standard error tells you whether scoring stopped or
completed before the refusal. A stopped comparison also prints the
diagnostic if it cannot save it. Retry with a new path before using
a report.

### Protected inputs and copied submissions

If the runner refuses to replace a file or you are verifying a copy,
check which paths it reserves.

The runner reserves input names from cases, purchase manifests, the
previous index and JSON files in the corpus, including dangling JSON
links. The file scan does not descend into linked directories. Keep
other copies of your inputs separate from the output directory.

When you verify a copy, `verify-bundle` reserves the original submission
path recorded in the conformance report. A matching copy identifies
relative member names to protect under both directories. For generated
receipts, the runner reserves local relative names in both `local_path`
and `uri`, even for missing or empty files. A damaged `local_path`
still fails the read. Only an omitted `local_path` allows the runner
to read the file named by a relative `uri`.

A directory name such as `.` cannot identify a receipt. A URI such as
`urn:example:receipt` can identify a local file only if that literal
name points to a nonempty regular file. If neither field identifies
a local file name, save diagnostics outside both the original and
copied submission directories.

For a symlink to the SUT result file, the directory containing the
link supplies the base for those names. Earlier reports that recorded
only the link target may lack that base. Keep outputs outside both
directories.

Supply the complete copy for verification. The original submission can
be offline. If the submitted list is missing or its digest has changed,
even at the same path, save the diagnostic outside the recorded directory.
The saved implementation report's corpus manifest protects earlier
inputs after a case is removed and the index is rebuilt.

If a file list is unreadable or incomplete, choose a new report path
outside the affected directories. For example, if a case names a policy
file in `sut_inputs` but its path in `artifacts` is missing or empty,
the runner preserves the earlier report. The same applies when a
check selects an alias whose value is no longer a usable file name,
including a directory in place of a file.
Use the new path to inspect the diagnostic and the results for other
purchases.

Even a skipped row with a missing receipt reference can prevent
replacement of an existing report in another directory. A misspelled
receipt role or a missing reference can hide the name of a receipt or purchase
manifest. The runner protects both the original and copied submission
directories in that situation. An empty `generated_artifacts` object
is valid when the case requires no receipts. Use a separate output
directory if a purchase manifest points to the submission directory itself.

### Rebuilding an index or replacing a report pair

The only output allowed inside the corpus is its own `corpus.json`.
To repair a damaged index, preserve the earlier snapshot with its
reports, check the source files and [regenerate the index](corpus-format.md#freshness-rule)
at that regular file path. An index symlink and its target are protected
from replacement.

`run` and `compare` use the same manifest for both reports. If the
manifest is incomplete, neither command replaces existing reports or
issues an implementation report. The same protection applies when
`run` stops before evaluating any cases, for example because a required
`sut_inputs` entry is missing. A completed reference run can still save
a report pair for a failed check.

To save a diagnostic, retry with a new `--report` path outside the
input directories. For `run`, supply only `--corpus-root` and `--report`.
For `compare`, also supply `--sut-results`. If a case file is unreadable,
`run` can refuse an existing `--implementation-report` path before
writing the diagnostic.

If a required corpus input cannot be read, `run` also preserves existing
reports and withholds the implementation report. Per-case diagnostics can
still be available; check `fatal_errors` before using them. The runner
excludes every purchase that needs the unreadable file from
`request_binding_coverage.satisfied_cases`, including purchases it assessed
earlier in the run. Restore the file and rerun before using the results.
A link used to select a case artifact instead stops the whole run before
evaluating cases, regardless of the selected artifact mode. Both conditions
preserve existing reports, but they require different repairs.

When both reports are requested, the runner prepares both before
replacing either one. If the second write fails, the runner attempts to restore
the first report or remove it if it was new. Check standard error for
the recovery path if restoration fails. After an interruption, keep the
previous bundle and run `verify-bundle` before using a new pair. Give
concurrent runs separate directories.

## Controlled Origin

An implementation report should be hosted under an origin or repository
namespace controlled by the implementation maintainer.

Acceptable early-review examples include:

- a release asset in the implementation repository
- a versioned URL under the implementer's domain
- a content-addressed object with a stable maintainer-controlled index
- a signed git tag that contains the report bundle

Avoid using local paths, temporary upload URLs, paste sites, or mutable files as
the only report location.

## Optional Proof References

The `proofs[]` block in `schemas/implementation-report.schema.json` can point to
an external proof for the report or containing release bundle.

Supported proof reference labels are:

- `detached_jws`
- `signed_git_tag`
- `sigstore_bundle`
- `other`

The v0.3 repository does not verify those proofs. It only records where a
reviewer can find them and what artifact they are intended to cover.

## Verification Checklist

A reviewer should check:

- `implementation.source` and `publication.controlled_origin` identify the same
  maintainer or an explicitly delegated publisher
- `implementation.commit` points to an immutable implementation revision when
  source is public
- `corpus.digest` matches the corpus snapshot used by the report
- `conformance_report.digest` matches the fetched conformance report under the
  stated `conformance_report.digest_basis`
- skipped, errored, or unsupported cases are visible in the report
- limitations are stated rather than hidden in prose outside the report

## Claim Boundary

A durable passing report means one implementation matched one corpus snapshot.

It does not imply production readiness, independent security review, future
profile compatibility, or any right to make a broader conformance claim.

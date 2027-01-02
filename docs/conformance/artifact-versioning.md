# Conformance Artifact Versioning

## Status

This note defines how date-stamped conformance artifact identifiers are used
for the v0.3 AL2 discussion-draft profile.

## Current Decision

The active conformance artifact line on `main` is **`2026-09`**.

Four identifiers remain deliberately separate:

- repository release: GitHub discussion-draft pre-release `v0.8.0`
- AL2 profile: `VATE-AL2-Verifier-Admission-v0.3`
- active machine-readable artifact line: `2026-09`
- exact corpus snapshot: the manifest digest in
  `conformance/al2-vate-v0.3/corpus.json` and generated reports

The date label identifies a compatibility line for machine-readable contracts.
It is not the publication date, not the date on which a fixture was edited,
and not a production-readiness claim. Deterministic scenario timestamps such
as `2026-07-01T00:00:00Z` may remain in current fixtures because they are test
inputs, not artifact-line identifiers.

The `2026-09` line supersedes the active `2026-07` exchange contract on
`main`. The profile identifier remains v0.3 because the verifier-admission
semantics and claim boundary have not been broadened. The artifact line changes
because the SUT input contract, generated-receipt mode, status evidence
bindings, report formats, and bundle checks are materially different from the
archived v0.3.2 contract.

The tagged `v0.4.0` snapshot remains fixed at 76 cases, 216 manifest artifacts,
and corpus digest
`sha-256:b2a281e372b2e1d6b49be219c715fa69c0b2be237d29a6e1f0dda9c0659b6130`.
The tagged `v0.4.1` snapshot contains 76 cases, 217 manifest artifacts, and
corpus digest
`sha-256:02da4ca9257547872ecbcce9728b8bb256afd2f77676d5daef89fd6c831b2bb0`.
The added artifact supplies VATE-local replay state for the AP2-style replay
case. This fixture hardening preserves the `2026-09` exchange contract and does
not relabel the tagged snapshot or claim AP2-native consume-once validation.

The `v0.5.0` snapshot contains 76 cases, 217 manifest artifacts, and
corpus digest
`sha-256:9f16ca68c32e57ee79a0c4080310fe90b63f337bbe827cad6b1017acc2b1a14e`.
It clarifies the terminal-denial comparison boundary and the allow case's
context-binding requirements. Case-file prose participates in the raw-file
manifest, so these wording changes produce a new snapshot digest. Case IDs,
expected outcomes, reason codes, required artifacts, and the `2026-09` exchange
contract remain unchanged. Existing results remain tied to their recorded
commit and digest; do not replace those pins with the current digest.

The `v0.7.0` AL2 corpus keeps those 76 cases and 217 manifest artifacts
with digest
`sha-256:1bd35f100ccc6584ddfdf59122ba377606dbe929b219099f0fa1008b6aa0f5f1`.
Its case schema rejects trailing line breaks in digest strings. That schema is
part of the raw-file manifest, so the correction changes the corpus digest
without changing case IDs, expected outcomes, the AL2 profile, or the `2026-09`
artifact line. The separate request-binding corpus has digest
`sha-256:48859e14eb7d61c0fc14b038562cd2965dcfb993752210309348ef6d3b0ebe93`.

The `v0.8.0` AL2 corpus snapshot has 76 cases, 217 manifest artifacts and digest
`sha-256:af6c5a7b5227d1c3769b4b9ea67a45f63a460c40c8cb64f2f1f769b2e91f18e0`.
The [issued metadata](../../examples/a2a/metadata-admission-issued.json)
now points to the same narrowed admission as the post-execution example.
[`attenuate-max-amount`](../../conformance/al2-vate-v0.3/cases/attenuate-max-amount.json)
checks the reference against the receipt's JSON content. Both current
submission examples identify this snapshot. Their receipt digest still
covers the original file bytes. Keep earlier submissions with their own
corpus and reports. A different corpus digest stops comparison before scoring.

## Comparing results across runner revisions

The reference runner keeps `2026-09` for the linkage corrections. The
report and submission formats, digest rules, required evidence and
expected outcomes of the bundled cases are unchanged. A linkage success
already required the admitted and executed requests to match. The runner
now checks that relationship even when a custom success case omits the
hash comparison.

The label alone cannot tell you which comparisons a runner performed.
For example, an older runner could report a match for two different
hashes. The current runner stops before scoring that fixture. It also
enforces the existing requirement for at least one `linkage_checks`
entry in a linkage case. A duplicate submission row can now stop the
whole comparison before any scores are recorded.

Keep the exact runner revision, its source files and the original inputs
with the reports. Use that revision to reproduce the original assessment.
Record a [new check](report-integrity.md#rechecking-a-saved-comparison)
separately, including the revision that performed it.

## Historical `2026-07` Validation Lane

The `2026-07` line remains the historical contract for the archived v0.3.2
snapshot and evidence produced against it. Do not relabel old Pulse, AlgoVoi,
AEE, release, DOI, tag, or digest records as `2026-09`.

Validate a historical `2026-07` result with the exact recorded tag or commit
and the schemas from that source snapshot. For the archived public anchor:

```bash
git worktree add --detach ../vate-v0.3.2 v0.3.2
cd ../vate-v0.3.2
python3 scripts/check_repo.py
python3 scripts/vate_conformance.py compare \
  --corpus-root conformance/al2-vate-v0.3 \
  --sut-results /path/to/recorded-2026-07-sut-results.json \
  --report /tmp/vate-v0.3.2-compare.json
```

The current `2026-09` schemas are not a migration tool for historical
artifacts. They intentionally reject a `2026-07` result presented as a current
artifact. This prevents an old result from being mistaken for evidence against
the current corpus contract.

The repository's Pulse starter is a special historical fixed-pin lane. In a
full-history checkout, its checker replays the recorded VATE commit and runs
the historical negative probes. In a source archive without `.git`, the
repository sanity check verifies the starter's committed 12-path closure but
reports the history-dependent replay as not run.

## What The Active Label Covers

The `2026-09` label is used by current:

- conformance corpus, SUT-result, conformance-report, implementation-report,
  and report-bundle contracts
- status-context, trust-bundle, evidence-vocabulary, and JOSE fixture contracts
- active examples and generated reports
- the AL2 admission interop profile note for the current artifact line

The label does not replace the profile identifier, release version, exact
commit, or corpus manifest digest.

## When To Change It

Create a new artifact line when a machine-readable exchange contract becomes
incompatible, including:

- incompatible report or SUT-result schema changes
- materially different required input or generated-artifact bindings
- a superseding corpus contract with changed expected behavior
- profile behavior changes that alter outcomes, reason codes, or required
  evidence surfaces

Do not change the line for editorial cleanup, documentation-only clarification,
or fixture hardening that preserves the exchange contract.

## Claim Boundary

A valid `2026-09` result means only that one submitted implementation result was
evaluated against one reported corpus snapshot under the stated comparison
rules. It does not imply production readiness, certification, endorsement,
security-review completion, general compatibility, or compatibility with a
future artifact line.

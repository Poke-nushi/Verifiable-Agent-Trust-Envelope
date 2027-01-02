# v0.8.0 release verification

This record identifies the source, fixtures and checks for the v0.8.0
discussion-draft pre-release. The [release notes](release-notes/v0.8.0.md)
show how to review a signed purchase across an algorithm change.

## Reviewed source

The implementation commit before release preparation is
`3b3d820f0d4c5646835cffaf7812d9f1c193bda6`.
The previous software tag, `v0.7.0`, points to
`d96d31a2ecadca90a5c79cb8d3668e5390ee0177`.
The semantic profile is `VATE-AL2-Verifier-Admission-v0.3` and the
machine-readable conformance artifact line is `2026-09`.

| Fixture set | Cases | Manifest entries | Corpus SHA-256 |
| --- | ---: | ---: | --- |
| [AL2 verifier admission](../conformance/al2-vate-v0.3/corpus.json) | 76 | 217 | `af6c5a7b5227d1c3769b4b9ea67a45f63a460c40c8cb64f2f1f769b2e91f18e0` |
| [Purchase request binding](../conformance/request-binding-v1/corpus.json) | 4 | 26 | `48859e14eb7d61c0fc14b038562cd2965dcfb993752210309348ef6d3b0ebe93` |

Two manifest entries changed the AL2 digest. The [issued A2A metadata](../examples/a2a/metadata-admission-issued.json)
now cites the narrowed admission by URI and digest. The
[`attenuate-max-amount` case](../conformance/al2-vate-v0.3/cases/attenuate-max-amount.json)
checks that digest against the receipt. Case IDs, expected outcomes and
`2026-09` formats are unchanged. Results for `v0.7.0` remain tied to
`1bd35f100ccc6584ddfdf59122ba377606dbe929b219099f0fa1008b6aa0f5f1`.
The purchase request-binding corpus is unchanged.

The standalone [runtime-handoff distribution](../reference/runtime-handoff-sample/README.md)
has a [`SOURCE-MANIFEST.json`](../reference/runtime-handoff-sample/SOURCE-MANIFEST.json)
with SHA-256
`1260f8dec679603ca1389e7f8942fe8d0a69053ac1f9aea1789d584e51c61f89`.

## Local checks

The full-history repository check (`python3 scripts/check_repo.py --require-full-history`)
and [strict schema validation](README.md#checks-and-setup)
(`.venv/bin/python scripts/check_repo_strict.py`) passed locally. The
[evaluator pins](../scripts/sync_evaluator_pins.py) and
[handoff distribution](../scripts/sync_runtime_handoff_sample.py) matched
their sources. The [CI repository check](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/actions/runs/53248528112/job/164900227899)
also passed for the same implementation tree in pull request #212.

The Python conformance runner and the four offline comparison evaluators
use only the Python standard library. Strict schema validation requires
[`jsonschema`](README.md#checks-and-setup). The [SQLite Inbox integration](../reference/receiver-authority-selection/README.md#review-stored-s3-receipts-in-an-application)
also requires OpenSSL 3 or 4.

After [setting up the TypeScript workspace](README.md#checks-and-setup),
run these checks from the repository root. Add `--require-full-history`
to make the repository check fail if the historical VATE commit for the
Pulse comparison is missing.

```bash
(
  set -e
  reports=$(mktemp -d)
  trap 'rm -rf "$reports"' EXIT
  python3 scripts/check_repo.py
  python3 scripts/vate_conformance.py run --corpus-root conformance/al2-vate-v0.3 --report "$reports/al2-run.json"
  python3 scripts/vate_conformance.py run --corpus-root conformance/request-binding-v1 --report "$reports/rb-run.json"
  npm run ts:check && npm run ts:test
)
```

For both corpora, `run` passed on the committed fixtures and `compare`
passed on the supplied example results. The [four-case suite](../reference/request-binding/README.md#use-the-ordinary-runner)
passed with both fixture and generated receipt submissions. `verify-bundle`
confirmed the local digest chain for each submission and its reports.

The Python suites and TypeScript parity tests passed for
[attenuation control](../reference/attenuation-control/COMPARISON.md) (14 cases),
[unused expiry and handoff](../reference/unused-expiry-handoff/COMPARISON.md) (16),
[receiver authority selection](../reference/receiver-authority-selection/COMPARISON.md) (16)
and [recipient workflow v2](../reference/recipient-assessment/COMPARISON.md) (16).
Across `packages/vate-core-ts` and `packages/vate-a2a-ts`, `npm run ts:check`
passed and `npm run ts:test` passed all 2,374 Vitest tests in 17 files.

The `W01` workflow check ([`cross-era-purchase.json`](../reference/recipient-assessment/examples/cross-era-purchase.json))
returned `all_selected_checks_satisfied`. Its native result matched the
saved assessment. The [purchase-cap example](../reference/request-binding/README.md)
also verified the original and effective request hashes.

A separate copy of the runtime-handoff distribution passed 118 tests across
four suites, reproduced six synthetic histories and replayed the exported
evidence from a new directory. The [CHANGELOG](../CHANGELOG.md#runtime-handoff-sample)
identifies this package by its manifest hash. The [November 18 validation](../reference/runtime-handoff-sample/VALIDATION.md#2026-11-18-validation)
records 117 tests for `v0.7.0`. The additional test in `v0.8.0` checks that
`scripts/vate_inputs.py` is present and matches its pinned digest.

## TypeScript test dependencies

[`python3 scripts/check_npm_audit.py`](../scripts/check_npm_audit.py) passed
locally and in the [January 2, 2027 CI audit](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/actions/runs/53248528112/job/164900227873)
of [`package-lock.json`](../package-lock.json). Both runs reported zero
findings in the full (`--include=dev`) and production-only (`--omit=dev`) audits.

## Publication and citation

[Pull request #213](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/pull/213)
passed all 25 selected pull-request checks, including `CI complete`.
The manual [`release`-scope CI run](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/actions/runs/53305611997)
passed all 33 jobs across Linux (Python 3.10, 3.11, 3.12 and 3.14) and macOS.

The [annotated v0.8.0 tag](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/releases/tag/v0.8.0) points to
`5fa84ba9068b1f5c1e4f7ef973fceadb96b5cd73` on `main`, with the same tree as
the tested pull request head `077a46bb982265107722e759bdcd4a2d7f77cfcd`.
Both [CI](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/actions/runs/53307429803) and
[NENRIN S3 crosswalk](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/actions/runs/53307430304)
passed on the push of `5fa84ba` to `main`.

On January 2, 2027, Zenodo published [the exact v0.8.0 software archive](https://doi.org/10.5281/zenodo.25900111)
in the [existing release series](https://doi.org/10.5281/zenodo.19839768).
All 2,569 files in the [GitHub release-page ZIP](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/archive/refs/tags/v0.8.0.zip)
and the Zenodo ZIP matched the tagged source. The two archives use different
top-level directory names. The [GitHub API ZIP](https://api.github.com/repos/Poke-nushi/Verifiable-Agent-Trust-Envelope/zipball/v0.8.0)
was byte-for-byte identical to the Zenodo download.

The Zenodo ZIP is 10,126,489 bytes. Its SHA-256 digest is
`3d343347b6eff35a1f4c2aba3c24b0fc04e75b657f11b9407f74b3f78efacc9f`.

The [technical report](https://doi.org/10.5281/zenodo.22685689) has its own
record and DOI.

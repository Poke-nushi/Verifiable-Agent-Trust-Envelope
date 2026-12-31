# Contributing to Verifiable Agent Trust Envelope

Verifiable Agent Trust Envelope is an open discussion draft about verifier-side admission decisions and receipts for risky external AI-agent actions.
This repository is intended to evolve into a clearer protocol discussion space for specifications, profiles, schemas, and conformance-oriented artifacts.

## Contributions That Help Most

- tightening interoperability with existing standards
- reducing ambiguity in the object model or threat model
- improving example artifacts and JSON Schemas
- clarifying assurance levels and profile boundaries
- mapping this draft more precisely onto A2A, MCP, OAuth, VC, and workload identity systems
- proposing well-scoped extensions for P2P, external exchange, or physical AI
- contributing attack scenarios, failure modes, or operational counterexamples

## Ground Rules

- this draft is **not** a replacement for A2A or MCP
- this draft is **not** an A2A core proposal or universal trust layer
- this draft is **not** a rejection of OAuth, OpenID, or VC
- the core should stay small
- domain-specific concerns should move into profiles or extensions
- this draft should not assume a single global registry or a single issuer
- privacy-preserving and pairwise presentation should be preferred where appropriate
- capability and authority must remain separate concepts
- runtime proof and stable identity must not be conflated

## How to Frame an Issue or PR

Please include the following when possible.

### 1. Problem

- What is unclear?
- What is risky?
- What conflicts with an existing standard or deployment reality?

### 2. Change Type

Use one or more of:

- `core`
- `profile`
- `extension`
- `editorial`
- `schema`
- `reference`

### 3. Source Quality

Indicate the strength of the source you are relying on:

- `final standard`
- `RFC / Recommendation`
- `working draft`
- `official product doc`
- `OSS implementation`
- `ecosystem signal`

### 4. Compatibility Impact

- relationship to A2A
- relationship to MCP
- relationship to OAuth / OpenID
- relationship to VC / DID
- privacy or deployability impact

## Evaluation Priorities

Changes are evaluated in roughly this order:

1. correctness
2. security
3. interoperability
4. deployability
5. privacy
6. clarity

## Changes That Should Be Avoided

- embedding a universal reputation score into the core
- assuming vendor-specific or chain-specific lock-in
- making legal identity or KYC mandatory for all use cases
- mixing settlement logic into the core protocol
- weakening receipts or status handling for high-risk use cases

## What Good PRs Usually Look Like

- spec, examples, and schemas stay consistent
- date-sensitive references include dates
- official sources are preferred when available
- normative proposals are clearly separated from informative discussion
- new concepts are introduced only when existing concepts cannot absorb the problem cleanly

## Near-Term Priorities

The [roadmap](ROADMAP.md) connects admission, executed requests, outcome
evidence and recipient review. Useful contributions include:

1. reproduce the published execution paths and report an unclear or
   inconsistent evidence relationship;
2. test whether a recipient can distinguish an observed outcome, an unresolved
   attempt and missing evidence from the supplied artifacts;
3. identify what must change in an adapter or mapping when a source format or
   its evidence semantics changes;
4. contribute partial external SUT results with the evaluated inputs, native
   output, generated artifacts and remaining unsupported cases identified;
5. clarify how the existing A2A metadata profile can carry the required
   references while leaving evidence assessment with the recipient.

For a local execution review, start with the
[Execution Evidence Demo](reference/execution-evidence-demo/README.md) or the
[Vaara reproduction package](docs/interop/vaara-execution-reproduction.md).
For a corpus or SUT review, use the
[one-hour review request](docs/conformance/external-sut-ask-1-hour.md).
Share a reproducible result or question in
[issue #2](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/issues/2),
identifying which path and source version you used. An execution-evidence
review can use its native records without a VATE SUT result file.

## Checking GitHub Actions Workflows

Run the same workflow check used by CI from the repository root:

```bash
bash scripts/check_workflows.sh
```

The script runs [actionlint](https://github.com/rhysd/actionlint) 1.7.12 on all
workflow files. It supports macOS and Linux on arm64 and x86_64, using Bash,
curl, tar, and shasum. On the first run it downloads the official release
archive to `${XDG_CACHE_HOME:-$HOME/.cache}/vate/actionlint/1.7.12/`.
Every run verifies the archive against a SHA-256 checksum pinned in the
script before extracting and executing it. Later runs use the cached archive.
If checksum verification fails, remove the named cached archive and retry.

Optional ShellCheck and Pyflakes integrations are disabled so that installed
tools do not change the check between machines. Workflow syntax, expressions,
job dependencies, and matrix references are checked by actionlint itself.
The common pull request job runs this command before the selected jobs start.

When updating actionlint, update the version and all four archive checksums
in the script from the same official release, and run the check again.

## Which checks run

Open **Actions → CI → Select checks and run common tests** to see the changed
paths and the selected groups. The [selector](scripts/ci_plan.py) compares
GitHub's test merge with its first parent. Moving a file checks both paths.
A pull request to `main` always runs the common tests, including source
synchronization, the quickstart, a corpus run and report bundle verification.

| Change | Additional checks |
| --- | --- |
| Introductory README or FAQ | Common tests only |
| Order handoff or lookup | Both sets of tests and their command-line examples |
| Folder sharing or purchase reauthorization | The corresponding tests, including the mock-store consumer for reauthorization |
| Shared store or budget logic | Purchase examples, tests and relocated reports |
| Runner, schema or corpus | Repository checks with history, strict validation and affected consumers |
| A pinned comparison or its inputs | The associated comparison |
| Shared workflow controls, the selector or an unknown top-level directory | All Linux groups |

A change confined to the steps of an existing Linux job selects that job.
Changes combine. The focused tests run in the common job. A broader suite
that already runs those tests takes precedence. When adding a test outside
the discovery directories, register its invocation and update
[the coverage checks](scripts/test_ci_plan.py). Run the registered checks with
`python3 -E -s -B scripts/run_ci_tests.py checks`.

The required `CI complete` job recomputes the selection. It checks the common
test results and requires success from every selected job. Only unselected
jobs may be skipped. A failed comparison or missing result blocks the check.

After a push to `main`, only the common job runs in CI. The separate NENRIN
crosswalk continues to run. Weekly CI runs the local Linux suites, archive
examples and npm audit. The pinned OpenSSL build and unsupported-backend
comparison run for changes to the affected examples, broad Linux checks
and manual status runs. ADC tracking keeps its weekly and monthly schedules. A regression outside the selected groups can first
surface in a later run.

To add a check, open **Actions → CI → Run workflow**, select a branch or
tag, and choose a scope. Choose `linux` for all Linux groups, `release` for
the Linux groups with the supported version endpoints of the matrix jobs
and the Mac checks, or `macos` for the platform checks. The other choices
are `core`, `orders`, `authority`, `status` and `external`. Manual runs report
separately from the required pull request check. Use `release` on the
candidate ref before publishing a release.

### MUSUBI acceptance inputs

When selected, `musubi-acceptance` downloads the pinned inputs once. It
checks foreign records and receiver bindings with Python 3.12, or with
3.11 and 3.14 in a release run. Each interpreter revalidates the saved
input tree. The job removes the inputs from its temporary directory
afterwards.

`scripts/prepare_musubi_acceptance_tests.py` retries HTTP 408, 429, 500, 502,
503 and 504, temporary DNS failures, connection interruptions and timeouts.
Each input has at most three attempts, with waits of two and four seconds.
Requests use a timeout of at most 30 seconds and share a 180-second acquisition
budget. That budget is checked between blocking operations; the CI preparation
step also has a four-minute hard limit. Other HTTP errors, certificate errors,
redirects, oversized inputs and hash mismatches fail without retry.

The optional `--reuse-inputs DIRECTORY` reads a complete saved input tree
without fetching missing or invalid files. Both acquisition paths enforce the
same raw SHA-256 pins and 1 MiB size limit. Reuse additionally rejects missing
or extra paths, symbolic links and non-regular files. All inputs must validate
before the new `--output` directory is created.

Run the acquisition regression tests without fetching or executing external code:

```bash
python -B -m unittest discover -s scripts -p test_prepare_musubi_acceptance_tests.py -v
```

## macOS checks

Changes to platform-specific paths select the corresponding checks on
[one Mac](.github/workflows/macos-platform.yml). These cover system path
aliases and request binding, native Keychain signatures, relocated order
reports and the file operations used in recovery. Changes to the Mac
workflow or the shared test driver select all four. The native issuer
and migration commands load their entry points with `--help`. Running the
full local IAM example requires the separate binaries listed in the
[migration instructions](reference/planned-migration/README.md).

To reproduce the platform checks on macOS, use Python 3.14 with
`requirements-dev.txt` installed, Node.js 22, the Swift compiler, `jq`,
Homebrew OpenSSL 3, and `/usr/bin/openssl`. From a clean checkout with the virtual environment
active, run the following commands.

```bash
npm ci --ignore-scripts
npm run ts:check
python -E -s -B scripts/run_ci_tests.py macos
python -B reference/authority-issuer/run_native.py --help
python -B reference/planned-migration/run_native.py --help
python -B -m unittest discover -s reference/mock-store -p test_order_replay.py -v
bash scripts/check_relocated_orders.sh
PATH="$(brew --prefix openssl@3)/bin:$PATH" python -E -s -B reference/runtime-key-recovery/run_recovery_tests.py
```

The [Keychain tests](reference/authority-keychain/README.md) use disposable
file-based keychains. To check only the corpus path suite, run
`python -E -s -B scripts/run_ci_tests.py macos-paths`.

## CI Python Startup

Several Linux jobs and the macOS job prepare standard-library
bytecode once in their disposable setup-python interpreter. This lets ordinary
test subprocesses reuse Python's compiled modules when the runner's interpreter
has no usable bytecode cache. The helper excludes third-party
packages, test directories, symlinks, and repository code.

The existing `-B` and `PYTHONDONTWRITEBYTECODE` settings still prevent automatic
bytecode writes by test processes. They permit reading the prepared standard
library. Isolated workers retain their empty private bytecode prefix.
Local development does not require running this CI-only helper.

## Maintaining the Reference Runner and Source Pins

`scripts/vate_conformance.py` is the CLI and Python entry point. It loads
`scripts/_vate_conformance/` in the dependency order declared in `_LAYERS`.
The receipt evaluator pins `json_codec.py`, `contracts.py` and
`receipt_rules.py`. These three modules perform no file I/O. The other layers
handle operations such as reading artifacts and publishing reports. The separate
`seams.py` helper lets tests patch selected functions through the entry point.

Update module and test registrations before syncing.

- Place a new runner module after the three receipt modules and its other
  dependencies in `_LAYERS`. Declare its exports in `__all__` and any retained
  private entry points in `_PRIVATE`. Reserve names defined by the entry point
  in `_FACADE_EXPORTS`. Each name must have one owner.
- Record the defining module of each new patch point in `_DEFINING_MODULE`
  in `seams.py`. Update `scripts/test_runner_modularization.py` for changes
  to exports or patch points.
- When adding, renaming or removing a layer, update `_LAYERS`, `added_files`
  in `scripts/runtime_handoff_inventory.json`, `REQUIRED` in
  `reference/runtime-handoff-sample/check_environment.py` and the layer
  count in `ROADMAP.md`.
- For a rename or removal, also remove the old path from `files` in
  `reference/runtime-handoff-sample/SOURCE-MANIFEST.json` and delete the
  old file under `reference/runtime-handoff-sample/` before running the
  sync script. It rejects unexpected manifest entries and leaves old files
  on disk.
- Register each new `scripts/test_*.py` by module name in `RUNNER_TESTS` in
  `scripts/check_repo.py`. For a test run only in a separate CI step, use
  `CI_ONLY_TESTS`. Run `python3 -E -s -B scripts/run_ci_tests.py checks` with
  OpenSSL on PATH. This command discovers each registered CI suite and
  checks that every discovered test passes exactly once. Empty suites and
  skips fail the check. `CI complete` requires the result from this step.

Run the following steps from the repository root after changing runner code.
Keep `reference/historical-runtime/`, the archived `BASELINE.json` and
`reference/request-binding/request_binding.py` unchanged during this refresh.

1. If any of the three receipt modules changed, run
   `python3 -B scripts/sync_evaluator_pins.py` and review the updated source
   hashes. For changes confined to other runner code, run
   `python3 -B scripts/sync_evaluator_pins.py --check` and expect no changes.
2. Run `python3 -B scripts/sync_runtime_handoff_sample.py` to refresh the
   distribution. With the [sample's locked dependencies](reference/runtime-handoff-sample/requirements.lock)
   installed, run `python3 -B scripts/check_runtime_handoff_sample.py`.
3. Copy `source_sha256["SOURCE-MANIFEST.json"]` from the successful check
   to the **Unreleased** runtime handoff entry in `CHANGELOG.md`. Keep the
   validation results there specific to the package you tested.
4. Run `python3 -B scripts/check_runner_structure.py` to check dependencies,
   exports, patch targets and source inventories. Run
   `python3 -B scripts/check_repo.py` for the repository checks, including
   test registration, both sync checks and the changelog hash.

## Related Documents

- `README.md`
- `ROADMAP.md`
- `docs/known-gaps.md`
- `docs/conformance/external-sut-quickstart.md`
- `docs/verifiable-agent-trust-envelope-spec-v0.1.md`
- `docs/standards-and-ecosystem-landscape-2026-04.md`
- `schemas/*.schema.json`

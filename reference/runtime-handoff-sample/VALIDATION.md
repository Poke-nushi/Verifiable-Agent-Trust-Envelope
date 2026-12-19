# Validation

## Identify the package

[SOURCE-MANIFEST.json](SOURCE-MANIFEST.json) identifies the complete current
package; [UPSTREAM-SOURCES.json](UPSTREAM-SOURCES.json) identifies its shared
helpers. Compare the complete manifest's hash with the `Unreleased` entry in the
[repository changelog](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/blob/main/CHANGELOG.md),
or with the release entry corresponding to your copy. Run this command from
the distribution directory:

```sh
python3 -c 'from pathlib import Path; import hashlib; print(hashlib.sha256(Path("SOURCE-MANIFEST.json").read_bytes()).hexdigest())'
```

The repository's full handoff check also reports this value in
`source_sha256["SOURCE-MANIFEST.json"]`. The dated results below apply to the
packages identified in those records, not to a later copy with updated helpers.

## 2026-11-18 validation

On 2026-11-18 (Japan time), a fresh copy outside the repository passed
117 tests, comprising 52 provider, 39 receiver, 16 distribution, and 10
native-worker cleanup tests. All six synthetic histories and the CLI chain
`init → receive → prepare → run → status → export → replay` passed. Replay used
a moved evidence directory and a separately supplied receiver selection.
Source files and exported evidence were unchanged by those executions.

| Environment | CPython | SQLite | OpenSSL |
| --- | --- | --- | --- |
| Darwin arm64 | 3.14.8 | 3.54.0 | 4.0.3 |

The tested package included the shared helpers and their source pins, including
the request-binding modules used by the generic core API. The file-set adapter
uses its own operation/permit binding and provider ticket contract. Boundary
tests cover numeric precision, JSON type distinctions, exact amount aggregation,
schema tokens, digest annotations, worker-group cleanup, empty-assessment source
identity, the canonical shared-source inventory, mandatory export membership,
replay from verified file snapshots, and structured rejection of malformed
reference and report containers.

The run used a shared-source inventory (`UPSTREAM-SOURCES.json`) with SHA-256
`8bf7d2c60ef50a98b378323c477610d955799fbd952484ee5bfcbb04a5d20664`.
The complete package manifest's hash is recorded in the 2026-11-18 handoff
entry in the repository changelog. Use the package from that entry to reproduce
this run. The table below records environments exercised on an earlier package.

## Historical source

The package retained at repository commit
`675847669851070728431fd1ebd1415f57ad411e` was exercised on 2026-10-26–27
(Japan time) using a fresh ZIP
extraction outside the VATE repository for each environment. The code, schemas,
source pins, and dependency lock file at that commit are those
exercised by the runs below. That archive's file inventory and hashes were
checked after the documentation was finalized.

| Environment | CPython | SQLite | OpenSSL | Provider / receiver / package tests | Scenarios and CLI |
| --- | --- | --- | --- | --- | --- |
| Darwin arm64 | 3.11.14 | 3.54.0 | 4.0.3 | 52 / 32 / 8 | 6 + CLI: pass |
| Darwin arm64 | 3.12.15 | 3.53.1 | 4.0.3 | 52 / 32 / 8 | 6 + CLI: pass |
| Darwin arm64 | 3.13.3 | 3.49.1 | 4.0.3 | 52 / 32 / 8 | 6 + CLI: pass |
| Darwin arm64 | 3.14.8 | 3.54.0 | 4.0.3 | 52 / 32 / 8 | 6 + CLI: pass |
| Linux x86_64 | 3.11.15 | 3.40.1 | 3.0.20 | 52 / 32 / 8 | 6 + CLI: pass |
| Linux x86_64 | 3.12.15 | 3.40.1 | 3.0.22 | 52 / 32 / 8 | 6 + CLI: pass |
| Linux x86_64 | 3.13.17 | 3.40.1 | 3.0.22 | 52 / 32 / 8 | 6 + CLI: pass |
| Linux x86_64 | 3.14.8 | 3.40.1 | 3.0.22 | 52 / 32 / 8 | 6 + CLI: pass |

Each environment passed 92 tests, all six synthetic histories, and the CLI chain
`init → receive → prepare → run → status → export → replay`. The final replay
used a moved evidence directory and a separately supplied receiver selection,
without reopening the Inbox database. Source files and exported evidence were
unchanged after these checks.

The six scenarios produced the same outcome summaries across the eight
environments. Each environment generated and replayed its own evidence using
its own fixed runtime and source location. This does not establish replay of
one environment's export in another environment.

The macOS runs used isolated virtual environments with wheel-only,
hash-checked installation of requirements.lock. The Linux runs used emulated
x86_64 containers with networking disabled, a read-only container filesystem,
an unprivileged user, and hash-checked wheels of the same selected dependency
versions. No package build scripts ran.

## Reproduce the checks

Prepare the environment as described in [README.md](README.md), then run from
the extracted distribution folder:

```sh
"$sample_python" -E -s -B check_environment.py
"$sample_python" -E -s -B sample/test_handoff.py -v
"$sample_python" -E -s -B inbox/test_bridge.py -v
"$sample_python" -E -s -B test_distribution.py -v
"$sample_python" -E -s -B reference/required-records/test_native_bridge.py -v
```

Use the README's six-history and individual CLI examples to reproduce the
end-to-end checks. Choose new work directories for fresh demonstrations; keep
an existing run's source/runtime location and use its run ID for recovery.

The package tests cover missing or changed helpers, stale importable files,
symlinks, malformed source manifests, out-of-inventory paths, relocation into
a path containing spaces, and ignoring Python environment overrides. The
receiver tests cover interrupted storage, frozen assessments, uncertain receipt
times, mismatched identities and projections, source-version changes, empty
collections, and type-preserving replay comparison.

The historical package was exercised on all four targeted Python minor
versions on both macOS and Linux as shown above. Windows and non-CPython
interpreters are outside the sample's target range. These are local synthetic
checks under the provider/OS assumptions in [CONTRACT.md](CONTRACT.md), not an
external provider deployment or an independent time/ledger proof.

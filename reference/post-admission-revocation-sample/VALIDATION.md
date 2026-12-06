# Validation of the post-admission sample

## Issuer history and receiver decisions on 2026-12-07

All 37 archive tests passed offline on macOS arm64 with CPython 3.11.14 and
OpenSSL 3.6.2, and with CPython 3.14.8 and OpenSSL 4.0.3. The warehouse
audit reported each issuer-key disclosure from its recorded second, including
when the signing witness was missing. A migration receiver recorded three
attempts with the same ES256 revocation. The receiver could not decide whether
to adopt the notice while its notice verifier was unavailable. Two proof-verifier
outages preserved the receiver's adoption before the signature cutover and its
hold at the cutover.

The SHA-256 of the distribution's compact, key-sorted JSON `files` map,
excluding `VALIDATION.md` and with no trailing newline, is
`e795d1f87e66b05a1f434ac704ce79b72099762e83ee8b15663f59ba366ee6f3`.

## Offline archive audit on 2026-12-07

All 36 archive tests passed on macOS arm64 with CPython 3.11.14 and
OpenSSL 3.6.2, and with CPython 3.14.8 and OpenSSL 4.0.3. Both runs used
the local warehouse files with network access disabled. Clock-selection tests
used synthetic time intervals on assumed authenticated links. They covered
overlapping intervals, two disputed control domains, and a checkpoint from
an independent control. Tests using the signed warehouse records covered
certificate expiry, the same TSA key under two names with different validation
inputs, and a role signature supplied in raw JOSE form. The native export
tests also checked that a difference between the receiver and archive clocks
leaves the recorded decisions readable.

Both OpenSSL versions established the warehouse notice's existence by
14:01:15 UTC on 2026-12-06. With the same files, LibreSSL 3.3.6 reported
missing timestamp verification options and left the deadline unproven.
All three reads recovered the witnessed signing interval within the grant.

The tested inputs have SHA-256
`1fbba90581ce42c72a064ebcf1241426c91b98b6f1bd3c295bd7cedb8493db74`.
To reproduce it, omit `VALIDATION.md` from the distribution manifest's
`files` map and hash its key-sorted, compact UTF-8 JSON with no trailing newline.

## 2026-12-05: rereading a status-verification outage

On macOS arm64 the standalone distribution check passed with CPython 3.11.14
and OpenSSL 3.6.2, and with CPython 3.14.8 and OpenSSL 4.0.3. Each ran
70 original-profile tests, 9 distribution tests and 70 migration tests with
no skips. All 8 original scenarios and 19 migration scenarios ran. The original
reader reproduced all 3 saved answers for its profile, and the migration reader
reproduced all 5 for its profile.

For `fixtures/status-migration-v1/outage-before-offered-key`, both OpenSSL
versions reproduced `expected.json`. The notice signature matched the attached
key. Only the preselected key appeared among the provider's recorded attempts.
The provider recorded no acceptance or confirmed revocation. A
separate read with LibreSSL 3.3.6 reproduced `expected-unsupported.json`,
including the same historical outcome and a null matched key. The standalone
check with ML-DSA-65 support disabled by a test wrapper ran the 28 applicable
migration tests and skipped 42.

This measurement covered the two macOS combinations above. Linux,
CPython 3.12 and 3.13, and an unmodified OpenSSL build without ML-DSA-65
were outside this run.

This measurement used the distribution with source manifest SHA-256
`4a8419d3d0ea1d9f36d23d2098cf78f5c631ebb51332162c881a1b0de79f9bb4`.
Its tested inputs have SHA-256
`def4fd86ae9f86a3439202fa4625d70bfe0fc02f09d66a95efeaa01b2064f28b`.
To reproduce the input digest, omit `VALIDATION.md` from the `files` object of
that manifest, serialize the remaining 62 entries as key-sorted,
compact UTF-8 JSON with no trailing newline, and hash those bytes.
The checker used for this run, `scripts/check_post_admission_revocation_sample.py`,
had SHA-256 `7e34cb10c4ffd71a03b92203cadd7ea53d84c9fb693499e2ddc9c94686cf0860`.

## 2026-12-05: challenge issuance and verifier outages

This earlier measurement used source manifest SHA-256
`3fcdf83b07004349fdcd0511423a214ceb3ebad6adf8f09ca75994aea26bbff5`.

On macOS arm64 with CPython 3.14.8 and OpenSSL 3.6.2, both readers rejected
a recorded challenge issued after a clock rollback, even once the clock had
caught up. Both read a refusal for an attempt issued before the rollback.
They also rejected a runtime-proof verifier outage attributed to an empty
attachment. A well-formed proof signed by a different key had a different
result. The provider recorded the outage and the migration reader reported
the later signature failure alongside it.

The registration test used one signed approval with two representations of
the same key. The CRLF attachment produced a caller error and no registration
event. The canonical LF attachment was accepted. A separate, authenticated
statement missing a required claim produced a recorded refusal.

## 2026-12-05: preceding status-migration revision

The measurements in this section used the distribution with source manifest
SHA-256 `d9123065de8489cd6233c6c6c1b01532e7e5f4516afb18b02c2744c9e506f38b`.

The migration suite exercises bounded export, sticky clock rollback on held
notifications, key-registration replay at expiry, and recovery after a process
exit or a SQLite commit failure. It also checks the ML-DSA-65 result against
NIST ACVP group 3, case 40, using its published public key, message, signature
and expected rejection with an empty context.
[Published vector and expected result](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204)

On macOS arm64, all four CPython versions below were exercised with both
OpenSSL 3.6.2 and 4.0.3. Each combination ran the standalone checker from a
fresh folder and a pip-free virtual environment.

| CPython | SQLite | OpenSSL |
| --- | --- | --- |
| 3.11.14 | 3.54.0 | 3.6.2 and 4.0.3 |
| 3.12.15 | 3.53.1 | 3.6.2 and 4.0.3 |
| 3.13.3 | 3.49.1 | 3.6.2 and 4.0.3 |
| 3.14.8 | 3.54.0 | 3.6.2 and 4.0.3 |

The checker ran 69 original-profile tests, 9 distribution tests, and 64
migration tests with no skips. It compared the 8 original scenarios and
19 migration scenarios against its expected results and read all 7 saved
records. The earlier reader also read all 3 saved original-profile records.
Both versions exchanged fresh stores and exports for the 8 original scenarios.

With an unmodified OpenSSL 3.0.18 built on macOS arm64, CPython 3.14.8
passed the 24 applicable migration tests. The 40 tests requiring ML-DSA-65
were skipped. The checker confirmed that ES256-only operations still worked,
a required ML-DSA-65 signature held the operation, and the earlier profile's
8 scenarios exchanged successfully. A simulated absence produced the same
counts. All revised-distribution measurements in this section used macOS.
[OpenSSL 3.0.18 source release](https://github.com/openssl/openssl/releases/tag/openssl-3.0.18)

## 2026-12-05: earlier status-migration snapshot

The archived distribution for this measurement has source manifest SHA-256
`88464d5d024a2247b370836d1ad1f4db2b50e3f020286b25c7e00a0bf0b5c0cc`.
Every macOS arm64 row passed all of the following from a copy
of the distribution in a new folder containing spaces, with a fresh
`--without-pip` virtual environment:

- 69 behavior tests of the original profile and 9 distribution/relocation tests;
- 55 status-migration tests with `VATE_SAMPLE_ML_DSA_65=required`, none skipped;
- the 8 original CLI scenarios and the 19 status-migration CLI scenarios, with
  the outcome, acceptance, file count, and each step's reason compared with the
  checker constants for the scenarios documented in the README;
- fresh-process query/export/reader checks for 3 original cases and 6 cases of
  the status-migration run, covering a completed operation, a partial operation
  (`unknown`), and refusals (`not_accepted`);
- byte-identical reader results for the 3 original and 4 status-migration saved
  records in `fixtures/`.

| Platform | CPython | SQLite | OpenSSL | Result |
| --- | --- | --- | --- | --- |
| macOS arm64 | 3.11.14 | 3.54.0 | 4.0.3 | passed |
| macOS arm64 | 3.11.14 | 3.54.0 | 3.6.2 | passed |
| macOS arm64 | 3.13.3 | 3.49.1 | 4.0.3 | passed |
| macOS arm64 | 3.13.3 | 3.49.1 | 3.6.2 | passed |
| macOS arm64 | 3.14.8 | 3.54.0 | 4.0.3 | passed |
| macOS arm64 | 3.14.8 | 3.54.0 | 3.6.2 | passed |

### What was executed

Before any status-migration result, each job checked the selected `openssl`
against the bundled ML-DSA-65 known-answer vector: the signature verified over
its message and failed over the changed message. The status-migration tests and
scenarios then issued new ES256 and ML-DSA-65 test keys and signatures, ran
actual SQLite transactions, and wrote actual files. Observed file contents were
compared with the selected operation, not only counted.

The recovery checks compared the file bytes and acceptance/native-result row
counts before and after query/export/reader; they stayed unchanged. The exported
evidence, selection, status policy, and anchor were copied to a separate folder
and read there in a new process, without reopening the live database. A store or
record presented under the other profile returned `profile_mismatch`, and a new
store declared as the continuation of an existing case was refused without
creating anything.

Each job also exchanged stores and records of the original profile with the
sample at commit `ad54788260af6dfbad04b34b9022045dd6690b7a`. That code and this
code each ran the eight scenarios; each then queried the other's stores and read
the other's exports. Outcomes, reader results, and the order of refusal reasons
matched in both directions. `sample/contract.py` is byte-identical in both. The
earlier code refused a status-migration store and record instead of reading
them.

The ML-DSA-65 known-answer vector was created with OpenSSL 4.0.3. Its two
results, and the six distinct ML-DSA-65 signatures appearing 12 times in the
four saved status-migration records, were also reproduced with Node.js 22.23.5 (OpenSSL 3.5.9) through its
`crypto` API. All of these use OpenSSL's ML-DSA implementation; this compares
versions and interfaces, not independent implementations.

### Receiver without ML-DSA-65

The same checks were run on macOS arm64 with CPython 3.14.8 and a stand-in
`openssl` command simulating absent ML-DSA capability, with OpenSSL 4.0.3 for ES256. The environment check reported `"ml_dsa_65": "unsupported"`.
The original profile passed unchanged, including the exchange with the earlier
commit. Of the 55 status-migration tests, 22 ran and passed and the 33 that
need ML-DSA-65 were reported as skipped. A required ML-DSA-65 signature held the
operation as `status_algorithm_unsupported` with no files; the new-profile `run`
exited with `ml_dsa_65_unsupported` and created nothing; the reader returned
`reader_algorithm_unsupported` for a saved record that relies on ML-DSA-65.

This was a simulation of the tool. An OpenSSL release without ML-DSA, such as
3.0, was not run in this measurement.

### Outside that measurement

- Linux. The Linux results below belong to the earlier distribution.
- CPython 3.12 on any platform.
- An actual OpenSSL release without ML-DSA-65.
- Signature vectors from a source other than OpenSSL.
- Stores with more attempts than fit in one 2 MiB export.
- A registrar, status authority, or receiver operated by another party, and
  the items listed under the earlier measurement.

## 2026-10-24: earlier distribution, original profile only

The following results apply to the distribution at commit
`ad54788260af6dfbad04b34b9022045dd6690b7a`. Its inventory listed 16 files,
including 12 Python sources.

Every environment below passed **69 behavior tests, 7 distribution/relocation
tests, and 8 CLI scenarios**. Each also passed fresh-process query/export/reader
checks for a completed operation, a partial operation (`unknown`), and a refusal
(`not_accepted`).

| Platform | CPython | SQLite | OpenSSL | Result |
| --- | --- | --- | --- | --- |
| macOS arm64 | 3.11.14 | 3.54.0 | 4.0.3 | passed |
| macOS arm64 | 3.12.15 | 3.53.1 | 4.0.3 | passed |
| macOS arm64 | 3.13.3 | 3.49.1 | 4.0.3 | passed |
| macOS arm64 | 3.14.8 | 3.54.0 | 4.0.3 | passed |
| Linux x86_64 (VM) | 3.11.15 | 3.40.1 | 3.0.20 | passed |
| Linux x86_64 (VM) | 3.12.15 | 3.40.1 | 3.0.22 | passed |
| Linux x86_64 (VM) | 3.14.8 | 3.40.1 | 3.0.22 | passed |

### What was executed

Each job extracted the ZIP into a new folder containing spaces, created a
fresh virtual environment with `--without-pip`, and ran the bundled code.
The tests used actual OpenSSL signatures with disposable keys, actual SQLite
transactions, and actual local file writes. Saved results were not substituted
for those operations. Both `WAL` and `DELETE` journal modes were exercised by
the behavior tests; the eight-scenario demo used `WAL`.

The three recovery checks compared the file bytes and acceptance/native-result
row counts before and after query/export/reader. The observations stayed
unchanged. The exported evidence, selection, and anchor were also copied to a
separate folder and read there, without reopening the live database.

The seven distribution tests cover an intact moved copy, missing/changed files,
source symlinks, manifest shape/inventory, running through a source-directory
alias, leftover importable modules/packages/bytecode/native modules, and an
external `PYTHONHOME` that must not affect the crash-worker subprocess.

Linux ran in cached x86_64 containers inside a local QEMU VM. Image IDs were
fixed, image pulls and networking were disabled, the container root and mounted
input archive were read-only, and extracted source, keys, and effects were in
temporary storage. No original repository checkout was mounted into the
containers. The macOS jobs used the installed arm64 interpreters.

### Source correspondence

All seven environments used the same 12 Python source files of that
distribution. Their raw hashes were checked against each job.
The complete seven-environment matrix was rerun after the admission time-boundary
fix, including the earlier historical-status conflict and malformed-authorization
fixes. README and validation-result updates followed that run; the 12 Python
source files were unchanged.
The original public reference modules and license match the VATE commit named in
`SOURCE-MANIFEST.json`.

### Unexecuted scope

- Linux Python 3.13 was not tested.
- Intel macOS, Linux arm64, PyPy, and other Python minor versions were not tested.
  Windows is outside this sample's POSIX file-lock implementation.
- Remote authorities/providers, receipt-inbox integration, power loss, live
  database relocation/repair, independent time/completeness proof, and external
  operator trials were not performed.

These results establish the stated local behavior and distribution checks.
They do not establish production readiness, general PKI support, or general
compatibility. See [CONTRACT.md](CONTRACT.md) for the decision boundary.

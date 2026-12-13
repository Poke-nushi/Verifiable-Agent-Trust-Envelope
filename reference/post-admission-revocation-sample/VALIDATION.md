# Validation of the post-admission sample

## Timestamp evidence in relative and absolute directories on 2026-12-13

The [archive reader](ARCHIVE-AUDIT.md) established that the warehouse and cutover notices existed by their respective deadlines. Each report stayed the same when the temporary directory had a relative or absolute path, including paths with spaces. Selecting another authority's signing certificate left the timestamp unproven in both examples.

On macOS arm64, the documented audit commands returned identical reports for each example with `TMPDIR=.` and with an absolute temporary directory. With `TMPDIR=.`, CPython 3.11.18 returned a relative path for the temporary directory and CPython 3.14.11 returned an absolute path. The [standalone tests](README.md#run-the-regression-tests) also exercised both path types on each version.

The [warehouse test](sample/test_archive_audit.py) found that an absolute and a relative `PATH` entry for the same OpenSSL executable produced identical reports. All 262 checks passed with CPython 3.11.18 and OpenSSL 4.1.1, and again with CPython 3.14.11 and OpenSSL 3.5.10.

The SHA-256 of the compact, key-sorted distribution `files` map excluding `VALIDATION.md` is `88221077cebb371b7af7244038d5b72a0c6eaedf15cb5222d3a9a62a29c58067`.

The earlier distribution also passed 262 checks on both configurations. Its corresponding SHA-256 was `2b66c123a7872f2c00869861a9e1e011e7944458041ef676a087c29854ad8e64`. That run compared temporary directories with OpenSSL on an absolute search path.

## P-256 issuance and timestamp verification on 2026-12-13

The [issuance test](sample/test_status_migration.py) checked that the generator requested named P-256 parameters for the runtime, authority and untrusted test keys. Removing that option in a separate copy failed the test on both OpenSSL versions below. The key identity test compared two encodings of one public key. Their uncompressed points matched and their DER bytes differed. `status_migration.public_key()` accepted only the named form.

The [archive audit](ARCHIVE-AUDIT.md) returned the same results for the warehouse and cutover examples in temporary directories with and without spaces. Substituting another authority's leaf certificate left the timestamp unproven in both examples.

Two [standalone runs](README.md#run-the-regression-tests) on macOS arm64 passed 261 tests each and exchanged eight scenarios with the distribution at `ad54788260af6dfbad04b34b9022045dd6690b7a`. The runs used CPython 3.14.11 with OpenSSL 3.5.10 and CPython 3.11.18 with OpenSSL 4.1.1.

The SHA-256 of the compact, key-sorted distribution `files` map excluding `VALIDATION.md` is `8bff0fd4a4b94eabac6863a348e20663d0633e10ea873da90f1430c073e1236a`.

## Earlier P-256 key tests on 2026-12-13

The fixture generator selects named P-256 parameters before recording the public key fingerprint. The [key identity test](sample/test_status_migration.py) exported the same public key with explicit parameters. The new-key check in `status_migration.public_key()` accepted the named form and rejected the explicit form.

Two [standalone runs](README.md#run-the-regression-tests) on macOS arm64 passed 259 tests each. One used CPython 3.14.11 with OpenSSL 3.5.10 and the other used CPython 3.11.18 with OpenSSL 4.1.1. Both exchanged eight scenarios with the distribution at `ad54788260af6dfbad04b34b9022045dd6690b7a`.

In a separate check with CPython 3.14.11, the demo produced all eight original ES256 histories on each of LibreSSL 3.3.6, OpenSSL 3.5.10 and OpenSSL 4.1.1. For each set of histories, the reader reproduced the same results with both other tools.

The full distribution requires OpenSSL. LibreSSL failed some signature, timestamp and environment tests. For example, a changed signature produced no explicit invalid-signature verdict. The provider returned `unknown`, and a query confirmed `not_accepted` with zero files written.

The SHA-256 of the compact, key-sorted distribution `files` map excluding `VALIDATION.md` is `0136031aa448573758c39f4f26b2fd796f4789e2b7d6fbf5e6398040610e3885`.

## Repeated status signatures on 2026-12-13

The [evidence reader](README.md#resolve-an-incomplete-read) rejected a history that reported opposite results for the same ML-DSA-65 signature and key. It returned 1 even when the verifier was unavailable or lacked ML-DSA-65. With a different signature over the same input, it returned 2 in those environments and 0 after verification resumed.

In the original profile, a pull arrived before the notice's issue time. The provider stored the same signed notice at its issue time. The reader verified both decisions. In the migration profile, it also checked an ES256 signature repeated alongside an ML-DSA-65 signature after cutover.

Each [standalone run](README.md#run-the-regression-tests) passed 258 tests and exchanged eight scenarios with the distribution at `ad54788260af6dfbad04b34b9022045dd6690b7a`. Its reader also read three saved original-profile records. The runs used macOS arm64 with CPython 3.14.11 / OpenSSL 3.5.10 and CPython 3.11.18 / OpenSSL 4.1.1.

The SHA-256 of the compact, key-sorted distribution `files` map excluding `VALIDATION.md` is `fb55727d3dcbb66946e37186143091a345a04e57810e48233e64fe167e9ee105`.

## Replaying an incomplete archive on 2026-12-13

In the [cutover audit](ARCHIVE-AUDIT.md#when-a-finding-is-unproven), the receiver export placed the signed notice before the witnessed signing interval. Removing the export or its custody statement from the packet left signing authority and exclusive key attribution unproven. Restoring the original objects reproduced the conflict. An export received at the start of the interval did not establish an earlier time.

In the [warehouse audit](ARCHIVE-AUDIT.md#timestamp-evidence), a missing response left an earlier time possible. Concatenating two requests or two responses disqualified that pair. A renewal repeated under another ID for the same verified parent token kept the original signed time. Only the complete pair supplied a bound.

Each [standalone run](README.md#run-the-regression-tests) passed 253 tests, including 63 archive tests and 30 migration archive tests. Both runs exchanged eight scenarios with the distribution at `ad54788260af6dfbad04b34b9022045dd6690b7a`. Its reader also read three saved original-profile records. The runs used macOS arm64 with CPython 3.14.11 / OpenSSL 3.5.10 and CPython 3.11.18 / OpenSSL 4.1.1.

The SHA-256 of the compact, key-sorted distribution `files` map excluding `VALIDATION.md` is `a747d2874e2583f86c44c4f0ce21510e45625c4a720d6a087ba0e927aa575620`.

## Signing authority with incomplete timestamp evidence on 2026-12-13

In the [warehouse audit](ARCHIVE-AUDIT.md#timestamp-evidence), a verified timestamp placed the signed notice before the witnessed signing interval. The reader reported a conflict. With the request missing or the response paired with a different request, the reader left signing authority and exclusive key attribution unproven while that earlier time remained possible. An independent timestamp still established its own bound.

A second test placed the verified upper bound exactly at the start of the witness interval. Repeating the same response with a missing request left the witnessed signing intact in both record orders. Only the complete pair supplied the bound.

Each [standalone run](README.md#run-the-regression-tests) passed 247 tests, including 59 archive tests and 29 migration archive tests. Both runs exchanged eight scenarios with the distribution at `ad54788260af6dfbad04b34b9022045dd6690b7a`. Its reader also read three saved original-profile records. The runs used macOS arm64 with CPython 3.14.11 / OpenSSL 3.5.10 and CPython 3.11.18 / OpenSSL 4.1.1.

The SHA-256 of the compact, key-sorted distribution `files` map excluding `VALIDATION.md` is `d2ef54d687215521a9526c393a809e6d4368d78b0945e463ad897b3a2dc2a09f`.

## Checking which original a timestamp covers on 2026-12-13

The [warehouse audit](ARCHIVE-AUDIT.md#timestamp-evidence) used two request and response pairs from the synthetic archive. One covered the signed notice and the other covered its signed timestamp token. Assigning the second pair to the notice left the first timestamp and the witnessed signing intact. Assigning a direct timestamp to a renewal gave the same result. In each case the reader reported `timestamp_material_unverified` for the misplaced pair, even when only one of its two records could be decoded.

Each [standalone test run](README.md#run-the-regression-tests) passed 241 tests, including 53 archive tests and 29 migration archive tests. Both runs exchanged eight scenarios with the distribution at `ad54788260af6dfbad04b34b9022045dd6690b7a`. Its reader also read three saved original-profile records. The runs used macOS arm64 with CPython 3.14.11 / OpenSSL 3.5.10 and CPython 3.11.18 / OpenSSL 4.1.1.

The SHA-256 of the compact, key-sorted distribution `files` map excluding `VALIDATION.md` is `7e48629b346214a62a89008b2261c7f023be983753677f6f5fef34e4b9312a11`.

## Replaying archived evidence during a verifier outage on 2026-12-13

The [archive audit](ARCHIVE-AUDIT.md#when-a-finding-is-unproven) was repeated on the same synthetic originals with a timestamp check interrupted. When that check could reveal a bound before the witnessed signing interval, the audit left signing authority unproven. An independently verified earlier receiver export still established a conflict. When a direct timestamp could only date the notice at or after the interval start, interrupting that check left the signing finding unchanged.

Each run of the [standalone distribution tests](README.md#run-the-regression-tests) passed 237 tests, including 49 archive tests and 29 migration archive tests. Both runs exchanged eight scenarios with the distribution at `ad54788260af6dfbad04b34b9022045dd6690b7a`. That earlier reader also read three saved original-profile records. The runs used macOS arm64 with CPython 3.14.11 / OpenSSL 3.5.10 and CPython 3.11.18 / OpenSSL 4.1.1.

The SHA-256 of the compact, key-sorted distribution `files` map excluding `VALIDATION.md` is `d8d83eb5f2d5e02624fa659a48e25a4c3b1e4671fbf209db6a5b82d3114547c6`.

## Receiver policy identification and migration test modes on 2026-12-08

All four combinations of original and migration archive settings and receiver exports reproduced the recorded receiver decision. The original-profile audit of the saved `cutover-held-then-revoked` export reported the held attempt and the SHA-256 of its `status-policy.json`, `1d3781c25221ad0cef2d420944f4b2976257a2b567d315c7f69a8193fd0ae764`. Both audit profiles reported the same policy digest for that export.

On macOS arm64 with CPython 3.11.14, one test from each migration suite ran in `required` mode on OpenSSL 3.6.2 and in `absent` mode on LibreSSL 3.3.6. Both suites rejected the opposite mode on each tool and stopped when the executable was missing. The full status-migration suite on LibreSSL 3.3.6 failed when reading newly generated P-256 public keys. The SHA-256 of the compact, key-sorted distribution `files` map excluding `VALIDATION.md` is `3552f6a15ac44235985e15a001d06e46515e2222ca04a10a80dcab3d1b802980`.

## Comparing witness times with evidence of the original on 2026-12-08

The [cutover archive](ARCHIVE-AUDIT.md#audit-a-notice-after-the-signature-cutover) was read with three separately signed synthetic witness records for the same notice. The RFC 3161 upper bound was 09:45:14 UTC. The archive's receipt bound for a verified receiver export containing the notice was 09:45:11 UTC.

| Witnessed signing time (UTC) | Earlier evidence reported by the reader | Signing authority |
| --- | --- | --- |
| 09:45:11 | None | Witnessed within the grant |
| 09:45:14 | Export receipt | Unproven |
| 09:45:15 | Export receipt and RFC 3161 timestamp | Unproven |

All three reports established existence by 09:45:14 and reproduced the same held and adopted attempts. Moving only the export receipt bound to 09:45:16 isolated the timestamp comparison. The witness at 09:45:14 then passed, and the witness at 09:45:15 still conflicted. Omitting the registrar's approval left the selected signature matched and signing authority unproven.

The 39 archive tests and 15 migration archive tests passed on macOS arm64 with CPython 3.11 and OpenSSL 3.6. The SHA-256 of the compact, key-sorted distribution `files` map excluding `VALIDATION.md` is `901b9e0f29f63fd766db59e1c45cda3e5e80375b011535a9f1b2ba339f3ebc92`.

## Archived receiver clocks on 2026-12-08

In a synthetic audit on macOS arm64 with CPython 3.11.14 and OpenSSL 3.6.2, the archive had the receiver export and custody statement by 00:00:34 UTC. The dual-signed notice claimed generation at 00:00:38. Audits at 00:00:37 and 00:00:38 returned the same held attempt, adopted notification and adopted attempt, with clock notes. At the earlier instant the direct notice finding and signing authority were unproven. A later retry reported `status_key_grant_not_current` for the notice hold and `revoked` for the operation refusal.

The standalone distribution passed 199 tests with no skips on macOS arm64 under CPython 3.11.14 / OpenSSL 3.6.2 and CPython 3.14.8 / OpenSSL 4.0.3. Each run exchanged eight scenarios with the earlier distribution at `ad54788260af6dfbad04b34b9022045dd6690b7a`. The SHA-256 of the compact, key-sorted distribution `files` map excluding `VALIDATION.md` is `0f123f4e2991266972fc982e197803f866c75c1c19e84e4ff17d198a2f2b3058`.

## Archived successor signatures on 2026-12-07

The [cutover archive](ARCHIVE-AUDIT.md#audit-a-notice-after-the-signature-cutover) was read from a fresh copy of the distribution on macOS arm64 with CPython 3.11.14 / OpenSSL 3.6.2 and CPython 3.14.8 / OpenSSL 4.0.3. Each run passed 198 tests, including all 12 migrated archive tests, and exchanged eight scenarios with the earlier distribution at `ad54788260af6dfbad04b34b9022045dd6690b7a`.

The synthetic timestamp established the ML-DSA-65 notice's existence by 09:45:14 UTC. Direct OpenSSL checks verified the notice, the registrar's approval, the RFC 3161 token and four signed administrative records. The receiver held the exact notice once, then adopted it. Re-signing the same payload produced a different original with no matching witness, timestamp or receiver decision in the packet. The original ES256 warehouse report matched the report from `433d7cd65aa079a5907f016d00d62c76c8517522` byte for byte on the same CLI.

With LibreSSL 3.3.6, the successor signature was unproven and the timestamp verifier reported missing historical-time options. The signed case link still matched. A separate test disabled only ML-DSA-65 verification and retained the timestamp bound.

The SHA-256 of the compact, key-sorted distribution `files` map excluding `VALIDATION.md` is `30ce94d60406e080a8cea95f3fa03e8bf2c87275c458059b58671d58c40f6c19`.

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

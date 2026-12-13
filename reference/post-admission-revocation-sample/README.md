# VATE post-admission runtime-key revocation sample

Run a local demonstration of what happens when a runtime key is revoked after
VATE has allowed an operation. The sample preserves the original `allow`, checks
signed key status before the provider accepts work, and exports evidence that a
separate reader can check.

The operation creates two small text files. Eight scenarios cover revocation
before and after acceptance, partial effects, a lost response, conflicting status,
and a repeated signature. This is a single-provider technical sample with
disposable test keys and a fixed clock. See [CONTRACT.md](CONTRACT.md) for the
decision rules and evidence limits.

A second profile, selected explicitly, follows the status authority through a
signature migration: status notices signed with ES256, with ML-DSA-65, or with
both over one payload, and a successor key the receiver either pinned in advance
or accepts later from a registrar it selected. See
[Run the status-signature migration scenarios](#run-the-status-signature-migration-scenarios).

An offline auditor can check when a signed revocation notice existed, whether its signer held authority at signing, and how the receiver handled those exact bytes. The [archive audit](ARCHIVE-AUDIT.md) includes a receiver that held an ML-DSA-65 notice and later adopted it after registering the successor key.

## Prepare an environment

Use **CPython 3.11–3.14 on macOS or Linux** with OpenSSL on `PATH`.
Run `openssl version` in the shell you will use for the sample. If it reports
LibreSSL, put the directory containing the OpenSSL executable first on `PATH`.
See [VALIDATION.md](VALIDATION.md) for the tested combinations.

The sample uses Python's standard library, including SQLite and POSIX file
locks. No Python package installation is required. Windows is not supported
by this sample.

The eight original scenarios need ES256 only. Running all migration scenarios
also requires ML-DSA-65, available in OpenSSL from 3.5. A receiver with an
older OpenSSL can still act when its policy is satisfied by ES256 alone.
The environment check below reports the local capability.

Extract the entire distribution into a fresh folder; keep `sample/` and
`reference/` together. Do not overlay it onto an older copy.
Run the following from that folder. The examples use an existing Python 3.12;
substitute another version in the range above if needed.

Choose a work directory outside the distribution. For a quick temporary run:

```sh
work_dir="$(mktemp -d "${TMPDIR:-/tmp}/vate-revocation.XXXXXX")"
```

For a record you want to keep, use a new permanent directory instead. Replace
the example path with your chosen location before running this alternative:

```sh
work_dir="/absolute/path/to/new-vate-revocation-work"
mkdir -m 700 "$work_dir"
```

Then prepare the virtual environment and check the distribution:

```sh
python3.12 -E -s -B -m venv --without-pip "$work_dir/venv"
sample_python="$work_dir/venv/bin/python"
"$sample_python" -E -s -B check_environment.py
```

Keep these shell variables in the same terminal for the commands below. The
environment and results live outside the distribution. `-E -s -B` ignores Python
environment settings and user packages, and avoids writing bytecode. Nothing is
downloaded by these commands. If Python, its `venv`/SQLite modules, or OpenSSL are
missing, provision those tools using your platform's normal installation method
before continuing.

The check must return `"status": "ok"`. It verifies the listed source, document, and
saved-record files against `SOURCE-MANIFEST.json` and reports the selected tools.
This detects missing or changed files relative to the supplied manifest; it does
not establish who published the manifest or replace execution tests. Unlisted
Python modules, packages, bytecode caches, and native modules are rejected to
prevent leftover code from an earlier extraction being imported. If that check
fails, extract a fresh copy and use the commands above. Non-importable notes and
OS metadata are not checked as source files.

`"ml_dsa_65"` in the result is `"known-answer check passed"` when the selected
`openssl` verifies the bundled ML-DSA-65 signature and rejects it over a changed
message. An OpenSSL key or algorithm diagnostic on the known input gives
`"unsupported"`. A process failure or a wrong answer gives an error.
To make the check fail without ML-DSA-65, add `--require-ml-dsa-65`.

## Run all eight scenarios

```sh
run_dir="$work_dir/run"
"$sample_python" -E -s -B sample/run_demo.py run --out "$run_dir"
```

`run_dir` must not exist yet. A new run creates new synthetic operations; it is
not a recovery command for an earlier run. The program temporarily generates
P-256 test keys, signs test status and requests, and deletes the private-key
files when the run finishes. It does not use Keychain or any existing signing
key. No external provider is contacted.

The result is printed and saved as `SUMMARY.json`. Each scenario folder contains
`RESULT.json`, `evidence.json`, the selected public inputs, a store anchor, a
SQLite database, and observed output files. Keep the work directory in place if
you want to inspect the run later. The temporary-directory option is for a
disposable local trial.

| Scenario | Accepted | Files observed | Query outcome |
| --- | --- | ---: | --- |
| `active` | yes | 2 | `effect_observed` |
| `revoked-before` | no | 0 | `not_accepted` |
| `revoke-after-pull` | no | 0 | `not_accepted` |
| `revoke-after-accept` | yes | 2 | `effect_observed` |
| `partial-effect` | yes | 1 | `unknown` |
| `lost-response` | yes | 2 | `effect_observed` |
| `expired-conflict` | no | 0 | `not_accepted` |
| `same-input-resigned` | yes | 2 | `effect_observed` |

`not_accepted` records a local provider outcome; it does not erase the earlier
VATE `allow`. `unknown` retains uncertainty, including a partially completed
operation. Revocation after acceptance does not cancel work already accepted.

The clock starts at 2026-10-23 00:00 UTC for each scenario. Signatures and store
identifiers can differ across runs, so compare the outcomes and bindings rather
than expecting identical evidence hashes.

## Run the status-signature migration scenarios

ML-DSA-65 protects status-authority notices and successor-key registrations.
The runtime still proves possession with ES256. The original demo admission is unsigned.

```sh
migration_dir="$work_dir/migration-run"
"$sample_python" -E -s -B sample/run_demo.py run --profile local-runtime-status-migration-demo-v1 --out "$migration_dir"
```

`migration_dir` must not exist yet. The run creates new stores of the
`local-runtime-status-migration-demo-v1` profile. It generates disposable P-256
and ML-DSA-65 test keys, plays the status authority, the registrar, and the
runtime against the local provider, and deletes the private keys when it
finishes. Without ML-DSA-65 the command exits with code 2 and
`"error": "ml_dsa_65_unsupported"`, and creates nothing.

The receiver's policy in these scenarios requires ES256 before +10 seconds, both
signatures or either one from +10 (the overlap), and ML-DSA-65 from +20 (the
cutover). A held request records no revocation. After registration, a new
attempt can present the identical notice. If a signature is missing, present
the payload with the required signatures together in one notice.

| Scenario | What the receiver reads | Decision | Files observed |
| --- | --- | --- | ---: |
| `es256-before-overlap` | ES256 notice before the overlap | accepted | 2 |
| `overlap-both-signatures` | one payload with both signatures; both required | accepted | 2 |
| `overlap-both-missing-one` | ES256 only; both required | held: `status_signature_missing` | 0 |
| `overlap-either-one-signature` | ES256 only; either one allowed | accepted | 2 |
| `legacy-receiver-compact` | a store of the original profile: the two-signature JSON, then the ES256 compact JWS rebuilt from it | `status_unavailable`, then accepted | 2 |
| `cutover-during-verification` | same ES256 notice at +19, then submitted across +20 | adopted at +19, held at +20 (`status_signature_missing`) | 0 |
| `cutover-held-then-revoked` | ES256 revocation after the cutover; then the same payload under ML-DSA-65 | held, then `revoked` | 0 |
| `revocation-survives-cutover` | ES256 revocation before the cutover; restart; newer ML-DSA-65 `active` | `revoked` both times | 0 |
| `resigned-same-payload` | one payload under ES256, later under ML-DSA-65 | repeat, accepted | 2 |
| `conflicting-payload` | another payload at the same sequence from the authorized key | `authority_conflict` | 0 |
| `adopted-but-not-permitting` | authenticated `active` past its update time; then `suspended` | `status_stale`, then `status_not_active` | 0 |
| `revoked-between-pull-and-acceptance` | revocation committed after the pull, before acceptance | `revoked` | 0 |
| `revoked-after-acceptance` | revocation committed after acceptance | accepted; not cancelled | 2 |
| `accepted-before-revocation` | accepted earlier; revocation and a repeated request later | `already_accepted` | 2 |
| `partial-effect-then-revocation` | fault after the first file; revocation; repeated request | `unknown`, then `already_accepted` | 1 |
| `lost-response-then-retry` | response lost after completion; repeated request | `unknown`, then `already_accepted` | 2 |
| `successor-registration-revocation` | one revocation three times: unregistered key; registration for another purpose; registration for runtime status | held, held, `revoked` | 0 |
| `successor-registration-active` | notification from an unapproved key; `active` before and after registration | not stored; held; accepted | 2 |
| `registration-period-boundaries` | notice issued before the registered period; decision time at the period's end | held twice | 0 |

`RESULT.json` labels its `steps` array with `"steps_order": "call_return_order"`.
The calls appear in the order they returned. In the two revocation races,
read the event IDs in `evidence.json` to see which transaction committed
first. The notification is the `status` event with `body.source` set to `notification`.

- In `revoked-between-pull-and-acceptance`, the demo delivers the notification
  after the signature checks on the fetched notice and the runtime's proof,
  before taking the write lock for the acceptance decision. After `consumed`,
  the export records the notification, the clock check, adoption of the fetched
  notice (a `status` event whose `body.source` starts with `pull:`), and the
  refusal. The fetch itself has no event.
- In `revoked-after-acceptance`, the demo delivers the notification after
  acceptance commits and before the first file write. The export records the
  accepting `decision`, the notification, and the `native` completion in that
  order. Both files were observed. Individual writes have no recorded timestamp.

The 18 migration-profile folders also include `status-policy.json`. Read
`legacy-receiver-compact` with the original profile's selection and anchor.
It shows how a receiver using the original profile handles the same notice.

## Inspect an existing run without repeating its effects

In the same terminal, continue with the variables above. In a later terminal,
return to the distribution folder and set the variables to the original saved
work directory. Do not create a new run to recover the old one:

```sh
work_dir="/absolute/path/to/the-original-work-directory"
sample_python="$work_dir/venv/bin/python"
run_dir="$work_dir/run"
migration_dir="$work_dir/migration-run"
```

Query a saved case:

```sh
"$sample_python" -E -s -B sample/run_demo.py query "$run_dir/lost-response"
```

Export its saved evidence to a new file:

```sh
"$sample_python" -E -s -B sample/run_demo.py export "$run_dir/lost-response" --out "$work_dir/reexport.json"
```

Check that export using the separately retained public selection and store
anchor:

```sh
"$sample_python" -E -s -B sample/read_evidence.py "$work_dir/reexport.json" --selection "$run_dir/lost-response/selection.json" --anchor "$run_dir/lost-response/anchor.json"
```

The reader returns `"verified": true` and `"outcome": "effect_observed"` for this
case. A verified record can also describe `unknown` or `not_accepted`: verification
of the record and success of the operation are different results. For an export
received from someone else, select the expected keys and anchor independently;
accepting whatever selection accompanies the export does not establish trust.

`query` and `export` read a store with the rules of the profile it was created
under. For a status-migration case, also pass the separately retained status
policy to the reader:

```sh
case_dir="$migration_dir/successor-registration-revocation"
"$sample_python" -E -s -B sample/run_demo.py export "$case_dir" --out "$work_dir/migration-reexport.json"
"$sample_python" -E -s -B sample/read_evidence.py "$work_dir/migration-reexport.json" --selection "$case_dir/selection.json" --policy "$case_dir/status-policy.json" --anchor "$case_dir/anchor.json"
```

The reader checks the exported originals under its own policy and recomputes
the adoption decisions and refusal reasons. For this case it returns `"decision_reasons"` of
`status_key_not_authorized`, `status_key_not_authorized`, `revoked`.

For both profiles, the reader checks the recorded decisions against the
originals before calling the signature verifier. For example, a proof for another attempt
can explain a `proof_invalid` refusal. A `revoked` refusal requires a proof
bound to the current attempt. The provider checks that proof before using
revocation as the reason to stop, and it inspects the output directory
only if the operation has passed the earlier checks.

An ES256 success requires both signature integers to be positive and below
the P-256 group order. A value outside that range can explain an invalid
signature.

For a given key, the same signing input and signature must have the same
verification result throughout the history. The issuer's authority can
change between decisions. In the migration profile, reaching a second key
means the first key failed verification. An outage leaves the result for
the interrupted key open. In the original profile, a receiver can reject a
pull before the notice's issue time and store the same notice later.

The reader replays those rules with the signature results. Exit code 0
confirms the recorded decisions and grants no permission to run the operation.
An independently detectable contradiction returns 1 even during a verifier
outage. A malformed record or a wrong policy file also returns 1 with
`verified: false`. Exit code 2 leaves verification incomplete.

### Resolve an incomplete read

For either profile, check the `error` from `sample/read_evidence.py` before
retrying. Keep the original files and your independently retained inputs.

| `error` at exit 2 | What to check |
| --- | --- |
| `profile_mismatch` | Match the export and anchor to the intended profile. Supply `--policy` only for the status-migration profile. |
| `reader_algorithm_unsupported` | Use a verifier that supports the reported `algorithm`. A recorded successful ML-DSA-65 signature needs verification even if ES256 alone authorized the operation. |
| `reader_verification_unavailable` | Inspect `unavailable` for the reason a required check could not finish. |

For `legacy_key_encoding_unresolved`, the historical decoder failed on a key
encoding the reader cannot classify independently. The key's validity is
still open. Keep the exact selection bytes and the original SPKI fingerprint.
Use a reader that can decode the original representation. Re-encoding the key
changes the saved input. Searching later key blocks for a matching fingerprint
can change which key the decoder selected.

For `io_failed`, check the storage connection and available resources before
retrying the same files. This includes interrupted reads and timeouts.
The reader requires regular files. A missing or invalid path, an explicit
access denial, a socket or another failed input safety check returns 1.

For `executable_missing`, `launch_failed`, `timeout` or `process_failed`, check
the local tool before a bounded retry. For example, the ES256 verifier must
return a successful exit and `Verified OK` with empty standard error. A warning
alongside that success message leaves verification incomplete with `process_failed`.

### Inspect a recorded timeout

To inspect a simulated verification timeout, read this saved record from the
distribution folder. The test signed the revocation notice with a disposable
ML-DSA-65 key. Its protected `kid` was `status-key`, which matched neither
candidate's identifier, so the provider tried its preselected key first.
The test substituted a timeout for that verification call and exported the
store before any retry.

```sh
case_dir="fixtures/status-migration-v1/outage-before-offered-key"
"$sample_python" -E -s -B sample/read_evidence.py "$case_dir/evidence.json" --selection "$case_dir/selection.json" --policy "$case_dir/status-policy.json" --anchor "$case_dir/anchor.json"
```

In this preselected-key example, compare `provider_tried_keys` and
`reader_matched_key` in `provider_tool_observations` with `successor.key` in
`status-policy.json`. The provider recorded trying only the preselected key.
An ML-DSA-65 reader returns `valid` for a different key attached to the
notice. That key had no authority to issue it. The operation stayed
`not_accepted` and `status.revoked` stayed `false`. Follow the observation's
`event` to `body.status_assessment.signatures[].tried` in this export.
Compare the parsed JSON with `expected.json`. A reader without ML-DSA-65
returns a null matched key, as in `expected-unsupported.json`. Only the CLI
output has a trailing newline.

With a registrar policy, the reader's `registration.registered` describes the
end of the export. For a pull, the candidate keys come from the registrations
in place at `candidate_basis` and any offered key. The reader checks the
order of attempts, including the priority given to a matching `kid`.
At adoption, the issuer's grant must cover both the notice's issue time
and the decision time. [Reading a registered key](CONTRACT.md#reading-a-registered-key)

`reader_proof_observations` covers the runtime's proof of key possession.
Here `valid` also checks that the proof belongs to this attempt and was within
its validity window at the provider's recorded check time.

### Inspect the live store

For a live store, `query` and `export` accept `--profile` to
state the expected profile. Selecting the wrong profile returns
`profile_mismatch` with exit code 2.

An existing store keeps its profile and its history. `run` only creates new
stores; `run --continue-from CASE` exits with
`"error": "store_continuation_unsupported"` and creates nothing, because an
empty store would not hold that case's revocations, acceptance, or effects.

Use `query` and `export` after an interrupted response or failed export. They
read saved state and do not resubmit the operation. `query` returns exit code 2
for `unknown`. `query` and `export` also return JSON with exit code 2 when local
evidence is unavailable. A successful export returns 0 even if the saved outcome
is `unknown`. The reader returns 0 when its evidence checks pass; that does not
turn an unknown outcome into success.

When a migration store returns `evidence_capacity_reached`, use `query` for the
operation outcome and `export` for its history. The store closes to new
admissions while enough room remains to describe a completed or partial effect.

The store anchor binds the live database's filesystem identity as well as its
store ID and selected inputs. Keep a live case in its original storage location;
copying or replacing its database is not a supported recovery procedure. Do not
edit the anchor to bypass that check. You can move this **source distribution**
before creating a new run. You can also move the exported evidence and its
separately trusted selection/anchor for an offline reader check; the reader does
not reopen the live database. Copy each input as a regular file with one
directory entry. The reader rejects symbolic links and hard-linked copies.

## Run the regression tests

```sh
"$sample_python" -E -s -B sample/test_revocation.py
```

```sh
"$sample_python" -E -s -B test_environment.py
```

```sh
"$sample_python" -E -s -B sample/test_archive_audit.py
```

```sh
VATE_SAMPLE_ML_DSA_65=required "$sample_python" -E -s -B sample/test_archive_migration.py
VATE_SAMPLE_ML_DSA_65=required "$sample_python" -E -s -B sample/test_status_migration.py
```

The test suites cover original provider behavior, distribution and relocation,
offline archive audits, and status-signature migration. They use temporary
synthetic stores and keys. The provider tests exercise both SQLite `WAL` and
`DELETE` journal modes. The demo uses `WAL`.

Both migration suites check the selected OpenSSL with a known signature.
`VATE_SAMPLE_ML_DSA_65=required` requires ML-DSA-65 support.
`VATE_SAMPLE_ML_DSA_65=absent` requires a tool that reports the algorithm as
unsupported. With the variable unset, tests that need ML-DSA-65 report a skip
when it is absent. An inconclusive capability check stops either suite in all
three modes. Both suites also use ES256. The archive tests need the
[historical timestamp verification options](ARCHIVE-AUDIT.md) as well.

## Included sources and scope

`sample/` contains the runtime-key revocation demonstration.
`reference/` contains four unchanged modules from VATE commit
`6c9bc7434c3fa2298268ced27afe5cefd0c85ee6` needed to construct and check the
original demo admission. `fixtures/` contains saved public records: three exports
of the original profile written by the sample at commit
`ad54788260af6dfbad04b34b9022045dd6690b7a`, five exports of the status-migration
profile with expected reader results, the warehouse and
[cutover](ARCHIVE-AUDIT.md#audit-a-notice-after-the-signature-cutover)
archive-audit packets, and the ML-DSA-65 known-answer vector. The NIST ACVP verification case includes public inputs and
its published expected result. All signing keys used to generate scenarios are disposable.
`SOURCE-MANIFEST.json` records all paths and SHA-256 hashes. The manifest
excludes itself. The code can run without the original repository checkout.

The original admission is an unsigned local VATE demo artifact. The sample's
cryptographic checks cover the selected status-authority signatures (ES256 and,
in the status-migration profile, ML-DSA-65), the registrar's ML-DSA-65
signature, and the runtime's ES256 possession proof. The original admission and
the runtime proof are unchanged by the status-migration profile.
The provider records its own local times. The optional archive reader checks
separately selected timestamp evidence for the saved notice. General certificate
revocation, remote cancellation and recovery of deleted provider history are
outside this demonstration's scope. It is a demonstration, not a production-ready
verifier or a general compatibility result.

Licensed under [Apache-2.0](LICENSE).

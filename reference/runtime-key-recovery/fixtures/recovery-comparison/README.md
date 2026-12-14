# Compare recovery decisions from retained originals

These seven fixed cases let a recipient compare how an implementation carries a
revocation into key replacement and distinguishes first acceptance from retries.
All originals are synthetic local records. The signing keys and live stores are
not needed to read them.

To [compare another implementation](#compare-another-implementation), choose
your expectations first and supply your reader's results with `--results`.

## Select inputs and expectations

[`manifest.json`](manifest.json) maps each case to its inputs and records the raw
SHA-256 of 24 files. `provider/` contains the exported history. `receiver/` contains
the selected trust configuration, retained checkpoints and, for cutover, a
separately retained migration export. In a deployment, obtain these receiver
inputs independently of the provider's export. Here they are published together
so another implementation can use exactly the same selected inputs.

Choose expected results before running the reader. The three supplied files
describe specific verifier conditions:

- [`expected-supported.json`](expected-supported.json): an ES256/ML-DSA-65 verifier
  capable of decoding the historical keys in both `inner-*` cases.
- [`expected-unsupported.json`](expected-unsupported.json): ES256 available and
  ML-DSA-65 unsupported. The swapped-input cases still return 1.
- [`expected-key-outage.json`](expected-key-outage.json): a PQ-capable verifier
  whose `pkey -pubin` conversion command fails. The two PQ-only histories still
  verify; the cutover and historical-encoding cases return 2.

The expected decisions come from the cases below. Receipt and revocation digests
come from the corresponding original bytes, located by
[`mapping.json`](mapping.json). Its event numbers are the journal's 1-based `index`
values. `acceptance_event` locates the first receipt, `registration_event` the
approval, and `registration_status_event` the status used for registration.

To reproduce `operation_sha256`, take `input.operation` from the journal's
`acceptance_event`. Encode just that object with the [demo JSON
rules](../../../post-admission-revocation-sample/reference/execution-evidence-demo/demo_contract.py#L67).
Sort object keys recursively, escape non-ASCII characters, omit whitespace
between tokens and hash the UTF-8 bytes with SHA-256. Use lowercase hex.
Repeat for each `retry_events` entry. The complete journal line and its newline
are outside this digest. For `first_receipt_sha256`, hash the Base64-decoded
receipt bytes directly.

To reproduce `revocation_sha256` in `mapping.json`, compute SHA-256 over the
first signed revocation the receiver adopted for the old key.

- In `refused` (journal `index` 3) and `accepted-unknown` (journal `index` 5),
  hash the ASCII bytes of the `input.status` string.
- In `cutover`, find the `status` event with `id` 6 in the
  [migration export](cutover/receiver/migration-export.json). Base64-decode
  its `body.raw` value and hash the decoded bytes.

The checker verifies these event roles, the registration's status reference,
the original receipt, the revocation bound by the approval and the retry
references against the journals. It compares the mapped operation digest with
the accepted submission and each retry. A journal may also contain a refused
attempt to submit different work. For the historical-key cases it
checks the selected role and retained fingerprint. Their source path, source
digest and transformation text are provenance notes; checking those notes against
the source history is separate from reading the transferred inputs.
Compare against your own expected file by passing
its path to `--expectations`.

| Case | Evidence and decision basis | Expected result with a capable reader |
| --- | --- | --- |
| `cutover` | Two earlier refusals, an ES256 revocation, then a higher ML-DSA-65 active notice for the old key. The approval binds that first revocation. The replacement receives a new permit for the same operation bytes. | Old key stays revoked; one generation-1 acceptance and one recorded effect. |
| `refused` | The old ML-DSA-65 key is revoked before the operation can be accepted. A later approval referring to the second revocation is refused. The correct approval binds the first. | One generation-1 acceptance and one recorded effect. |
| `accepted-unknown` | The old ML-DSA-65 key's acceptance is durable before a synthetic fault at entry to the file writer. Recovery registers a new key, then presents a new permit for identical work. | One generation-0 acceptance, zero effect records, `accepted_effect_unknown` retained. |
| `inner-runtime` | A copy of the [overlap history](../../../post-admission-revocation-sample/fixtures/status-migration-v1/overlap-both-signatures/) uses a non-minimal length inside its runtime key's ASN.1 structure. The copy retains the original signatures and key fingerprints. | The historical accepted operation is reproduced. |
| `inner-authority` | The same transformation is applied to the old status-authority key. | The historical accepted operation is reproduced. |
| `wrong-checkpoint` | The `accepted-unknown` checkpoint names a different receiver selection from `refused`. The reader detects that mismatch before comparing the journal bytes. | Input contradiction, exit 1, including during a verifier outage. |
| `wrong-migration-export` | The `cutover` journal is paired with another valid migration export. | Input contradiction, exit 1, including during a verifier outage. |

In `refused` and `accepted-unknown`, all eight submissions in each journal use
the same `resumed-work` ID and identical operation bytes. The
[fixed-pair test](../../test_recovery_vectors.py) checks all 16 submissions,
including refusals. Each `operator-observations.json` records the local harness's writer calls
and file counts. Both have zero files before recovery and after registration.
`refused` then completes one write operation producing two files; `accepted-unknown`
never calls the replacement writer. Neither retry calls it. Those counts are
harness observations, separate from what signatures and the portable journal
establish. A reader cannot infer zero external effects from an absent effect
record.

## Read after transfer

From the repository root, copy this directory to a new location and run the reader
with the expectation file you selected. Use Python 3.11–3.14. For the
supported results below, the `openssl` on `PATH` must verify ES256 and ML-DSA-65
and decode both historical key encodings. The reader writes no operation files.

Use ordinary copies of the receiver inputs. A selection or checkpoint with
multiple hard links fails the file check even when its bytes are unchanged.
For a journal read that returns `unsafe or oversized file`, check file type,
link count and size before comparing digests.

```sh
recipient_dir="$(mktemp -d)"
cp -R reference/runtime-key-recovery/fixtures/recovery-comparison "$recipient_dir/inputs"
python3 -E -s -B reference/runtime-key-recovery/check_recovery_vectors.py \
  --vectors "$recipient_dir/inputs" \
  --expectations "$recipient_dir/inputs/expected-supported.json" \
  --out "$recipient_dir/observed.json"
```

A match reports `matched: true`, `cases: 7`, and no `different_cases`. The checker
first checks the fixed file inventory and mapping, then invokes the normal journal or
migration CLI for each case. Its own exit codes are 0 for a match, 1 for a
comparison difference, and 2 when the comparison cannot run. Each case's `exit`
is the underlying reader's 0/1/2 result. Select `expected-unsupported.json` for a
verifier without ML-DSA-65; a successful comparison then includes five incomplete
case reads.

### Test a key-decoder outage

Changing the expectation file alone does not create a key-decoder outage. This
test supplies a temporary OpenSSL wrapper that fails only `pkey -pubin`, compares
with `expected-key-outage.json`, then restores the real command and compares the
same originals with `expected-supported.json`:

```sh
VATE_SAMPLE_ML_DSA_65=required python3 -E -s -B \
  reference/runtime-key-recovery/test_recovery_vectors.py \
  FixedRecoveryVectors.test_fixed_outage_and_restoration_never_hide_swapped_inputs -v
```

The wrapper stops conversion of both historical ES256 keys. All three
incomplete reads report `process_failed`. If only the altered key in
`inner-runtime` or `inner-authority` fails to decode and the other key
decodes successfully, the migration reader reports `legacy_key_encoding_unresolved`
in `unavailable`. Map it to `reason` and retry with a decoder that accepts
the saved representation. Keep the original key bytes and fingerprint.

For a different cryptographic backend, the corresponding fault is failure to
complete historical ES256 key decoding while canonical ML-DSA-65 signature
verification remains available. Backend diagnostic strings need not match;
the supplied file describes this reference command's classifications.

### Read a single case

For a single recovery, use the manifest's `journal`, `selection`, `checkpoint`
and `earlier` paths with [`read_journal.py`](../../read_journal.py). The `cutover`
case also specifies `migration_export`, passed as `--migration-export`.
The two `inner-*` cases use the status-migration reader with their `evidence`,
`selection`, `policy` and `anchor` paths. The historical reader's
`unavailable` field is represented as `reason` in comparison results.

For example, read the transferred runtime-key case directly:

```sh
python3 -E -s -B reference/post-admission-revocation-sample/sample/read_evidence.py \
  "$recipient_dir/inputs/inner-runtime/provider/evidence.json" \
  --selection "$recipient_dir/inputs/inner-runtime/receiver/selection.json" \
  --policy "$recipient_dir/inputs/inner-runtime/receiver/status-policy.json" \
  --anchor "$recipient_dir/inputs/inner-runtime/receiver/anchor.json"
```

## Compare another implementation

Run your reader on the journal or migration export and the receiver inputs listed
for each case. Map its findings to a JSON object keyed by all seven case IDs.
`--results` reads that object directly. It does not run your reader or translate
its output. Use [expected-supported.json](expected-supported.json) as a field
and type example. Supply values from your own run.

For each successful read, report `exit: 0` and `verified: true`. For the two
`inner-*` cases add the migration reader's `outcome`, `observed_files` count
and ordered `decision_reasons` array. For a recovery journal add these fields
instead.

- `old_key_algorithm` and `replacement_algorithm` name the two execution key algorithms.
- `old_revocation_sha256` identifies the first adopted signed revocation, and the
  registration approval must bind that digest and the receiver's selected scope.
- For `cutover` also include `cutover_revocation`. Its `notice_sha256` comes from
  the separately retained migration export. Its `approved_revocation_sha256`
  comes from the approval.
- `registration_status_evidence` reports `verified_active` only after verifying
  the replacement's status at its recorded registration event.
- `operation_generation` and `first_receipt_sha256` identify the original accepted
  submission. The latter covers the Base64-decoded `admission_receipt` of that
  event, not a later response's receipt.
- `acceptance_count` and `effect_records` count the verified events for the
  manifest's operation ID.
- `operation_outcome` remains `accepted_effect_unknown` until a matching effect
  record can be verified. Repeated submission with a new permit supplies no such
  evidence.

For a failed or incomplete read, report `exit`, `verified: false` and the
reader's `error`. Use the following fields for the selected reader profile.

| Reader exit | Journal `error` | Migration `error` | Additional comparison field |
| --- | --- | --- | --- |
| 1 | `invalid_input_or_history` | `invalid_evidence_or_input` | None |
| 2 | `algorithm_unsupported` | `reader_algorithm_unsupported` | Copy `algorithm` |
| 2 | `verification_unavailable` | `reader_verification_unavailable` | Set `reason` from the journal's `reason` or the migration reader's `unavailable` |

For `profile_mismatch`, the migration reader returns exit 2, `verified: false`
and `selected_profile`. Check the export and anchor against that profile.
The response has no `reason` or `algorithm` field. Supply `--policy` only for
a migration export and repeat the read before comparing.
Omit platform-specific diagnostic text. The checker compares every field
and JSON type exactly.

For a comparison of the full set, include all seven IDs and their required
fields in your expectations. With `--results`, `matched: true` covers only the
cases and fields in the two files you supply. Check that `cases` is 7.
If you omit the same case from both files, the checker cannot detect the omission.

Inputs must be UTF-8 JSON with unique object member names and finite numbers.
With `--vectors`, the checker applies these rules to every inventoried JSON file
and every JSONL record, including the operator observations. The
`vate-recovery-comparison-1` manifest and mapping accept only the fields
defined for each case and mapping row.

With `--results`, you choose the fields for comparison. Both the expectations
file and the results file must contain at least one case. Each case
must have a nonempty ID and a result object with at least one field. Empty
case sets, empty rows, duplicate members, `NaN`, infinities and malformed
structures produce exit 2 with `comparison_input_or_reader_failure`. Valid
inputs that differ in case IDs, fields, types or values produce exit 1.

```sh
python3 -E -s -B reference/runtime-key-recovery/check_recovery_vectors.py \
  --results /path/to/implementation-results.json \
  --expectations /path/to/recipient-expectations.json
```

Use a new file path for `--out` in either mode. With `--results`, it saves
the exact bytes compared. If the path already exists, the checker leaves it
unchanged. A failure to create or write the file returns exit 2 even if the
comparison already found a difference.

A match does not establish how another implementation produced its results.
These local examples retain the
[reference example's scope](../../README.md): one receiver, one replacement,
local clock and file observations, and unsigned admission receipts. Successful
history verification supplies no permission to execute a new operation.

### Numbers in custom comparisons

The fixed cases use integer counts and exit codes. Custom numbers with a
decimal point or exponent compare by exact decimal value, including the sign
of zero. For example, `1.0` matches `1e0` and differs from integer `1`. Decimal
input that overflows binary64 (such as `1e999`) is rejected. A tiny value such
as `1e-400` stays nonzero.

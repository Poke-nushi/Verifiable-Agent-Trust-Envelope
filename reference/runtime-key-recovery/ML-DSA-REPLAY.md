# Check which ML-DSA-65 approval names the first revocation

A receiver has two signed revocations for one execution key. Two signed
approvals propose the same replacement. Only one approval identifies the
first revocation the receiver retained. Use this example to compare how
two readers choose it from the signed originals.

The comparison stops at the approval check. Both readers report
`registration: "not_evaluated"` and `operation_authorization: "not_evaluated"`.
Actual [registration](README.md#what-authorizes-recovery) also requires a
fresh challenge, proof of possession and current active status. The
[seven recovery cases](fixtures/recovery-comparison/README.md) cover full
histories, including operation acceptance and retries.

## Compare the same originals

Run from the repository root with Python 3.11–3.14, Node.js 22 or later and
an `openssl` command on `PATH`. Keep `runtime-key-recovery` and
`post-admission-revocation-sample` together under `reference/`.
For the positive comparison, both the command and Node's built-in crypto API
must verify ML-DSA-65. Each reader checks a
[known signature and an altered message](../post-admission-revocation-sample/fixtures/ml-dsa-65/known-answer.json)
before relying on that capability. The Node reader uses its own crypto
backend even when the command on `PATH` changes. Use a regular file with
one hard link for the known answer. A missing or multiply linked copy
stops the probe with `io_failed`.

Copy the recipient inputs and use separate output files for each reader.

```sh
recipient_dir="$(mktemp -d)"
cp -R reference/runtime-key-recovery/fixtures/ml-dsa-replay "$recipient_dir/inputs"
for reader in reference node; do
  python3 -E -s -B reference/runtime-key-recovery/check_status_replay.py \
    --profile ml-dsa-65 --reader "$reader" \
    --input "$recipient_dir/inputs/input.json" \
    --expectations "$recipient_dir/inputs/expected-supported.json" \
    --out "$recipient_dir/$reader.json"
done
```

Each comparison should report `matched: true` and `cases: 1`. Open
`selected-approvals` in the saved files. All six signatures are valid.
The table gives the event numbers in the
[original journal](fixtures/recovery-comparison/refused/provider/journal.jsonl).

| Event | Signed statement | Result |
| --- | --- | --- |
| 3 | Old key revoked | `key_revoked` with the SHA-256 of the complete event 3 notice |
| 5 | Old key revoked again | `key_revoked` retaining event 3 |
| 8 | Old key active at a higher sequence | `key_revoked` retaining event 3 |
| 11 | Proposed replacement active | `active`, with no revocation recorded for this key |
| 16 | Approval names the event 5 revocation | `recovery_approval_invalid` |
| 19 | Approval names the event 3 revocation | `approval_matches` |

Compare each approval's `authenticated_payload.revocation_sha256` with
`first_revocation_sha256` on that row. The latter identifies the old key's
first adopted revocation in this excerpt. It equals the `original_sha256`
of the event 3 observation. The digest includes the compact JWS signature.

To read without an expectation file, use either command.

```sh
python3 -E -s -B reference/runtime-key-recovery/read_ml_dsa_approvals.py \
  "$recipient_dir/inputs/input.json"
```

```sh
node reference/runtime-key-recovery/replay_ml_dsa.mjs "$recipient_dir/inputs/input.json"
```

The Python reader uses the existing [receiver rules](recovery.py).
The [Node reader](replay_ml_dsa.mjs) evaluates status and approval independently
of Python. It shares [status and input handling](replay_common.mjs) with the
Node ES256 reader. Both backends use OpenSSL. The comparison tests independent
decision code, with each implementation selecting its own verification keys
from the same recipient configuration.

## Choose the evidence and check the result

Retain the [input manifest](fixtures/ml-dsa-replay/input.json), selection,
store identifier, proposed replacement key, observation times and order
independently of the party supplying the signed statements. The example ships
them together for reproduction. The readers load only the manifest and its
selected files as case inputs. The [mapping](fixtures/ml-dsa-replay/mapping.json)
links the originals to the source events. Neither reader reads that mapping,
the journal, stored decisions or the expectations.

Use format `vate-ml-dsa-65-approval-replay-1` and exactly the fields below.
The [file references and JSON limits](STATUS-REPLAY.md#choose-the-recipients-inputs)
also apply here. The [selection checks](recovery.py#L144-L170) use the
`local-runtime-key-recovery-ml-dsa-65-v1` profile. Paths and SHA-256 values
select exact bytes. Keep each compact JWS as ASCII without a trailing newline.
Apply the [compact JWS encoding checks](STATUS-REPLAY.md#check-the-compact-jws-encoding)
to notices and approvals alike. Check the header and payload object types,
member names, nesting and integer limits before verifying a signature.
Within the 1 MiB file limit, a failure of these checks, a JWS above 65,536
bytes or a noncanonical base64url segment gives `not_checked`.

| Recipient input | How the reader uses it |
| --- | --- |
| `selection` | A file reference to the ML-DSA-65 recovery profile with `predecessor: null`. Its raw SHA-256 must match the signed `context`. It fixes the receiver, agent, old execution key and three distinct authority keys. |
| `store_id` | The receiver's canonical lowercase UUID. It must match the signed approval. The example takes it from the receiver openings at events 1 and 6. |
| `replacement` | A file reference to the proposed ML-DSA-65 public key. Events 16 and 19 supply identical public PEM bytes. The recipient chooses which candidate to compare. |
| `notices` | An ordered list of 1–64 entries. Each has `id`, `at`, an `original` file reference and a selected `target` of `old` or `replacement`. |
| `approvals` | An ordered list of 1–64 entries with `id`, `at` and an `original` file reference. Each approval is checked separately against the same accumulated status. No approval consumes a registration slot. |

IDs are unique nonempty strings across both lists. Use nondecreasing integer
Unix seconds from 0 through 9007199254740991, reading notices first. The
times describe recipient observations. The signatures do not prove those
times or the completeness of the excerpt.

Compare `input_sha256` and `context_sha256` with the raw manifest and selection
hashes. The `*_spki_sha256` values hash the DER bytes inside each canonical
public PEM. The sample requires the [ML-DSA-65 SPKI encoding](../post-admission-revocation-sample/sample/status_migration.py)
with absent parameters. It uses the status authority for notices and the
recovery authority for approvals. The permit authority is reserved for
another role. A header's `kid` never chooses the verification key.

A completed report has `algorithm: "ML-DSA-65"` and
`scope: "selected-notices-and-approvals"`. The `observations` and
`approvals` arrays follow the input order. Only observation rows have
a `target` field. On approval rows, `first_revocation_sha256` identifies the
first retained revocation of the old key, or is null if none was retained.

At report level, `verified: true` means the selected read completed.
Check `signature` for authentication and `outcome` for the decision on each
row. Only `valid` carries the authenticated header and payload.
A signature mismatch gives `invalid`. A failed format check
gives `not_checked`. The protected header must contain only `alg: "ML-DSA-65"`,
a nonempty `kid` of at most 128 characters, and the appropriate `typ`.
For notices use `vate-recovery-key-status+jws`. For approvals use
`vate-runtime-key-replacement+jws`. Verify the two original encoded segments
with pure ML-DSA-65, an empty context string and a 3309-byte signature.

Each key has separate [status memory](STATUS-REPLAY.md#which-values-affect-each-decision).
A later active notice cannot clear an earlier revocation. A same-sequence
conflict on the old key leaves its first revocation visible but blocks
the approval. Verify each well-formed approval even if the old key has no
confirmed revocation. Once signature checking has finished, choose the
first applicable `outcome` below.

1. Without an adopted old-key revocation free of conflicts, return
   `confirmed_revocation_required`.
2. If the candidate repeats the old key or any authority key, or has a
   retained revocation or conflict, return `replacement_key_ineligible`.
3. Require a verified approval binding the exact `context`, `store_id`,
   `receiver`, `agent`, `previous_key`, `replacement_key` and
   `revocation_sha256`. Require integer generations `from_generation: 0`
   and `to_generation: 1` and integer times satisfying
   `0 <= issued_at <= at < expires_at <= issued_at + 60`. Any extra or
   missing field, signature failure or mismatch gives `recovery_approval_invalid`.
4. Return `approval_matches` when all these checks pass. A suspended
   candidate can still have a matching approval. Its status would block
   registration.

## Change only the receiver's observation order

The first two notices have the same observation time. Reverse their order
in a copy while leaving every signed byte and time unchanged. Before running
either reader, set the expected first revocation to event 5. Approval 16
should now match and approval 19 should fail. The replacement in event 11
still has no revocation.

Use the [example script](prepare_replay_control.py) on a fresh copy of
the distributed example. It checks the original `input.json` and
`expected-supported.json` before reversing the first two notices. It writes
the new manifest and expectation under separate names and uses no reader
results.

```sh
python3 -E -s -B reference/runtime-key-recovery/prepare_replay_control.py \
  --profile ml-dsa-65 "$recipient_dir/inputs"
```

Compare both readers with the new expectation.

```sh
for reader in reference node; do
  python3 -E -s -B reference/runtime-key-recovery/check_status_replay.py \
    --profile ml-dsa-65 --reader "$reader" --input "$recipient_dir/inputs/reversed.json" \
    --expectations "$recipient_dir/inputs/expected-reversed.json" \
    --out "$recipient_dir/$reader-reversed-results.json"
done
```

Both comparisons should exit 0 with `matched: true`. That checks the
retained digest and both approval outcomes, including all six signature
results. Comparing against the original expectation would exit 1 even if
only the manifest's whitespace changed, because `input_sha256` covers
the exact bytes.

## Incomplete reads and retries

Reader exit 0 includes reproduced refusals. Exit 1 indicates an incorrect
argument count or a missing, unsafe, malformed or contradictory input.
Exit 2 means a required verification could
not finish. Incomplete reads contain no observations or approval decisions.
Use [expected-unsupported.json](fixtures/ml-dsa-replay/expected-unsupported.json)
for a reader known to lack ML-DSA-65. A match then records
`algorithm_unsupported` and reader exit 2. Only the known-answer probe
can establish lack of support. An exception during a later verification
reports `verification_unavailable`, even if the error mentions an
unsupported operation. Use the [recovery steps for each reason](README.md#retry-a-selected-replay)
and reread the same originals with a new output path. Neither reader
falls back to ES256.

The [comparison command](check_status_replay.py) uses the same
[comparison exits and failure rows](STATUS-REPLAY.md#what-the-comparison-checks)
as the ES256 example. Inspect `exit` in the saved `selected-approvals` row.
Without `--out`, an incomplete read produces a `reader` failure row on
standard error. For a completed read the checker hashes the specified manifest
and checks the reported selection digest, store ID, ordered statement
references, targets and times against it.

For example, the checker rejects a report of `approval_matches` and exits 2
if the approval falls outside its time window, either key has conflicting
claims at one sequence, or the approval names the wrong retained revocation.

The readers verify the signatures and bind the agent, receiver and keys
to the selected files. To check a candidate independently, compare the
manifest's `replacement.sha256` with the hash of the entire PEM file.
Compare `replacement_spki_sha256` with the hash of the DER bytes inside it.
The checker does not derive one from the other. Set the expected identities
and the reason for each refusal independently. If the report and expectation
share an incorrect receiver name or refusal reason, the comparison can match.

For the separate results-only comparison,
wrap your own reader report and its integer `exit` under `selected-approvals`
and follow the [results-only procedure](STATUS-REPLAY.md#supply-your-own-expectations).

Run the [tests](test_ml_dsa_replay.py) in an environment with both verifiers
and an ML-DSA-65 signing command for the synthetic controls.

```sh
VATE_SAMPLE_ML_DSA_65=required python3 -E -s -B -m unittest discover \
  -s reference/runtime-key-recovery -p test_ml_dsa_replay.py -v
```

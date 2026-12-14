# Reproduce a retained execution-key revocation

Read three signed status notices with two implementations and compare which
original each retains as the first revocation. The supplied ES256 sequence is
`active → revoked → active`. All three signatures verify. The final notice
leaves the execution key revoked, with the second notice's complete signed bytes
as its evidence.

This read-only example uses the [recovery sample's existing rules](recovery.py).
It evaluates a recipient-selected excerpt and public-key lookups. It does not
replay operation acceptance or issue a new permission. For the seven recovery
histories, including acceptance followed by an unknown outcome, use the
[separate recovery comparison](fixtures/recovery-comparison/README.md).

## Run both readers

Use Python 3.11–3.14, Node.js 22 or later with ES256 support, and an `openssl` on
`PATH` that verifies ES256. No additional packages are needed. Run these commands
from the repository root, with both `runtime-key-recovery` and
`post-admission-revocation-sample` present under `reference/`.

Copy the inputs to a separate directory:

```sh
recipient_dir="$(mktemp -d)"
cp -R reference/runtime-key-recovery/fixtures/status-replay "$recipient_dir/inputs"
```

Compare the existing Python decision rules with the supplied expectations:

```sh
python3 -E -s -B reference/runtime-key-recovery/check_status_replay.py \
  --input "$recipient_dir/inputs/input.json" --reader reference \
  --expectations "$recipient_dir/inputs/expected.json" \
  --out "$recipient_dir/reference-results.json"
```

Read the same originals with the independent Node.js implementation:

```sh
python3 -E -s -B reference/runtime-key-recovery/check_status_replay.py \
  --input "$recipient_dir/inputs/input.json" --reader node \
  --expectations "$recipient_dir/inputs/expected.json" \
  --out "$recipient_dir/node-results.json"
```

Each command reports `matched: true`, `cases: 1` and no `different_cases`. The
single comparison row contains three ordered status observations and eight key
lookups. Use a new `--out` path for each run; existing output files are preserved.

To read without an expectation file, invoke either reader directly.
Keep both sample directories in place for the Python reader.

```sh
python3 -E -s -B reference/runtime-key-recovery/read_status_sequence.py \
  "$recipient_dir/inputs/input.json"
```

```sh
node reference/runtime-key-recovery/replay_es256.mjs "$recipient_dir/inputs/input.json"
```

Both print a JSON report. The Node reader uses only built-in Node APIs. The Python
adapter calls `recovery.signed` and `_Decisions.status`. The two implementations
separately read the manifest, select the status authority, parse and authenticate
the original JWS, check scope and time, and retain the first revocation. They
share no status-decision code. Node's crypto API and the Python adapter's OpenSSL
command both use OpenSSL implementations; this is not a comparison of unrelated
cryptographic libraries.

## Choose the recipient's inputs

[`input.json`](fixtures/status-replay/input.json) selects the files, their raw
SHA-256 digests, observation order and local observation times. Retain that
manifest and the selection independently of whoever supplies the notices. The
sample publishes them together to make the synthetic inputs reproducible.
Compare the report's `input_sha256` with the SHA-256 of the exact manifest
bytes you retained. Both readers follow directory links before processing
a subsequent `..` in the manifest argument. They resolve the file references
from the directory containing that manifest. Use UTF-8 for the manifest
path, file references and link destinations. Run the commands in an
environment that passes these names as UTF-8 bytes. The comparison command checks
that the operating system encodes the manifest argument as the same UTF-8
bytes before launching either reader. Use it if the argument may contain
invalid bytes. A direct Node invocation can replace them with U+FFFD before
the script receives the filename.

| Input | Meaning |
| --- | --- |
| `selection` | The exact ES256 recovery configuration. Its raw digest is the signed `context`. `status_authority` verifies notices; `initial_key` is their execution-key target. |
| `notices[]` | Ordered entries with `id`, an `original` file reference, and `at` as an integer Unix time. Times must not decrease. The reader processes array order without sorting by signed sequence. |
| `queries[]` | Independent lookups with `id`, an `original`, `format`, recipient-selected `role`, and `context`. A role is a string of 1–128 Unicode code points or null. A null role or context leaves scope unresolved. |

A file reference has `path` and `sha256`. Reference paths must be relative,
contain no `..` components and stay inside the manifest's directory. The
manifest and referenced files must be regular files of at most 1 MiB with
one hard link. The readers reject a symlink in the final component of
either kind of path. The size reported by the filesystem and the number
of bytes read must each fit the file limit. An intermediate directory link
can point back inside the same directory tree. Both readers look for the
manifest directory's
device and inode among the resolved file's ancestors. Two spellings of
the same directory qualify. A separate copy with identical bytes does not.
Keep the files and directory links stable throughout the comparison.

The manifest has exactly
`format`, `selection`, `notices`, and `queries`, with format
`vate-es256-status-replay-1`. It permits 1–64 notices and 0–64 queries. IDs must be
nonempty strings unique within each list. An observation and a lookup may
share an ID. JSON object members must be unique. Observation times
must be integers from 0 through 9007199254740991.

Use UTF-8 without a byte order mark (BOM) for the manifest, selection and
lookup JSON files. Each JSON input and signed payload permits up to 32 nested
objects or arrays. Count the outer container as 1 and include empty containers.
Selection and notice numbers must be safe integers without decimal points or
exponents. The selection requires the recovery sample's P-256 SPKI PEM.

The [selection checks](recovery.py#L144-L170) require the profile
`local-runtime-key-recovery-v1`, the sample's fixed agent and runtime,
a canonical lowercase UUID for `lineage`, and 1–256 Unicode code points
each for `receiver`, `provider` and `resource`. The four key roles must
have distinct public keys.

### Check the compact JWS encoding

Each notice or approval must contain 1–65,536 ASCII bytes. The three
dot-separated segments must be nonempty, canonical unpadded base64url.
Decode and re-encode each segment. The spelling must match exactly,
including zero unused bits in the last character. A pinned file within
the 1 MiB file limit that fails these JWS checks gives `not_checked`.
A file above 1 MiB stops the read with exit 1.

For archived notices and approvals, both readers use the [original JSON
decoder](../post-admission-revocation-sample/reference/execution-evidence-demo/demo_contract.py)
as the decoding reference for protected headers and payloads. They recognize
UTF-8, UTF-16 and UTF-32, with or without a BOM, and preserve isolated
surrogates. An isolated surrogate in a key label does not invalidate the
notice.

Before checking a signature, require a JSON object for both the protected
header and the payload. Reject nesting beyond 32 containers, non-integer number
tokens and integers outside the range −9007199254740991 to 9007199254740991.
Within each object, member names must be unique after JSON escape decoding
when compared as sequences of UTF-16 code units. Apply this rule inside
arrays too. A supplementary character and two separately decoded surrogate
values can otherwise produce the same member name in a saved report.

A failed format check gives `signature: "not_checked"` and null authenticated
fields. Continue with the next statement, retaining any earlier revocation.
Verify signatures over the original encoded header and payload segments.
Hash the entire compact JWS, including its signature, for the retained digest.

[`mapping.json`](fixtures/status-replay/mapping.json) identifies source events
3, 5 and 8 in the fixed [format 1 journal](fixtures/journal-v1/journal.jsonl).
Each notice file contains the exact ASCII `input.status` value, including the
signature, with no trailing newline. The mapping records the source commit,
journal digest, observation times and extraction rule. The tests compare the
originals and times with the local journal, check the lookup sources and
match the retained digest to the value in the event 13 approval payload.
They do not verify that approval's signature as part of the excerpt.
Neither reader loads the mapping, source journal, stored result fields or
expectations. The selected observation times are recipient inputs, not trusted
timestamps proven by these signatures.

The first observation starts with no state inferred from outside this excerpt.
An `active` result therefore covers only the selected observations. An omitted
notice can change that result. These three notices cannot establish the
completeness of a receiver's history or the absence of any other revocation.

## Read the results

A completed report has `scope: "selected-notices-only"`. Its `observations`
and `queries` follow their respective input order. The report identifies
both the target `runtime_spki_sha256` and the verification key
`status_authority_spki_sha256`. `operation_authorization: "not_evaluated"` means
that this report supplies no decision about permission for a new operation.

Each observation retains its selected `at`, raw `original_sha256`, `signature`,
`outcome` and `first_revocation_sha256`. Only `signature: "valid"` carries an
`authenticated_header` and `authenticated_payload`. These are the decoded
header and payload whose original encoded segments were verified with the
selected status authority. They can still fail the context, target, field or
time requirements for applying a status notice.

For ES256, decode the signature as exactly 64 bytes. Read the first and
last 32 bytes as unsigned big-endian integers `r` and `s`, respectively.
Both must be in the range 1 through `n − 1`, where `n` is the
[order of the P-256 base point](../post-admission-revocation-sample/sample/status_migration.py#L38).
A wrong length, an out-of-range value or another JWS
format error gives `signature: "not_checked"` before signature verification.
A completed verification with a mismatch gives `signature: "invalid"`.
Both return null authenticated fields and `status_invalid`. A refusal
of the current notice does not erase an earlier revocation: its original digest
can remain in `first_revocation_sha256` on the same row.

### Which values affect each decision

The following rules describe this excerpt reader. Check the output against the
recipient's retained manifest, configuration and originals; the report is not
an independently signed source of trust.

| Input or retained value | Role in evaluation | Output to compare |
| --- | --- | --- |
| Manifest file references and raw file hashes | Select and check the bytes to read. A missing or mismatched original stops the read before signature evaluation. Hash agreement alone does not authenticate a notice. | `input_sha256`, each `original_sha256`, and the manifest's file references |
| Exact selection bytes | Their raw SHA-256 is the required signed `context`. All fields and formatting contribute, including fields not used as direct status predicates. | Top-level `context_sha256` against each authenticated payload's `context` |
| `selection.status_authority` | The sole signature-verification key for these notices. `kid` does not choose it. | `status_authority_spki_sha256`, `signature`, `authenticated_header` |
| `selection.initial_key` | Identifies the execution key whose status is being read. It does not verify status-issuer signatures. | Top-level `runtime_spki_sha256` against each authenticated payload's `runtime_key` |
| Protected JWS header | Requires exactly `alg: "ES256"`, `typ: "vate-recovery-key-status+jws"`, and a nonempty `kid` of at most 128 characters. The original encoded header and payload form the signature input. | `authenticated_header`; changing `kid` requires a new signature even though the label does not select authority |
| Authenticated status payload | Exact fields, matching context/target, state, sequence and time determine whether this notice enters status memory. | `authenticated_payload`, selected `at`, and `outcome`; the rules below distinguish application from freshness |
| Recipient notice order and the complete signed original | Order determines which eligible revocation is first. Its raw hash, including the signature, is retained through later notices. | Ordered observations and `first_revocation_sha256` |
| Query key material and usage members | Public values determine identity; usage constraints are evaluated separately. | `format`, `spki_sha256`, `jwk_thumbprint_sha256`, `identity`, `constraints` |
| Recipient query `role` and `context` | If either value is null, `scope` is `unresolved`. Otherwise `scope` is `same` only when `role` is the literal string `"runtime"` and `context` equals the report's `context_sha256` (the raw selection digest). Any other pair gives `outside`. | `selected_role`, `selected_context_sha256`, `scope`, `revocation` |
| Notice/query `id`, paths, mapping and expectations | IDs label results; paths locate selected bytes. The mapping explains provenance; expectations are for the comparison step only. None chooses a signature authority or grants permission. Changing a manifest label/path still changes `input_sha256`. | Match IDs and file hashes when associating results; neither reader consumes the mapping or expectations |

The configuration's recovery and permit keys are checked for the required key
format and role separation, but this reader does not verify recovery approvals
or operation permits. Policy and the remaining configuration fields have no
separate action-policy evaluation here. They still contribute to the exact
selection digest used as `context`. Changing one of those values while retaining
old notices therefore changes their context match.

To apply an authenticated payload, require exactly `context`, `runtime_key`,
`sequence`, `state`, `issued_at` and `expires_at`. Context and target must match
the selected values. Sequence must be an integer at least 1; state must be
`active`, `suspended` or `revoked`. With the recipient's selected `at` as `now`,
require integer times satisfying `0 <= issued_at <= now` and
`issued_at < expires_at <= issued_at + 60`. A failure gives `status_invalid`
without applying that notice.

For an eligible notice, remember the first claims observed at each sequence
using the [sample's compact, sorted, ASCII-escaped JSON encoding](../post-admission-revocation-sample/reference/execution-evidence-demo/demo_contract.py).
Different claims at the same sequence set a persistent conflict. A different
header label or signature over the same claims does not create that conflict.
The first eligible `revoked` notice retains its complete original digest.
Then choose the result in this order: retained revocation → `key_revoked`;
conflict → `status_conflict`; a sequence below the highest observed or
`now >= expires_at` → `status_stale`; otherwise `active` or `key_suspended`.

Thus expiry has two roles: the signed interval must satisfy the application
rules, while the observation's freshness is considered only after revocation
and conflict. An authentic eligible revocation remains effective even after
its interval expires. Later active notices cannot clear it. A stale or
conflicting eligible notice has entered status memory even though its outcome
is not `active`.

The readers publish no structural-only success result. Identity and file checks
remain internal until all required notice checks finish; lookup revocation
findings are then derived from that completed replay. If a required operation
fails halfway through, the exit-2 response contains only `verified: false`, the
error and its reason or algorithm. It carries no partial observations, lookup
findings or revocation facts. Exit 1 likewise carries only the input error.
Retry the same retained inputs after recovery.

| Reader exit | Meaning |
| --- | --- |
| 0 | The selected observations were evaluated, including invalid-notice refusals and unresolved key lookups. `verified: true` means this read completed; inspect each `signature` and `outcome`. |
| 1 | The reader needs exactly one manifest. A required file is missing, denied or unsafe, an input is malformed, or a selected digest contradicts the supplied bytes. |
| 2 | Verification could not finish. The supplied ES256 readers report `verification_unavailable` with a `reason`. A [separate implementation](#supply-your-own-expectations) that lacks ES256 support can report `algorithm_unsupported`. |

An ES256 key import or verification exception in Node gives
`crypto_operation_failed`, even on the first notice. A single failed call
cannot establish that the backend lacks ES256 support. See
[how to retry a selected replay](README.md#retry-a-selected-replay).

### What the comparison checks

The comparison command returns 0 for an exact match, 1 for a difference and
2 when it cannot compare. For example, if the adjacent
`post-admission-revocation-sample` code is missing, the command reports
`comparison_input_or_reader_failure` and exits 2. Restore the sample and retry.

The summary on standard output describes the comparison. Read the separate
`exit` in the saved `selected-sequence` row to check whether the read completed.
If you omit `--out` and the read is incomplete, the checker writes the failure
row under `reader` as one JSON line on standard error, even on a match.

The checker records reader exit 1 for an invalid manifest argument encoding and exit 2
for a launch failure or timeout. A failure row can match the chosen
expectation. It carries no partial findings or manifest digest.

For a completed read, [the checker](check_status_replay.py) hashes the
specified manifest independently. It checks the reported selection digest,
row order, IDs, original digests, times and lookup choices against that
manifest. It also checks the report's internal consistency, including
signature labels and authenticated fields, notice applicability, retention
of the first revocation and its application to each lookup. A failed check
gives comparison exit 2, even if the expectation contains the same error.

The readers check the selected files, derive the key fingerprints, verify
signatures and evaluate the history. The checker does not repeat those
steps. For example, it relies on the recipient's expectation to distinguish
`status_stale` from `status_conflict`. Determine the expected outcomes
independently. A match supplies no permission or evidence of operation
completion.

### Change one recipient condition

Evaluate the first notice one second before its issue time. Its `signature`
stays `valid`, while its `outcome` becomes `status_invalid`. The later two
observations still retain the same revocation.

Run the [example script](prepare_replay_control.py) on a fresh copy of
the distributed example. It requires the original `input.json` and
`expected.json` because the first observation starts exactly at issue time.
It writes a separate manifest and expectation before either reader evaluates
the change. It leaves all signed originals and keys unchanged.

```sh
python3 -E -s -B reference/runtime-key-recovery/prepare_replay_control.py \
  --profile es256 "$recipient_dir/inputs"
```

Compare each reader against that expectation:

```sh
for reader in reference node; do
  python3 -E -s -B reference/runtime-key-recovery/check_status_replay.py \
    --input "$recipient_dir/inputs/before-issue-input.json" --reader "$reader" \
    --expectations "$recipient_dir/inputs/before-issue-expected.json" \
    --out "$recipient_dir/$reader-before-issue-results.json"
done
```

Both comparisons return 0. In the first observation, `at` is now one second
earlier than `authenticated_payload.issued_at`. The original hash, verified
header, payload and signature result remain unchanged.

Compare the saved Node result with the original expectation.

```sh
python3 -E -s -B reference/runtime-key-recovery/check_recovery_vectors.py \
  --results "$recipient_dir/node-before-issue-results.json" \
  --expectations "$recipient_dir/inputs/expected.json"
```

This comparison should exit 1 and list `selected-sequence` in
`different_cases`. The manifest hash alone would also cause a mismatch.
Check the first observation's `outcome` to see the effect of the earlier time.

## Compare public keys without transferring authority

The lookup formats are `spki-pem`, `jwk` and `jwk-thumbprint`. A P-256 JWK lookup
requires `kty`, `crv`, `x` and `y`. Each coordinate is exactly 32 bytes in canonical
unpadded base64url. Both readers validate the point. The Python adapter
reconstructs the prescribed SPKI. Node checks all lookup inputs before it
imports any public JWK with its standard key API and exports SPKI. An import
outage therefore cannot hide a malformed coordinate in a later lookup.
Neither reader modifies the selected key or its existing SPKI fingerprint.

The report retains the raw lookup-file digest, the SPKI digest when resolved,
and a separate `jwk_thumbprint_sha256`: the SHA-256 hash of the four required JWK
members under [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html#section-3.2),
shown as lowercase hexadecimal. Those two fingerprint families hash different
representations and are not directly comparable. Each `spki-pem` lookup leaves
`jwk_thumbprint_sha256` null. A thumbprint alone leaves `spki_sha256` null.

The example interprets the optional [JWK usage
members](https://www.rfc-editor.org/rfc/rfc7517.html#section-4) separately from the
public values. Apply these checks even for an unsupported key type or curve.

1. If present, `kid`, `alg` and `use` must be nonempty strings. A supplied
   `key_ops` must be an array of distinct nonempty strings. Malformed
   members give reader exit 1.
2. A supplied `alg` other than `ES256`, `use` other than `sig`, or
   `key_ops` other than `["verify"]` makes the use `incompatible`. This
   result takes precedence over unknown members.
3. Otherwise an unsupported key type or curve, or a member outside
   `kty`, `crv`, `x`, `y`, `kid`, `alg`, `use` and `key_ops`, leaves
   constraints `unresolved`. A supported key passing all checks has
   `compatible` constraints.

Numbers in lookup JWKs must remain finite when converted to binary64.
Numbers in uninterpreted members never determine identity or use. The
status issuer did not sign these usage labels. Changing them can exclude a
lookup from the selected use but cannot change the stored revocation or
grant access. `kid` never selects a trusted key.

An unsupported JWK key type or curve leaves identity unresolved. A malformed
P-256 point, a symmetric JWK (`oct`) or private key parameters are input errors.
The `spki-pem` lookup requires the prescribed P-256 public key. Other algorithms
or noncanonical PEM in that format produce reader exit 1.

| Fixed lookup | Identity | Revocation application |
| --- | --- | --- |
| Same SPKI or same JWK, runtime role and original context | `same` | `key_revoked`, retaining the second notice's digest |
| Same `kid`, different public values | `different` | `not_applied` |
| Same public values, different role or context | `same` | `not_applied` |
| Same public values, conflicting signing and encryption metadata | `same` | `not_applied`, with incompatible constraints |
| JWK thumbprint alone, or no selected role | `unresolved` identity or scope | `unresolved` |

A thumbprint-only file contains `alg: "sha-256"`, `format: "jwk-thumbprint"`, and
a 64-character lowercase hexadecimal `value`. Each lookup is evaluated on its
own. Other lookup rows cannot establish a correspondence. A different
key, an outside scope or incompatible use gives `not_applied` even if
another condition is unresolved. Otherwise, any unresolved condition gives
`unresolved`.
`none_observed` means no revocation was adopted in this excerpt for a resolved,
compatible lookup. It supplies no positive authorization. Neither `not_applied`
nor `unresolved` authorizes use of a key. JWK remains lookup material; the live
registration path still accepts only its existing SPKI representation.

## Supply your own expectations

Select expected results before running a reader. The bundled
[`expected.json`](fixtures/status-replay/expected.json) comes from the retained
originals and the existing status rules. Supply your own file to
`--expectations` when choosing different inputs or conditions. The checker
compares every field, JSON type and value; it does not feed that file to either
reader.

For another implementation, use a top-level `selected-sequence` property whose
value contains all reader report fields plus `exit`. For example, an incomplete
read from an implementation without ES256 support has this shape:

```json
{
  "selected-sequence": {
    "exit": 2,
    "verified": false,
    "error": "algorithm_unsupported",
    "algorithm": "ES256"
  }
}
```

Compare the result using the existing results-only command:

```sh
python3 -E -s -B reference/runtime-key-recovery/check_recovery_vectors.py \
  --results /path/to/implementation-results.json \
  --expectations /path/to/recipient-expectations.json
```

This results-only command compares the supplied JSON fields and types; it does
not apply the status-reader report checks above or establish how another
implementation produced its results. Use the complete report shape and the
recipient-selected expectations when comparing this example.
The example's [tests](test_status_replay.py) cover other authorities, incorrect
signatures, wrong inputs, time and sequence checks, conflicts, unavailable
verifiers, restoration, and transfer without the source journal, expectations
or private keys.

```sh
python3 -E -s -B -m unittest discover \
  -s reference/runtime-key-recovery -p test_status_replay.py -v
```

The test command requires Node.js 22 or later. If Node is missing or too old,
the Python-only checks still run and the suite reports an error.
The [CI workflow](../../.github/workflows/ci.yml) selects Node.js 22 and 24
for the independent replay tests.

For the ML-DSA-65 profile, [compare two signed replacement approvals](ML-DSA-REPLAY.md)
against the first retained revocation. This local reference example does
not establish production readiness, external adoption, or an AL2 conformance
result.

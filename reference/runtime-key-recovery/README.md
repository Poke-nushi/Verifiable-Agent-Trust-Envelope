# Recover an agent with a replacement execution key

This local reference example lets the same agent resume a file-writing task after its execution key has been revoked. The receiver keeps the old key revoked. It registers one replacement when its chosen recovery authority approves the change, the agent proves possession of the new key, and the status authority reports that key as active. To write files, the agent also needs a signed permit for that operation under the new key.

## Run the example

From the repository root, use Python 3.11–3.14, SQLite and an ES256-capable OpenSSL on a local POSIX filesystem. The example generates disposable P-256 keys in a temporary directory. It runs on a fixed clock and writes files only inside its local example directories.

```sh
work_dir="$(mktemp -d)"
python3 -E -s -B reference/runtime-key-recovery/run_example.py --out "$work_dir/run"
```

Open `$work_dir/run/RESULT.json` for the decisions. Under `receiver/sandbox/`, the original key's operation leaves one file and the replacement key's operation leaves two.

| What the receiver sees | Outcome |
| --- | --- |
| The original key and a current permit, before revocation | `historical-work/previous.txt` is written. |
| The receiver first sees the old key's signed revocation while handling an expired challenge | `challenge_unavailable`. The pre-recovery checkpoint records the revocation. |
| The already revoked key with a newer signed `active` notice, after restart | `key_revoked` |
| A new key with a valid possession proof and a signed `active` notice, before recovery approval | `runtime_key_not_enrolled` |
| The recovery authority approves a candidate that the status source reports as revoked | `replacement_key_ineligible`. A different key can still be registered. |
| A valid recovery approval presented with a proof signed by the old key | `replacement_possession_invalid`. The recovery slot remains available. |
| That approval, a fresh proof from the named replacement key, and its current signed `active` status | `replacement_registered`. The operation still needs its own permit. |
| The old key after registration, or the replacement using the old key's permit | `key_revoked` or `action_permit_binding_mismatch` |
| The replacement, a fresh possession proof, current key status and a matching permit | `resumed-work/first.txt` and `resumed-work/second.txt` are written. |
| A fresh permit for an operation the receiver already accepted under either generation | `operation_already_accepted` |

## What authorizes recovery

The example fixes the agent and runtime identifiers used by the file-writing demo. In `selection.json`, the receiver selects the provider, resource, initial public key, action policy and three distinct authority keys. One authority signs key status, one signs recovery approvals and one signs action permits. The operator chooses who controls those authorities. Recovery assumes the operator still trusts the agent's runtime. Re-establishing trust in a compromised host requires a separate decision.

### Publish and refresh key status

The status authority signs a compact ES256 JWS of type `vate-recovery-key-status+jws`. The receiver reads it from `status/<runtime_key>.jws` in its store. Its payload has six fields.

| Field | Value |
| --- | --- |
| `context` | SHA-256 of the exact bytes of the receiver's selected `selection.json`. |
| `runtime_key` | SHA-256 of the key's canonical P-256 SubjectPublicKeyInfo DER. |
| `sequence` | A positive integer that the issuer advances for each change to the claims for this key and selection. |
| `state` | `active`, `suspended` or `revoked`. |
| `issued_at`, `expires_at` | Integer Unix timestamps in seconds. Expiry must be later than issue and at most 60 seconds after it. |

If notice 7 says `active` and you extend only its expiry, issue notice 8. Retransmitting identical claims keeps the original sequence and expiry. Once the receiver sees different claims at the same sequence, it retains that conflict even after restart. A conflict on the old key blocks recovery with `confirmed_revocation_required`. An otherwise valid operation under a conflicted, unrevoked replacement gets `status_conflict`.

For a temporary stop, issue `suspended` and later issue `active` at a higher sequence. A recorded revocation stays with the key fingerprint after the notice expires or its JWS key label changes.

### Register the replacement

When you deliver the old key's signed revocation with `notify()`, check the `outcome` field. `key_revoked` confirms that the receiver has recorded the key as revoked. If the notice's `issued_at` is ahead of the receiver's clock, the outcome is `status_invalid`. Deliver the same signed notice again when the receiver's clock reaches `issued_at`.

A request can also pick up the revocation from the receiver's status source, even if the request itself is refused. With either delivery path, export the journal and [read it back](#verify-a-copied-journal) using the retained selection and checkpoint. Generation 0's `revocation_sha256` is `null` until the receiver records a revocation for the old key. It then holds the SHA-256 of that first revocation's exact compact JWS, including the signature. Give the recorded digest to the recovery authority.

A recovery approval binds that digest, the selection, receiver store, original agent, old and new key fingerprints, and transition from generation 0 to 1. Its validity window is at most 60 seconds. [`approval_claims()`](recovery.py#L141) defines the fields to sign.

The replacement [signs a possession proof](run_example.py#L94) that binds its key, a fresh receiver-issued recovery challenge and the hash of that exact approval. The receiver looks up the proposed key at its own status source. A missing, invalid, stale or suspended status leaves the slot available for another attempt. A recorded revocation or conflicting notices make that key ineligible.

The receiver holds a local lock while it records the status observation, verifies the approval and possession signatures, and decides whether to register the key. The observation commits first, so a verified revocation survives an expired challenge or an interruption during the remaining checks. The registration transaction checks that the observed status is still current and claims the slot once. After a refused attempt, the operator can present a still-valid approval on a fresh challenge. If the receiver's clock moves behind its last recorded timestamp, it stops accepting new events, including a restart, until the clock catches up.

This receiver supports one replacement and can also revoke it.

For each operation the permit authority [signs a permit](run_example.py#L103) for the current enrollment and key. The agent [signs a fresh possession proof](run_example.py#L109) over the operation and that exact signed permit. The receiver reads the key's signed status from its configured local source, verifies the proof and permit, and evaluates the file action through the VATE demo admission code. If policy permits only some of the requested files, the receiver writes none. Submit the smaller file set with its own signed permit to proceed.

When `submit()` returns `effect_observed` or `accepted_effect_unknown`, its `receipt_sha256` is the SHA-256 of the original admission receipt bytes. Compare it with `operations[operation_key].receipt_sha256` when you read back the journal. The journal retains the receipt and the original compact signatures. The admission receipt is unsigned in this local profile. Its evidence URI identifies the signed permit by hash, and its evidence digest covers the inner permit.

The receiver accepts PEM public keys and compact signatures as ASCII text. An operation or signed payload can contain up to 32 nested JSON objects or arrays, counting the outer container. File contents can use UTF-8.

One stable operation ID can be accepted once across both key generations. Acceptance commits before the receiver writes to the filesystem. A crash after acceptance can leave the effect unknown, including a partial file set. A retry with the replacement key preserves that uncertainty and cannot repeat the effect. When a retry returns `operation_already_accepted`, `receipt_sha256` is the hash of that response's Base64-decoded `admission_receipt`, and the journal reader gives the first accepted request's receipt hash at `operations[operation_key].receipt_sha256` for the submitted `operation_key`.

## Verify a copied journal

Call [`checkpoint = receiver.export(journal_path)`](receiver.py#L210) on the running receiver. Opening another receiver on the same store starts a new instance and expires the previous instance's challenges. The export contains signed inputs and file contents and is created with mode `0600`, subject to the process umask.

For independent review, use a trusted copy of the chosen `selection.json` and checkpoints from the receiver. The example keeps all four files together. If you receive them this way, match the selection and checkpoints against copies you obtained independently of the journal. A checkpoint saved before recovery lets you check that the later history still contains the exact earlier bytes, including the earlier action's receipt.

```sh
python3 -E -s -B reference/runtime-key-recovery/read_journal.py "$work_dir/run/journal.jsonl" \
  --selection "$work_dir/run/selection.json" \
  --checkpoint "$work_dir/run/journal.checkpoint.json" \
  --earlier-checkpoint "$work_dir/run/before-recovery.checkpoint.json"
```

On another machine with the same VATE code, Python and OpenSSL, the reader takes those four files as inputs. It checks signatures, recomputes each decision, and checks the recorded file contents against the permitted operation. The live database, private keys and original sandbox can stay with the receiver.

A successful replay returns exit code 0 and `verified: true`. The `journal_formats` list shows which formats occur in the verified history. A journal continued from the original writer into the current writer reports `[1, 2]`. To check the replacement's registration, look up its entry under `generations`.

| Field | What the recipient can check |
| --- | --- |
| `registration_status_evidence` | `verified_active` identifies a signed `active` notice at `registration_status_event`. A registration recorded in format 1 reports `not_recorded`, even if later operations used format 2. |
| `grant_sha256` | Compare this digest with the SHA-256 of the exact compact JWS used at registration, including its signature. Keep the recovery authority's original signed approval for this check. Signing identical claims again can produce different bytes and a different digest. |
| `enrollment` | Compare this registration identifier with the `enrollment` in a signed operation permit for the replacement. |

If an input file is missing or the history fails verification, the reader returns exit code 1. If OpenSSL is unavailable or returns an unfamiliar diagnostic, the reader returns exit code 2 with `verification_unavailable`. Keep the working OpenSSL build with the verification code when archiving a journal for later replay.

The receiver's time, source reads and file observations remain local evidence. On the live path the sample assumes an intact SQLite database, its receiver-held store anchor, and a trusted local filesystem. Restoration from an older backup and distributed receivers need additional coordination.

On each append and export, the live receiver checks that the bytes it previously verified are still present in order. It replays any new events from that same database snapshot. If the known history has changed or been shortened, export fails before publishing the file or returning a checkpoint. A running instance remembers the history it has exported, including events another instance wrote. After restart, pass the last independently retained checkpoint to the reader to check that its prefix survived.

The [format 1 fixture](fixtures/journal-v1/) preserves 31 signed-history events, the original receiver selection and the original reader's results from the earlier local writer. The tests reopen its store both before and after registration and verify the mixed-format history against the retained prefix. If a denied format 1 submission contained a signed revocation that the old writer skipped, a later recorded decision can disagree with replay. The receiver stops at that disagreement.

This example uses ES256 throughout. The [status-signature migration sample](../post-admission-revocation-sample/README.md#run-the-status-signature-migration-scenarios) tests a different change, where the authority signing status notices switches to ML-DSA-65. The recovery example starts its own journal.

```sh
python3 -E -s -B -m unittest discover -s reference/runtime-key-recovery -p 'test_*.py' -v
```

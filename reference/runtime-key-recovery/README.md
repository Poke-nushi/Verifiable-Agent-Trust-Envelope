# Recover an agent with a replacement execution key

After its execution key is revoked, an agent can use a replacement key for work the receiver has yet to accept. In this local example, the receiver keeps the old key revoked and remembers every accepted operation, even when its outcome is unknown.

The receiver registers one replacement when its chosen recovery authority approves the change, the agent proves possession of the new key, and the status authority reports that key as active. To write files, the agent also needs a signed permit for that operation under the new key.

## Run the ES256 example

From the repository root, use Python 3.11–3.14, SQLite and an ES256-capable OpenSSL on a local POSIX filesystem. The example generates disposable P-256 keys in a temporary directory. It runs on a fixed clock and writes files only inside its local example directories.

```sh
work_dir="$(mktemp -d)"
python3 -E -s -B reference/runtime-key-recovery/run_example.py --out "$work_dir/run"
case_dir="$work_dir/run"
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

## Recover with an ML-DSA-65 execution key

Can the same agent finish an operation that its revoked key attempted before the signature cutover? The `cutover` run starts with the [status-migration scenario](../post-admission-revocation-sample/README.md#run-the-status-signature-migration-scenarios). To run that scenario separately, first [prepare the environment in the distribution folder](../post-admission-revocation-sample/README.md#prepare-an-environment). The original admission receipt records the upstream decision. The provider then refused the file operation twice before accepting any work. First it received an ES256 revocation. After restart it received a higher-sequence ML-DSA-65 `active` notice for that same key. The recovery journal carries the original admission receipt and both provider refusals.

Use the same Python and filesystem requirements as above, with an `openssl` on `PATH` that can sign and verify ML-DSA-65. Each run checks the local verifier against a known signature and an altered message.

```sh
work_dir="$(mktemp -d)"
python3 -E -s -B reference/runtime-key-recovery/run_pq_recovery.py cutover --out "$work_dir/cutover"
python3 -E -s -B reference/runtime-key-recovery/run_pq_recovery.py post-cutover --out "$work_dir/post-cutover"
case_dir="$work_dir/cutover"
```

If OpenSSL lacks ML-DSA-65 support, the command returns `algorithm_unsupported` and exit code 2 before creating the output directory. If OpenSSL fails while generating keys or signing with ES256 or ML-DSA-65, the command returns `local_crypto_unavailable` and exit code 2. The output directory may already contain part of the run. Once OpenSSL is working again, rerun the command with a fresh `--out` path.

| Scenario | What the receiver can establish |
| --- | --- |
| `cutover` · ES256 → ML-DSA-65 | The receiver verifies the original migration export and carries the digest of the signed revocation into recovery. The old key stays revoked. With a new permit, the registered ML-DSA-65 key writes the two files from the originally refused operation. |
| `post-cutover` · ML-DSA-65 → ML-DSA-65 | The first ML-DSA-65 key writes `historical-work/previous.txt` before revocation. Only the registered successor with its own permit writes the two files in `resumed-work/`. |

In both scenarios the receiver selects separate ML-DSA-65 keys for status, recovery approval and action permits. The successor signs its registration and operation challenges with ML-DSA-65. In `cutover`, the receiver also verifies ES256 signatures from the earlier history and recognizes the old key when it proves possession again. That key's requests still get `key_revoked`. The admission receipts are unsigned.

The `cutover` importer requires exactly two submissions of the same operation because this scenario uses one status pull per attempt. The first establishes revocation. The second shows that a fresh `active` notice after cutover leaves the old key revoked. The provider must refuse both submissions with reason `revoked`. The export must show no acceptance or observed files. An unused challenge adds no attempt. A third submission that consumed a challenge rules out import even if the provider stopped before recording its decision.

The earlier policy must preselect the successor status signer. The importer accepts only `initialized`, `clock`, `challenge`, `consumed`, `status` and `decision` events and rejects clock rollback. The reader checks the recorded history and opening time before verifying signatures. Import requires successful replay under the earlier policy.

The earlier export must have `registration` set to `null` and contain no `key_registration` event, even one recording a refusal. In `preselected` mode the provider declines registration requests without recording them. The export therefore cannot tell you whether anyone tried to register a key.

The receiver retains the original export digest and the digests of its earlier selection, status policy and store anchor in the new `selection.json`. The first journal entry carries the export and anchor. The reader replays both decisions under the original policy and checks the agent, runtime, old key, receiver, provider, resource and file policy across the handover. The recovery selection explicitly chooses the earlier ML-DSA-65 status signer for its new role. The checkpoint covers the earlier store up to export time.

Keep the earlier selection exactly as recorded, including any notes or line endings in its public keys. The reader also accepts historical P-256 keys stored as binary SubjectPublicKeyInfo (DER). The recovery selection uses canonical PEM. The receiver matches the old execution key across the two selections by the SHA-256 of its SubjectPublicKeyInfo DER.

Open `$case_dir/RESULT.json`. In a successful run, `steps.old_key_after_restart` is `key_revoked`, `steps.fresh_operation_permit` is `effect_observed` and `files_written_by_replacement` lists the two files.

Before accepting work under the imported operation ID, the receiver compares the operation authorized by the new permit with the effective operation in the verified migration export. In `cutover`, the replacement submits revised file text with a valid permit for the revision. The result in `steps.changed_file_same_id` is `predecessor_operation_mismatch` and the sandbox is still empty. The replacement then submits the original instruction with a fresh permit. A separate operation ID can proceed under its own permit.

To check the resumed work, look up `replay.predecessor.operation_key` under `replay.operations`. The `operation_sha256` in that entry covers the accepted operation in the new journal. It must match `replay.predecessor.operation_sha256`, computed from the original effective operation bytes. Both cover the destination, file names and text under the same file-action encoding. An `outcome` of `effect_observed` means the receiver also read back the permitted files.

For `cutover`, compare the signed ES256 revocation from the migration export you retained with the revocation named in the signed ML-DSA-65 approval that registered the replacement. This command uses the example's copy of that export.

```sh
python3 -E -s -B reference/runtime-key-recovery/read_journal.py "$case_dir/journal.jsonl" \
  --selection "$case_dir/selection.json" --checkpoint "$case_dir/journal.checkpoint.json" \
  --earlier-checkpoint "$case_dir/before-recovery.checkpoint.json" \
  --migration-export "$case_dir/status-migration/evidence.json"
```

Use `--migration-export` with a journal that contains the replacement registration. The reader checks the export against the digest in the receiver's selection. A missing file, a different digest, a selection without a migration or a journal without the registration gives `invalid_input_or_history` (exit code 1), even during a verifier outage. To verify a checkpoint taken before registration, omit this option and pass the journal prefix that ends at that checkpoint.

On success, `cutover_revocation.notice_sha256` is computed from the exact signed notice bytes in the retained export. The matching `approved_revocation_sha256` comes from the approval verified under the receiver's chosen recovery key. For the ML-DSA-65-only run, set `case_dir="$work_dir/post-cutover"` and use the [four-file replay](#verify-a-copied-journal).

### Read the predecessor report

On a successful `cutover` replay, `read_journal.py` reports `verified_replay` in `predecessor.verification`. If verification cannot finish (exit code 2), the command omits `predecessor` from its output.

[`check_predecessor()`](predecessor.py) returns `structure_only` to its caller. This internal result lets the reader detect contradictions even when signature verification is unavailable. Only [`verify_predecessor()`](predecessor.py) returns `verified_replay`. The live receiver and a successful journal report require that replay. A recipient must repeat the checks against its own retained inputs. Copying the label cannot establish a revocation or authorize work.

| Fields in `predecessor` | How the receiver uses them |
| --- | --- |
| `revocation_sha256` | Keep the old key revoked and require the recovery approval to name the exact first adopted signed revocation. |
| `last_checked_at` | Open the new journal at or after the latest recorded check or challenge creation time in the earlier store. |
| `operation_key`, `operation_sha256` | Before first acceptance under that ID, match the new operation against the digest of the earlier effective instruction. |
| `profile`, `store_id`, `evidence_sha256`, `runtime_key` | Identify the migration profile, earlier store, pinned export and old key checked at import. |
| `decision_reasons`, `observed_files` | Check eligibility at import. Both decisions must be `revoked` and the file count must be zero. |
| `admission_sha256`, `later_active_sha256` | Locate the original admission receipt and later signed notice for inspection. These digests have no role in later decisions. |

## Compare two histories with no output files

Run the same operation through two ML-DSA-65 key replacements:

```sh
work_dir="$(mktemp -d)"
python3 -E -s -B reference/runtime-key-recovery/run_recovery_contrast.py --out "$work_dir/contrast"
```

Both cases use `resumed-work` and identical file names and text. Both have zero files before recovery and immediately after registration. Their acceptance histories determine what a fresh permit can do.

| Case | Old key's attempt | Replacement with a new permit | Retry after restart |
| --- | --- | --- | --- |
| `refused` | Revocation prevents acceptance; the writer is never called. | First acceptance, one completed write operation, two files. | Already accepted; no further write. |
| `accepted-unknown` | Acceptance commits, then a synthetic fault stops the writer before its first write. | Already accepted; no write. The result stays unknown. | Already accepted; the same unknown result and first receipt remain. |

The harness knows where it injected the fault. The receiver can establish acceptance from its journal but cannot infer absence of an external effect from missing observations. It keeps `accepted_effect_unknown` for the second case.

In each case's `RESULT.json`, `steps` holds the receiver's live responses. For `accepted-unknown`, `steps.initial.effect_failure_stage` identifies the stage that failed. The verified journal report in `replay` excludes that diagnostic and the harness's writer-call counts. The harness checks the retry receipt against the digest in `steps.retry.receipt_sha256`. The operation summary retains the digest of the first acceptance's receipt.

The [fixed comparison set](fixtures/recovery-comparison/README.md) includes both histories, an ES256-to-ML-DSA-65 recovery, two historical-key cases and two swapped-input controls. It provides original bytes, receiver-selected inputs, an event mapping and explicit expected results for another implementation to compare.

## What authorizes recovery

The example fixes the agent and runtime identifiers used by the file-writing demo. In `selection.json`, the receiver selects the provider, resource, initial public key, action policy and three distinct authority keys. One authority signs key status, one signs recovery approvals and one signs action permits. The operator chooses who controls those authorities. Recovery assumes the operator still trusts the agent's runtime. Re-establishing trust in a compromised host requires a separate decision.

Use [`make_policy()`](../post-admission-revocation-sample/reference/execution-evidence-demo/admission.py#L33) to build the file-set policy. List each permitted file name once in `policy.allowed_output_names`, in ascending order. An empty list denies all file operations. If the policy is invalid, `Receiver.create()` raises a `ValueError` identifying the receiver policy before creating a store.

An older store with an invalid policy can contain an `action_permit_invalid` refusal even when the permit signature is valid. Keep the original selection for replay. You can reopen the store to record signed status notices with `notify()` and export its history. The receiver raises a policy error on `challenge()`, `recover()` and `submit()` before recording new requests.

When calling `Receiver.create()` directly, give it a new store name under a writable, searchable directory. On Linux and macOS filesystems with exclusive rename, those permissions suffice. The fallback locks the parent directory and also needs read permission on it.

### Publish and refresh key status

The status authority signs a compact JWS of type `vate-recovery-key-status+jws` using the recovery profile's algorithm. The receiver reads it from `status/<runtime_key>.jws` in its store. Its payload has six fields.

| Field | Value |
| --- | --- |
| `context` | SHA-256 of the exact bytes of the receiver's selected `selection.json`. |
| `runtime_key` | SHA-256 of the execution key's canonical SubjectPublicKeyInfo DER. |
| `sequence` | A positive integer that the issuer advances for each change to the claims for this key and selection. |
| `state` | `active`, `suspended` or `revoked`. |
| `issued_at`, `expires_at` | Integer Unix timestamps in seconds. Expiry must be later than issue and at most 60 seconds after it. |

If notice 7 says `active` and you extend only its expiry, issue notice 8. Retransmitting identical claims keeps the original sequence and expiry. Once the receiver sees different claims at the same sequence, it retains that conflict even after restart. A conflict on the old key blocks recovery with `confirmed_revocation_required`. An otherwise valid operation under a conflicted, unrevoked replacement gets `status_conflict`.

For a temporary stop, issue `suspended` and later issue `active` at a higher sequence. A recorded revocation stays with the key fingerprint after the notice expires or its JWS key label changes.

### Register the replacement

When you deliver the old key's signed revocation with `notify()`, check the `outcome` field. `key_revoked` confirms that the receiver has recorded the key as revoked. If the notice's `issued_at` is ahead of the receiver's clock, the outcome is `status_invalid`. Deliver the same signed notice again when the receiver's clock reaches `issued_at`.

A request can also pick up the revocation from the receiver's status source, even if the request itself is refused. With either delivery path, export the journal and [read it back](#verify-a-copied-journal) using the retained selection and checkpoint. Generation 0's `revocation_sha256` is `null` until the receiver records a revocation for the old key. It then holds the SHA-256 of that first revocation's exact compact JWS, including the signature. Give the recorded digest to the recovery authority.

A recovery approval binds that digest, the selection, receiver store, original agent, old and new key fingerprints, and transition from generation 0 to 1. Its validity window is at most 60 seconds. [`approval_claims()`](recovery.py#L185) defines the fields to sign.

In [`enrollment_input()`](run_example.py#L91), the agent signs a possession proof with the replacement key. The proof binds the new key fingerprint, a fresh recovery challenge from the receiver and the hash of the signed approval. The receiver looks up the proposed key at its own status source. A missing, invalid, stale or suspended status leaves the slot available for another attempt. A recorded revocation or conflicting notices make that key ineligible.

The receiver holds a local lock while it records the status observation, verifies the approval and possession signatures, and decides whether to register the key. The observation commits first, so a verified revocation survives an expired challenge or an interruption during the remaining checks. The registration transaction checks that the observed status is still current and claims the slot once. After a refused attempt, the operator can present a still-valid approval on a fresh challenge. If the receiver's clock moves behind its last recorded timestamp, it stops accepting new events, including a restart, until the clock catches up.

This receiver supports one replacement and can also revoke it.

For each operation, the permit authority signs a permit for the current enrollment and key in [`action_permit()`](run_example.py#L100). In [`submit_input()`](run_example.py#L106), the agent signs a fresh possession proof that binds the receiver's challenge, the key fingerprint and the hashes of the operation and the exact signed permit. The receiver reads the key's signed status from its configured local source, verifies the proof and permit, and evaluates the file action through the VATE demo admission code. If policy permits only some of the requested files, the receiver writes none. Submit the smaller file set with its own signed permit to proceed.

When `submit()` returns `effect_observed` or `accepted_effect_unknown`, its `receipt_sha256` is the SHA-256 of the original admission receipt bytes. Compare it with `operations[operation_key].receipt_sha256` when you read back the journal. The reader recomputes each receipt using that attempt's operation, signed permit, policy and recorded decision time. The journal retains the receipt and the original compact signatures. The admission receipt is unsigned in this local profile. Its evidence URI identifies the signed permit by hash, and its evidence digest covers the inner permit.

The receiver accepts PEM public keys and compact signatures as ASCII text. An operation or signed payload can contain up to 32 nested JSON objects or arrays, counting the outer container. The format 2 reader checks the operation depth and the ASCII encoding of keys, proofs, approvals, permits and status inputs before signature replay. Format 1 retains its historical input rules. File contents can use UTF-8.

One stable operation ID can be accepted once across both key generations. Acceptance commits before the receiver writes to the filesystem. A crash after acceptance can leave the effect unknown, including a partial file set. A retry with the replacement key preserves that uncertainty and cannot repeat the effect.

### Investigate an unknown effect

If `submit()` returns `accepted_effect_unknown`, its live response includes `effect_failure_stage`. This diagnostic stays outside the journal and the verified report. A crash can leave no live response at all.

| Stage | What to check |
| --- | --- |
| `write_or_readback` | The receiver could not confirm the complete permitted file set. Inspect the sandbox for missing, partial or mismatched output. |
| `journal_append` | The receiver read back the exact permitted bytes, then encountered an error recording the effect. The commit may have succeeded. [Export and replay the journal](#verify-a-copied-journal) to check. |

In format 2, the receiver holds its lock through the attempt to record the effect. The reader reports `effect_observed` only when a matching `effect` immediately follows the accepting `submit` in the same receiver instance. With no such record it derives `accepted_effect_unknown` from the acceptance alone. Once a restart or another event intervenes, a later inspection cannot fill that gap. Neither diagnostic permits a second execution. Format 1 keeps its original reference checks without the adjacency requirement.

### Check a retry

On `operation_already_accepted`, the live response gives both receipt hashes. `receipt_sha256` covers the response's Base64-decoded `admission_receipt`. `first_receipt_sha256` identifies the first acceptance for the submitted operation ID. To check that reference against the retained journal, compare it with `operations[operation_key].receipt_sha256` in the reader's report.

The receiver checks for a previous acceptance by operation ID. Even if a retry changes the file text and carries a permit for that revision, the original acceptance stands. The retry writes nothing.

To identify the accepted content, find the `submit` event for that ID with `result.outcome` equal to `accepted` in the verified journal. Match `result.receipt_sha256` to `first_receipt_sha256`. Compare the complete `input.operation` values in that event and the retry, including file order and text.

For a byte comparison, [encode each operation](../post-admission-revocation-sample/reference/execution-evidence-demo/demo_contract.py#L67) as compact JSON with sorted object keys, array order preserved and non-ASCII characters escaped. Use UTF-8 without a trailing newline. For the imported ID, `operations[operation_key].operation_sha256` gives the SHA-256 of the accepted operation encoded this way.

## Compare an independent status reader

The [ES256 status replay](STATUS-REPLAY.md) reads three retained notices with the
existing Python rules and an independent Node.js state reader. Compare the first
revocation retained after `active → revoked → active`, then check same-key SPKI
and JWK lookups under recipient-selected roles and scopes. The lookups leave
live registration and operation permissions unchanged.

The [ML-DSA-65 approval replay](ML-DSA-REPLAY.md) compares two signed
approvals for the same proposed key. Only one names the first retained
revocation. Check the signed notices and approvals without registering a key
or submitting an operation.

### Retry a selected replay

For either excerpt, inspect the reader's `exit` in the saved comparison row.
Exit 1 calls for checking the input. Supply exactly one manifest and use
regular files for the selected originals. A socket, for example, is an input
error even on systems that cannot open it. When calling a reader directly,
put `--` before a filename that starts with a hyphen. Use `--help` alone
to print usage. Use an environment that passes filenames as UTF-8 bytes.
If the argument may contain invalid bytes, use the comparison command to
check it before launching a reader.

Choose a new `--out` path for each retry. Even an incomplete read can leave a
saved report, and the comparison command preserves existing files.

Exit 2 leaves the read incomplete. Keep the selected bytes and order.
For `algorithm_unsupported`, choose a verifier that supports the reported
algorithm. The supplied readers use this error only when the ML-DSA-65
capability check finds no support. For `verification_unavailable`, use
the reader's `reason` to decide what to restore before rereading.

| Reason | Next action |
| --- | --- |
| `unsupported_runtime` | Run the Node reader with Node.js 22 or later. |
| `io_failed` | Check storage and available resources. For ML-DSA-65 also check the local [known-answer file](../post-admission-revocation-sample/fixtures/ml-dsa-65/known-answer.json). |
| `executable_missing`, `launch_failed`, `timeout`, `process_failed` | Check the command, its path and the process limits. The comparator can also report a reader launch failure or timeout. |
| `crypto_operation_failed` | Check Node's key import and signature verification support. A failed call can occur after earlier signatures verified. |
| `self_test_failed` | Check that Node verifies the known ML-DSA-65 signature and rejects the altered message before relying on this backend. |
| `reader_failed` | For a direct Python invocation, check that both sample directories and their modules are present under `reference/`. Retry with the same inputs and runtime version. |

The two readers can report different reasons for a similar interruption.
For example, a failed OpenSSL process can give `process_failed` where a
Node crypto exception gives `crypto_operation_failed`. Neither result
supplies a partial decision.

## Verify a copied journal

Call [`checkpoint = receiver.export(journal_path)`](receiver.py#L283) on the running receiver. Opening another receiver on the same store starts a new instance and expires the previous instance's challenges. The export contains signed inputs and file contents and is created with mode `0600`, subject to the process umask.

For independent review, use a trusted copy of the chosen `selection.json` and checkpoints from the receiver. The example keeps all four files together. If you receive them this way, match the selection and checkpoints against copies you obtained independently of the journal. A checkpoint saved before recovery lets you check that the later history still contains the exact earlier bytes, including the earlier action's receipt.

On the receiving machine, run the reader from the root of a repository copy containing both reference samples. Set `case_dir` to the directory holding the four evidence files below. The same four inputs work for the ES256 example, both PQ scenarios and both zero-output cases. For `cutover`, the journal includes the migration export. Add `--migration-export` with the path to your separately retained copy to also compare its revocation with the signed recovery approval.

```sh
python3 -E -s -B reference/runtime-key-recovery/read_journal.py "$case_dir/journal.jsonl" \
  --selection "$case_dir/selection.json" \
  --checkpoint "$case_dir/journal.checkpoint.json" \
  --earlier-checkpoint "$case_dir/before-recovery.checkpoint.json"
```

Use a compatible Python and an OpenSSL build that can verify the algorithms and historical key encodings in the selected record. The reader checks signatures, recomputes each decision, and checks the recorded file contents against the permitted operation. The live database, private keys and original sandbox can stay with the receiver.

A successful replay returns exit code 0 and `verified: true`. The `journal_formats` list shows which formats occur in the verified history. A journal continued from the original writer into the current writer reports `[1, 2]`. To check the replacement's registration, look up its entry under `generations`.

| Field | What the recipient can check |
| --- | --- |
| `registration_status_evidence` | `verified_active` identifies a signed `active` notice at `registration_status_event`. A registration recorded in format 1 reports `not_recorded`, even if later operations used format 2. |
| `grant_sha256` | Compare this digest with the SHA-256 of the exact compact JWS used at registration, including its signature. Keep the recovery authority's original signed approval for this check. Signing identical claims again can produce different bytes and a different digest. |
| `enrollment` | Compare this registration identifier with the `enrollment` in a signed operation permit for the replacement. |

### Read results and historical key encodings

The reader first checks whether each recorded result could follow from the originals and earlier events. For example, a replacement approval can name a later revocation of the old key. Refusing that approval is consistent with the record. Registering the replacement on that basis contradicts the requirement to use the first adopted revocation.

The same signed bytes have one signature result under the same role, verification key and algorithm. Check the time and request bindings on each use. For example, presenting a genuine approval for a different replacement key can explain an approval refusal. Only infer a failed signature when the decision reached that check and all other conditions for it held.

The reader then checks the signatures and replays the same decision rules from the beginning. A format 1 submission can include a notice even when the challenge has expired. If the refusal leaves adoption unclear, the reader must verify the notice to resolve its effect on that key.

| Exit | Meaning | Next action |
| --- | --- | --- |
| 0 | Every required check completed and the stored decisions were reproduced, including refusals. | Inspect acceptance and outcome before deciding whether to request new work or query an earlier result. Replay itself grants no operation permission. |
| 1 | A required input is missing, access is denied or the input is invalid. The reader also uses 1 for a contradictory checkpoint, export, key fingerprint or recorded decision. | Check the selected originals and receiver inputs. Independent contradictions take precedence over a verifier outage. |
| 2 | Required verification could not finish. | Keep the originals and use the reason below to choose a capable reader or a bounded retry. |

For exit 2, check `error`. With `algorithm_unsupported`, use a verifier that supports ML-DSA-65. With `verification_unavailable`, read `reason`.

- `io_failed` means the reader could not finish reading an input. Check the storage connection and available resources, then retry the same files. The reader requires regular files. An invalid path, a missing file, a socket or an explicit access denial returns 1.
- For `executable_missing`, `launch_failed`, `timeout` or `process_failed`, check the local tool before retrying.
- `legacy_key_encoding_unresolved` means the historical key decoder failed on an encoding outside the diagnostic's domain. The key's validity remains open. Use a reader that understands that original representation.

New recovery keys and new status-policy keys require the fixed canonical PEM/SPKI representation. For historical selections, keep the exact original bytes and their original SPKI fingerprints.

- Send the original key field, including any multiple blocks, to the legacy decoder. Never search later blocks for a matching fingerprint.
- A single binary P-256 SPKI with the fixed uncompressed structure and optional trailing whitespace can be wrapped in PEM for verification. Keep the archived bytes and digest unchanged.
- The reader checks selection structure, authorization bindings and known key contradictions before decoding. Its diagnostic recognizes the fixed uncompressed P-256 SPKI in binary or one unambiguous PEM block. Other encodings, including non-minimal lengths inside a historical key, require the actual decoder. If decoding fails outside the diagnostic's scope, retain the original and retry with a reader that understands it.

### Implement the checks for a format 1 submission

A format 1 submission can carry its own status notice. A refusal can tell you why the operation stopped while leaving the notice's effect on later decisions open. The reader first rules out histories that contradict the recorded sequence of checks. During replay, each verified signature can narrow the remaining possibilities. The [format 1 fixture](fixtures/journal-v1/) and [legacy journal tests](test_legacy_journal.py) cover this history separately from the seven fixed comparison cases.

| Evidence in the journal | What the reader can infer |
| --- | --- |
| The same signed notice appears again | With the same selected authority and algorithm, the exact signed bytes have one signature result. Check the target, scope and time at each use. |
| A challenge, possession or enrollment check stops the operation | The result alone cannot settle whether an eligible inline notice changed the key's state. Keep possible sequences and first revocations for that key. A refusal due to an existing revocation can also hide the new notice's effect. |
| The recorded decision reached a later check | The receiver checks revocation first, then conflicting claims, then freshness. A `status_stale` result rules out both an earlier eligible revocation and a conflict. If the notice was still within its validity window, a higher sequence must already have been observed. Later notices cannot supply that earlier observation. If the recorded decision required a current notice, the receiver could not already have observed a higher sequence for that key. |
| Recovery requires an unambiguous revocation | Conflicting claims at the same sequence block replacement. Keep the possible first revocations while the approval signature is unchecked. If the approval verifies and all other approval conditions hold, a recorded `recovery_approval_invalid` rules out the revocation it names. Reaching the replacement's possession check fixes the first revocation to the original named in the approval. |

A later `active` notice cannot clear an adopted revocation. After a successful replay, `generations[].revocation_sha256` identifies each key's first adopted revocation or is `null` if none was adopted. For a format 1 registration, the replacement's `registration_status_evidence` stays `not_recorded` even when the journal continues in format 2.

### Interpret an archive audit

The [`audit_notice.py` command](../post-admission-revocation-sample/ARCHIVE-AUDIT.md) returns 0 when it produces a report. For exit 2, check the input files and arguments for `invalid_audit_input` or check storage and temporary space for `audit_io_failed`.

When you have a report, read each finding's `status` and `basis`. For example, the selected issuer's signature can verify while a runtime key outage prevents replay of the receiver's decisions. See [When a finding is unproven](../post-admission-revocation-sample/ARCHIVE-AUDIT.md#when-a-finding-is-unproven) for the corresponding reasons and next steps.

The audit checks the notice's target and sequence, the presence and format of the selected signature, and the selected signer's configuration. It checks the retained export, its digest and the receiver and store named in the custody record. The report gives discrepancies established by these checks even during a key-decoder outage. Findings that depend on a signature remain incomplete until verification succeeds.

### Check continuity after a restart

The receiver's time, source reads and file observations remain local evidence. On the live path the sample assumes an intact SQLite database, its receiver-held store anchor, and a trusted local filesystem. Restoration from an older backup and distributed receivers need additional coordination.

On each append and export, the live receiver checks that the bytes it previously verified are still present in order. It replays any new events from that same database snapshot. If the known history has changed or been shortened, export fails before publishing the file or returning a checkpoint. A running instance remembers the history it has exported, including events another instance wrote. After restart, pass the last independently retained checkpoint to the reader to check that its prefix survived.

The [format 1 fixture](fixtures/journal-v1/) preserves the original events, receiver selection and earlier reader's results. Use the retained prefix to check a history continued in format 2. If a denied format 1 submission contained a signed revocation that the old writer skipped, a later recorded decision can disagree with replay. The receiver stops at that disagreement.

The [pre-recovery fixtures](fixtures/pq-before-recovery/) preserve signed journals, public selections and receiver checkpoints from local runs with disposable keys. The cutover journal opens with the two earlier refusals. The post-cutover journal includes the original key's file operation and its later revocation.

The full recovery test suite requires Node.js 22 or later for independent replay.
With `VATE_SAMPLE_ML_DSA_65` unset, each backend checks its own capabilities.
Tests that need unavailable ML-DSA-65 support can be skipped.
Set `VATE_SAMPLE_ML_DSA_65=required` to require support in both Node and the
selected OpenSSL command. Set `VATE_SAMPLE_ML_DSA_65=absent` to exercise
an OpenSSL command without ML-DSA-65. Node still checks its own capability.

The [test runner](run_recovery_tests.py) runs the suite once. It requires
the independent ES256 tests to run without skips. In `required` mode it
also requires the ML-DSA-65 approval tests to run without skips. The
[status migration job](../../.github/workflows/ci.yml) selects Node.js 22.24.0
and OpenSSL 3.5.10 and checks Node's verification capability before the suite.
It then runs the two independent replay profiles with Node.js 24.24.0,
Python 3.12 and the same OpenSSL. The `--replay-only` option uses the same
checks for missing or skipped tests in these profiles.

```sh
python3 -E -s -B reference/runtime-key-recovery/run_recovery_tests.py
```

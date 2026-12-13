# Inputs for the queue comparison

The four JSON files in [inputs/](inputs/) describe one synthetic queue
and three verifier histories. Each history uses the same queue entries.
The files contain public keys and signed evidence. You can use them to
set your own expectations before running the comparison.

## Select the keys and the handoff point

Use [receiver.json](inputs/receiver.json) as the recipient's configuration.
`attempts` maps A1, A2 and A3 to invocation IDs. `keys` is keyed by `kid`.
Each `x` is a hex-encoded Ed25519 public key.

| Signer | Key ID | Operator |
| --- | --- | --- |
| Mandate issuer and approver | `owner` | `demo-owner` |
| Host | `runtime-a` | `demo-host` |
| Queue | `queue-log` | `demo-queue` |
| Observer | `provider-local` | `demo-provider` |

For a second pass, change only `keys[log_kid].operator` to
`alternate_log_operator` (`demo-host`). Keep all signed objects unchanged.
Operator assignments are assumptions supplied by the recipient.

Keep [handoff.json](inputs/handoff.json) as the checkpoint the recipient
saved at handoff. [queue.json](inputs/queue.json) supplies the later log
and its checkpoint. Both checkpoints sign the queue ID, resource, entry
count and digest of the last entry at that count.

## Check the log

The example uses [AMEP JS at ed44453](https://github.com/stafordtituss/amep/tree/ed44453ba741796383a0a92b88ab19dbb80c5ef2/packages/js/src).
The local kinds `x-vate-queue-entry` and `x-vate-queue-head` use its
version 2 signing input. Verify each with the selected `log` key.
Signatures cover UTF-8 `AMEP-v0.3`, a zero byte, the kind, a zero byte
and the canonical object with only its top-level `proof` removed.

1. Read entries in order, starting with `seq` 1 and `prev` set to null.
   Each later `prev` is the digest of the preceding signed entry.
2. Check each nested `invocation` with the selected host key. Check its
   resource and recompute `invocation_digest`. For `invocation_digest`,
   `prev` and `head`, use AMEP's `digest` over the referenced object
   **including its proof**.
3. Match both checkpoint heads at their respective counts. The later
   count must cover exactly the supplied log.

## Present the packets

In [verifier.json](inputs/verifier.json), each member of `packets` is a
complete AMEP packet. Start with fresh state for each member of `histories`.
Call `verifyPacket(packet, keys, { state })` once per packet name in order,
carrying state within that history. Use only the named packets.
Keep the queue records outside the verifier.

At each review of A3, compare the entries through the handoff count with
the invocations presented so far, matching both ID and digest. Count queue
positions separately from repeated presentations of one invocation.

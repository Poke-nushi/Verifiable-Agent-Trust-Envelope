# Was the same record shared twice?

In AMEP's synthetic example, a gate signs a receipt reporting that an
agent shared a record under a new grant (attempt A3). What evidence
would let the next reviewer recognize a repeat of an earlier release (A2)?

VATE replays the **same signed records for A3** with different evidence
about A2. Both attempts use the same operation ID and arguments.
The A2 packet contains a signed completion statement that points to a
receipt. Each row starts with fresh state in the [AMEP JavaScript reference verifier at `962f932`](https://github.com/stafordtituss/amep/tree/962f932e262a8418c4d182b704f5733bdc830919/packages/js/src).

| A2 records | Receipt lookup | AMEP JS verdict on A3 |
| --- | --- | --- |
| None | No lookup | `preserved` |
| Packet alone | No bytes at the URI | `unresolved / I7` |
| Packet and another signed receipt | Digest differs | `unresolved / I7` |
| Packet and the saved receipt it names | Digest matches | `violated / I2` |

With A3 alone, `preserved` means the verifier found no violation in
the supplied records. In the two middle rows the receiver passes the
**same A2 packet without a receipt** to the verifier. The verifier reports
a missing receipt for A2 (`receipt`) and an unresolved earlier outcome
for A3 (`held_outcome`).
With the matching receipt, the verifier sees two reported executions
under one operation ID. AMEP's [operation rule](https://github.com/stafordtituss/amep/blob/962f932e262a8418c4d182b704f5733bdc830919/spec/amep-v0.2.md#L427-L433)
allows that operation to take effect once. The verifier flags the second
execution (`I2`) even though A3 has a fresh grant.

**Keep the matching receipt for the next reviewer.** To investigate
conflicting reports, also keep the signed receipts returned for that
attempt in retrieval order. Two histories below produce identical
verdicts at every step, but only one contains a different signed receipt.

## Run the comparison

Use Git and Node.js 22 on Linux or macOS. From the VATE repository root,
fetch the [AMEP revision that merged #190](https://github.com/stafordtituss/amep/commit/962f932e262a8418c4d182b704f5733bdc830919)
and run the example. No npm packages are needed.

```sh
work=$(mktemp -d)
amep="$work/amep"
example=reference/amep/receipt-handoff
git init -q "$amep"
git -C "$amep" fetch -q --depth=1 https://github.com/stafordtituss/amep.git \
  962f932e262a8418c4d182b704f5733bdc830919
git -C "$amep" -c core.autocrlf=false checkout -q FETCH_HEAD -- \
  packages/js/src/core.mjs packages/js/src/node.mjs interop/a2a-open-task
node "$example/replay.mjs" "$amep"
```

The command replays the five [AMEP custody cases](https://github.com/stafordtituss/amep/tree/962f932e262a8418c4d182b704f5733bdc830919/interop/a2a-open-task/receipt-custody)
against AMEP's published packets and expected results. The receiver
uses the pinned AMEP modules for strict JSON parsing, canonical receipt
digests and signature checks. VATE's code decides which receipt to
include, saves the retrieval history and reopens it to compare retries.

The command checks VATE's four histories and eight assessments of A3
against [expected.json](expected.json) and prints the results as JSON.
A failed check exits nonzero.

To inspect the evidence, save it to a new directory. Move it and
replay it in a separate process. `save` creates the destination only
after the comparison succeeds and refuses an existing directory.

```sh
node "$example/replay.mjs" "$amep" save "$work/records" > "$work/first.json"
mv "$work/records" "$work/moved records"
node "$example/replay.mjs" "$amep" read "$work/moved records" > "$work/second.json"
cmp "$work/first.json" "$work/second.json"
VATE_AMEP_CHECKOUT="$amep" node --test "$example/test_handoff.mjs"
```

`read` needs only the two verifier modules from the AMEP checkout.
Keep extra files outside the saved directory. Even a hidden file such as
`.DS_Store` causes `read` to stop with `Unexpected contents`.

Compare `NWM/history.json` with `NNM/history.json` in the moved directory.
Only `NWM` has a file at retrieval 2 (`2.json`). Check its `executed.t`
against `NWM/3.json` even though both receipts have the same ID.

## What can't a verdict tell the next reviewer?

[AMEP #190](https://github.com/stafordtituss/amep/pull/190) tests the
distinction [undone0603 raised in A2A #2585](https://github.com/a2aproject/A2A/issues/2585#issuecomment-7680567302)
between a signed completion statement and the availability of its
receipt. AMEP reports the reference check separately. Only a matching
receipt joins the packet through that reference.

In [AMEP's original `e2` case](https://github.com/stafordtituss/amep/blob/962f932e262a8418c4d182b704f5733bdc830919/interop/a2a-open-task/receipt-custody/generate.py#L61-L75),
the store has no receipt at the URI in the [A2 completion statement](https://github.com/stafordtituss/amep/blob/962f932e262a8418c4d182b704f5733bdc830919/interop/a2a-open-task/receipt-custody/presented/e2-reference-bytes-unavailable.json).
VATE simulates three lookups per history, keeping the signed statement,
URI and digest fixed. Each lookup returns no bytes (N), the matching
receipt from `e3` (M), a different signed receipt from `e4` (W), or
a reformatted copy of M (F). All responses come from local test data.

| History | A2 with each lookup | A2 with a saved match when available |
| --- | --- | --- |
| N → W → M | unresolved → unresolved → preserved | unresolved → unresolved → preserved |
| N → N → M | unresolved → unresolved → preserved | unresolved → unresolved → preserved |
| M → W → N | preserved → unresolved → unresolved | preserved → preserved → preserved |
| M → F → M | preserved → preserved → preserved | preserved → preserved → preserved |

The first two histories give the verifier exactly the same packets.
`different_receipt_at` identifies retrieval 2 in NWM and stays empty
in NNM. In MFM, `same_receipt_different_bytes_at` marks retrieval 2.
Its file bytes differ from the first match, but the signed receipt is
the same.

The gate signed both M and W with the same test key, receipt ID and
invocation digest. Their signed execution times differ (`210` and `211`).
That discrepancy alone does not establish two executions. Keep both
receipts in the history. AMEP [requires distinct object IDs within a packet](https://github.com/stafordtituss/amep/blob/962f932e262a8418c4d182b704f5733bdc830919/spec/amep-v0.2.md#L273-L275).
The [tests](test_handoff.mjs) put both in one packet in both orders.
Each time the verifier reports `unresolved / I7` for a malformed packet
(`well_formed_packet`), a different gap from a missing receipt (`receipt`).

**Does it matter how W arrived?** In `other_as_URI_result` the receiver
excludes W because its digest differs. In `other_as_direct_effect_control`
the comparison supplies W directly as evidence of A2. AMEP core ignores the
`x-a2a-effect-receipts` extension. It counts that signed effect and flags
A3 under I2. The two runs give the verifier different packets.

## What survives another lookup?

For A2, `current` starts fresh at each lookup. `retained` starts fresh
with the first matching receipt available so far. `carried` keeps the
verifier's unsigned state in memory between lookups and supplies only
the current lookup's packet.

After M → W → N, the last lookup leaves A2 unresolved. With state
carried forward, the JavaScript verifier at `962f932` still flags A3
under I2. Before it checks A3, both `operations_held` and `operations_done`
name A2. In a separate run (M → N → M), presenting M again clears the hold.

The `held` and `done` arrays in `retry` record this implementation's
state after each A2 packet, **before** A3. Try `match_then_unavailable`
with another verifier. After [re-evaluating A2](https://github.com/stafordtituss/amep/blob/962f932e262a8418c4d182b704f5733bdc830919/spec/amep-v0.2.md#L1849-L1856)
without the receipt, does it still detect the repeat when A3 arrives?

## What the handoff contains

- `keys.json`, `completion.json` (e2) and the numbered M and W files
  preserve AMEP's bytes. M comes from `store/e3.json` and W from `store/e4.json`.
- VATE extracts A3 from [the third packet of AMEP's first sequence](https://github.com/stafordtituss/amep/blob/962f932e262a8418c4d182b704f5733bdc830919/interop/a2a-open-task/generate.py#L163-L171)
  and writes it as canonical JSON in `retry.json`. VATE also reformats
  M as `MFM/2.json` (F) and generates each `history.json`.

[The receiver](handoff.mjs) compares the reference with SHA-256 of the
complete signed receipt in RFC 8785 canonical JSON. F matches that
reference. Replacing a saved M file with F fails this example's separate
check of the exact bytes at each retrieval.

## Evidence and scope

[AMEP's custody example](https://github.com/stafordtituss/amep/blob/962f932e262a8418c4d182b704f5733bdc830919/interop/a2a-open-task/receipt-custody/generate.py#L77-L95)
compares the supplied object's digest with the reference. VATE's four
histories use only missing responses and receipts signed by the test
gate for this invocation. Malformed JSON, a failed signature check or a
different invocation stops replay. None counts as `digest_mismatch`.

[The comparison](compare.mjs) uses AMEP's synthetic Ed25519 records and
an offline store. It evaluates reported releases after the fact. It
performs no live sharing, retry prevention or VATE AL2 admission.
The reviewer trusts this copy of VATE and its [pins](pins.json) separately
from the transfer. The checks cannot reveal an event omitted before
capture or establish when a lookup occurred.

# Which order does a partial capture belong to?

A store accepts a JPY 5,000 order for a notebook set. A payment processor later reports submitting a JPY 3,000 capture. Can the buyer count that amount against this order?

Save the buyer’s judgment before the notice arrives, then replay it after delivery. First consider the store readback and processor notices alone. Add the merchant’s order-to-authorisation link and buyer permission, and compare the same records with an ordinary ledger and VATE’s Recipient Inbox.

| What the buyer has received | Store readback and processor notices alone | Both readers with the link and permission |
| --- | --- | --- |
| The store accepted A and the processor authorised JPY 5,000. The capture notice has yet to arrive. | The store accepted A. The processor reports an authorisation. | The authorisation belongs to A. The buyer has received no capture notice for A. |
| A later JPY 3,000 notice refers to A’s authorisation. | The processor reports a submission. Its order is unknown. | JPY 3,000 was reported submitted for A under the buyer’s permission. |
| An equally valid JPY 3,000 notice refers to a different authorisation. | The processor reports a submission. Its order is unknown. | The notice refers to another authorisation. A’s capture remains unconfirmed. |

The two later notices represent alternative histories. In all three cases settlement and the disposition of the remaining amount are unknown. A successful capture notification reports a request submitted for processing. A subsequent capture failure is possible. [Adyen capture lifecycle](https://docs.adyen.com/online-payments/capture/) and [failure events](https://docs.adyen.com/online-payments/capture/failure-reasons/).

## Read the order while the capture notice is still missing

Use the repository's [Python validation environment](../../recipient-inbox/purchase-late-result/README.md#run-both-histories) and Node.js 22 or later. Run both sections in the same shell from the repository root. After installing the dependencies and building the TypeScript packages, you can run all three cases offline.

`prepare` reads the [buyer's saved selection and readback](fixtures/saved-order/buyer/) and the [signed reports from a synthetic order](fixtures/saved-order/store/). It builds the first two Inbox revisions on your machine using the merchant link and authorisation notice. Keep the same trusted source, Python environment, Python executable path and Node binary for the subsequent comparisons. Inbox checks the recorded Python runtime identity. Even switching from `.venv/bin/python` to `.venv/bin/python3` in the same environment can prevent replay.

```sh
npm ci --ignore-scripts
npm run ts:check
work=$(mktemp -d)
trial=reference/mock-store/partial-capture/trial.py
.venv/bin/python -IB "$trial" prepare "$work/before"
mkdir "$work/handoff"
cp -R "$work/before/receiver" "$work/before/records" "$work/handoff/"
buyer="$work/handoff/receiver"
.venv/bin/python -IB "$trial" replay "$buyer" "$work/handoff/records" \
  --history pending > "$work/before.json"
```

Look at the last entry in `histories.pending` in `before.json`. The store accepted A, the processor authorised JPY 5,000, and the buyer is still waiting for a capture notice (`awaiting_capture`). Keep `handoff/receiver/` under the buyer’s control. Its `pending-assessment.json` holds that judgment and the identities of the first two Inbox revisions.

## Deliver a notice and compare with the saved judgment

Run each alternative from the same pending purchase. One local operator simulates the buyer’s receiving system as well as the merchant and processor. Each `arrive` appends one notice to a copy of the buyer’s Inbox database in `before/operator/`. Choose a new destination outside `before/`. It will hold the updated arrival journal, `received-intake.json`, and the records for that alternative.

```sh
for notice in capture-a capture-other; do
  dest="$work/$notice"
  .venv/bin/python -IB "$trial" arrive "$work/before" \
    "reference/mock-store/partial-capture/fixtures/$notice.json" "$dest"
  .venv/bin/python -IB "$trial" replay "$buyer" "$dest/records" \
    --history received --received-intake "$dest/receiver/received-intake.json" \
    > "$dest/result.json"
done
```

For both notices, `$buyer` still points to the copy saved before delivery. Pair it with the later `records/` and the updated journal from the buyer’s receiving system. Keep the journal outside `records/`. Replay checks its first two entries against the saved judgment. Inbox also checks that the new export continues the two saved revisions.

Open each `result.json` and compare the last entry in `histories.received`. For `capture-a`, the supplemented ledger and Inbox both show `submitted_minor_with_buyer_permission` of `3000`. For `capture-other`, they show `null` and `order_capture` is `different_authorisation`.

`recorded_pending.at_cutoff` shows the buyer’s judgment before the notice arrived. `recorded_pending.matches_reassessment` tells you whether the selected methods reproduced the saved context and earlier judgments. With a different supported Node binary, the store signature check can succeed and the amounts can agree while this field is false for `compare` and `inbox`. Compare `signed_store_assessment.verifier.node_sha256` in the result with the same field under `assessment` in the buyer’s `pending-assessment.json`. The ledger-only method uses the store readback and has no Node signature check.

`payment_reader_sha256` identifies the loaded `payment.py` and `trial.py`. Each comparison checks both source files against the versions loaded by Python before returning their digests. Restarting with a different reader can change the match while preserving the saved judgment. Losing the permission original leaves the saved judgment intact. On reassessment, `buyer_partial_permission` becomes `not_established` and the match is false.

Replay checks that the saved judgments contain the required decision fields and payment references. Missing fields stop replay. A complete judgment can still differ from the new assessment.

The ledger produces two assessments from one set of files. For `store_and_processor` it leaves the merchant link and buyer permission out of the decision. For `supplemented_ledger` it uses both when available. Keep `merchant-link.json` in the ledger so it can run the comparison. `recipient_inbox` reads the payment originals from the export. A true `equal_payment_inputs_and_decisions` means the supplemented ledger and Inbox used byte-identical payment records and reached the same decision at that cutoff.

### Other replay options

- To run the offline regression tests from the repository root, use `.venv/bin/python -IB -m unittest discover -s reference/mock-store -p 'test_partial_capture.py' -k OfflineReplay`.
- To place a new order, use `capture --pending OUTPUT` in place of `prepare OUTPUT`, then follow the same delivery and replay steps. A fresh capture uses [OpenSSL](../README.md#who-reported-the-order) and a local loopback connection to the mock store.
- To try each method on its own, pass `--method ledger` or `--method inbox` to either replay command. The ledger uses `records/ordinary`. Inbox uses the signed store report and the selected Inbox export. Both use the buyer’s separate receiver directory. Neither needs the operator’s database.
- If the buyer already holds an updated receiver directory, omitting `--received-intake` reads the journal there. Using that directory for both the journal and the judgment checks only that copy.
- `capture OUTPUT` saves two completed histories for one purchase. A subsequent `replay OUTPUT/receiver OUTPUT/records` reconstructs the earlier and later cutoffs under `histories.matching` and `histories.other`. The staged commands above save the earlier judgment before delivery.

## What determines the result

The commands use order A and a fixed timeline on 2026-11-27 (UTC). The buyer selects the payment records to review at 09:00:05. The buyer’s journal records the merchant link at 09:00:06, the authorisation at 09:00:07 and the first capture notice at 09:00:09. Replay checks these arrival times.

The ledger counts the store’s acceptance only if the buyer received the readback by 09:00:05. The Inbox example uses one assessment of the signed store report for all three cutoffs. It rejects a buyer policy that evaluates the store report after 09:00:05.

Read these fields together in each `decision`.

| Field | What it tells the buyer |
| --- | --- |
| `merchant_order` | Whether the reader could confirm the store’s acceptance of the order. |
| `order_authorisation_confirmed` | Whether the merchant’s unsigned journal links the selected purchase to a successful authorisation for the expected account, amount and currency. This can be true while store acceptance is unconfirmed. |
| `order_capture` | Whether a capture notice arrived and how it relates to the order. `awaiting_capture` means no capture notice has arrived, even if the authorisation is missing or was declined. |
| `submitted_minor_with_buyer_permission` | The amount the buyer can count as reported submitted under the permission. A `null` value leaves that amount unconfirmed. |

Both methods check the order ID, item, revision and amount in the buyer’s readback from the mock merchant. A reply that the store has no record at lookup time gives `readback_status` of `not_recorded`. A lost readback gives `missing`. In both cases the buyer can still see the processor’s report and leaves the amount for A unconfirmed.

The Inbox example also requires the [merchant’s signed acceptance](../README.md#who-reported-the-order), its reporting authority and a link to the selected purchase. If you remove the merchant signature in the `capture-a` case, only the supplemented ledger counts the amount. A ledger reader can apply the same signature and authority checks to require that evidence too.

The buyer records permission for partial capture against the exact purchase. This example counts only JPY 1 through JPY 4,999. A JPY 5,000 notice covers the full amount and falls outside this partial-capture example (`outside_selected_partial_terms`).

The permission and merchant link use the [request reader’s JSON rules](../../request-binding/request_binding.py). Numbers must be safe integers written without a decimal point or exponent. Replay rejects unsupported numbers even in an extra field. For inputs the reader can parse, a permission with conditions beyond `purchase` and `allows_partial_capture` leaves permission `not_established`. An extra field in the merchant link leaves the order link unconfirmed. Editing a permission after the buyer saved its digest makes replay reject the changed file before evaluating those conditions.

Both readers use the same payment rules. They check the selected test account, the Standard webhook HMAC, the authorisation amount and currency, and the capture’s `originalReference`. The capture’s own `pspReference` identifies the modification. A correct notice can establish what the processor reported even if the buyer’s permission is missing. The reader only counts the submitted amount under that permission once the selected order, authorisation and approval all match. [Adyen notification fields](https://docs.adyen.com/api-explorer/Webhooks/1/post/CAPTURE) and [Standard webhook HMAC](https://docs.adyen.com/development-resources/webhooks/secure-webhooks/verify-hmac-signatures/).

The supplemented ledger retains four payment originals across the two histories and a buyer-held arrival journal for each. Inbox preserves the original bytes in three linked assessment revisions per history and rechecks the exported inputs and reports at each cutoff. The sample’s [payment reader](payment.py) interprets those bytes for both methods.

The processor fixture uses a public test HMAC key and assumes multiple partial captures are enabled. Each alternative stops at the first capture notice. The receiver selects the account and the journal source locally. The reader ignores the notice’s `eventDate`, which falls outside the test HMAC. The run makes no payment network request and supplies no independent evidence of settlement, release of the remainder or a refund.

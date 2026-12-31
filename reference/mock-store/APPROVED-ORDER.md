# Which delivery did the buyer approve?

The shop puts a JPY 3,300 notebook order on hold. It lowers the spending limit from JPY 6,000 to JPY 5,000. The buyer then selects a JPY 4,000 pen set for delivery at 08:00 UTC. The agent submits the order and loses the reply. The same pens are now on offer for 11:00 at the same price.

Run the [local example](run_approved_order.py) and its controls from the repository root with the [mock store prerequisites](README.md#run-the-example).

```sh
.venv/bin/python -IB reference/mock-store/run_approved_order.py
.venv/bin/python -IB -m unittest discover -s reference/mock-store -p test_approved_order.py -v
```

## Follow the order

1. **Hold.** The first receipt narrows the spending limit and requires a new permit. The price stays at JPY 3,300. The buyer keeps the held request, original and effective inputs, receipt and offer. The offer identifies the notebooks.
2. **Approval.** The buyer keeps the displayed offer before approving revision 2. The [permit](../request-binding/PURCHASE-REAUTHORIZATION.md) names the hold and binds the offer and display. The signed request covers the whole offer and the reported permit through the shop's request ID. A separate purchase can use an independent permit with no hold reference.
3. **Checkout.** The shop installs the new admission in its checkout record. Before sending, the buyer saves the selected permit reference, exact submission and admission. Checkout requires that same receipt reference. The shop rechecks the buyer's permission and terms at dispatch and when recording the order. The [dispatcher](../request-binding/DISPATCH.md) verifies current caller and runtime authority. The example discards the checkout return value.
4. **Handoff.** The first reader can prepare a private delivery comparison. The successor can also read prior records. It matches the supplier's journal to the submission, then checks the buyer's selected permit and any hold it names. The journal omits delivery time. The buyer's original display and the selected revision establish which delivery the buyer approved.
5. **Acceptance.** The [lookup desk](LOOKUP-HANDOFF.md) allows one JPY 30 reservation lookup when the reservation is the only missing evidence. The reservation must match the admission, ticket, route and principal. It arrives after approval expires and places acceptance within the approved interval.

The buyer selects one offer with a fixed JPY 5,000 spending limit. The shop can lower the effective limit to JPY 4,500 and still fill the JPY 4,000 order on the same terms. The [admission rules](../request-binding/PURCHASE-REAUTHORIZATION.md) also allow buyers to choose a lower limit. This checkout example accepts only the fixed buyer limit and rejects a different one before admission with `UNSUPPORTED_BUYER_CAP`.

The hold deadline applies to the new admission. The scheduled store uses the same clock reading to check the buyer's permission and issue the admission. Both approval and delegation must still be active at admission, submission and supplier acceptance. Each ends at its cutoff. The offer and receipt include their last instant under the [order handoff rules](ORDER-HANDOFF.md).

## Read the output

- `store_order_ids` is the fixture operator's separate check. The successor has no access to this list, the store database or execution proofs.
- `before` shows `hold_resolved_with_revision` and `posted_unconfirmed`. A matching journal entry alone leaves acceptance open. If the buyer lacks the display, selected permit, named hold or withdrawal history, the desk defers spending. The comparison can still proceed.
- `after` shows `recovered` for ticket `T-41`, revision 2 and delivery at 08:00. The 11:00 alternative remains a proposal. No review result authorizes a new order.

The submission identifies the supplier's records. If the buyer's separate permit or hold copy conflicts, the reader keeps a matching journal entry visible as `posting: matched`. The conflict blocks recovery and paid lookup. A [final refusal covering all routes](ORDER-HANDOFF.md#read-the-other-outcomes) can still establish `refused` if no journal entry or reservation contradicts it.

`approval_scope` distinguishes a specific hold (`linked_hold`) from an independent purchase (`independent`). For both, `reauthorization` checks permission at `admitted_at`. An independent admission leaves earlier holds open.

The buyer needs withdrawal history from the start of delegation through admission. When the permit and any named hold match, a gap gives `history_unconfirmed` unless a known withdrawal or cutoff already rules out permission. A missing permit or hold takes precedence over a history gap. Check `needs` when several records are missing.

Withdrawal takes effect at its recorded instant. A later withdrawal can leave admission valid while `authority` shows `withdrawn` at supplier acceptance.

One operator supplies the synthetic buyer, store, trusted copies, clock and lookup channels. The fixture supports one selection. It does not repeat selection after another offer change or recover from a failed checkout approval write. The check covers one submission at this store. It cannot establish payment, shipment, actual delivery or activity at other stores.

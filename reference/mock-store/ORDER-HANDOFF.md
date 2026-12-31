# Check an order after the buyer changes agents

An agent submits a JPY 4,000 order for delivery at 08:00 UTC and loses the reply. The web store offers the same item for the same price at 11:00. The next agent can compare those offers while the buyer restricts access to earlier orders. With access to the original records, what can the agent confirm about the 08:00 order?

Use the [mock store environment](README.md#run-the-example). From the repository root, run the example and its controls.

```sh
.venv/bin/python -IB reference/mock-store/run_handoff.py
.venv/bin/python -IB -m unittest discover -s reference/mock-store -p 'test_order_handoff.py' -v
```

[The example](run_handoff.py) makes one local checkout, discards its response and closes the store before the review. It prints three results.

1. The buyer releases a comparison of the two offers. The agent can see the change in delivery time. `PRIOR_ACCESS_REQUIRED` means it cannot read the earlier order.
2. The buyer extends read access to prior records. The store's journal matches the selected purchase (`posting: matched`). The supplier's reservation record would show when it accepted the order. Until that record arrives, the order is `posted_unconfirmed`.
3. The reservation arrives after the approval expires. It places acceptance **during** the approval. The agent recovers the original ticket and the 08:00 delivery terms (`recovered`). The 11:00 offer remains a proposal.

## Read the other outcomes

| Available records | What the successor can conclude |
| --- | --- |
| Reservation with an empty or unavailable journal | `accepted_awaiting_posting`. Check for the entry and any other evidence listed in `needs`. |
| Journal entry without the original display | The order was recorded. The buyer still needs evidence of which offer the buyer's manager saw before approving the order. |
| Empty journal, even across all routes | `unresolved`. A delayed submission could still take effect. `checked` and `unchecked` describe the journal search. |
| One final record covering all routes and ruling out both past and late acceptance | `closed_without_order` for a sealed intake or `refused` for a final refusal. See `disposition.checked` for the scope of this record. |
| A different ticket or conflicting evidence of acceptance and final refusal | `conflict`. Reconcile the records before relying on the outcome. |

The original submission went through the API. A web lookup can find the same ticket and receipt. An empty web lookup alone (`other_routes_empty`) leaves the API unchecked. Even an empty search across both routes and a separate notice that intake stopped could miss an order between the two observations. To conclude that no order was accepted or can still take effect, the buyer requires a single supplier record. It must cover all routes, establish `ledger: final_empty` and rule out delayed acceptance under the buyer's chosen `final_empty` guarantee.

[ReviewDesk](order_handoff.py) checks the current assignment before calling the buyer's local reader. Replacing or retiring a worker invalidates the old session. The assignment ends at `until`. The `compare` permission opens only a separately supplied card. Both `inquire` and `covers_prior` are required to open the archive.

A missing selection or dispatch copy gives `incomplete`. With access, `evidence` identifies the records used in the review. `needs` names missing evidence or a reconciliation step. No result authorizes a new order (`new_order` is always false).

## What supports recovery?

The buyer retains its own selection and a reference to the exact dispatch copy before sending. [The existing order reader](order_review.py) checks the selected request, original and effective operations, admission and journal terms. The request commits to the offer and approval, including a reference to the original display. The journal omits delivery time. The receipt reference, intake ticket, buyer and route connect supplier records to that submission.

A later price comparison cannot establish what the manager approved. When both records are available, `earlier_matches_submission` tells the reader whether the first offer on the comparison card matches `submitted_terms`. A difference leaves the original order available for review.

This supplier accepts an order at or after submission and no later than posting. By default the buyer requires the supplier's reservation to establish acceptance. With the separate `posting_proves_acceptance` guarantee the buyer can use the entire interval from submission through posting. If the interval crosses a deadline or a withdrawal, the buyer needs more precise evidence. A supplier that records provisional orders before acceptance would need a different rule.

The supplier can accept through the last instant of the [admission](../request-binding/DISPATCH.md) and the offer. The buyer requires acceptance strictly before the approval and delegation cutoffs. The earliest of the four times is `valid_until`. The reader sets `valid_until_inclusive` to true only when both buyer cutoffs come later. A cutoff tied with expiry therefore excludes that instant. The reader applies the same rule to submission, exact acceptance and both ends of a possible acceptance interval.

The buyer checks withdrawal history from the start of the delegation through acceptance. The operator approval in this example records `approved_at` in whole seconds. The [buyer permit](APPROVED-ORDER.md) records `issued_at` with up to microsecond precision. Other timestamps retain their supplied precision up to microseconds.

Withdrawal takes effect at its recorded instant, even if a later history report lists it as already in effect. If the journal is empty and the outcome is still `unresolved`, the reader can still report a known withdrawal before submission.

## Limits of the example

One operator controls the synthetic buyer, store and clock. The example assumes zero clock skew. The reader relies on the host for a consistent local view, a trusted source and a receipt time for each observation. The reader ignores observations received after the review time. The host provides at most one observation per role. The buyer supplies the complete route list. The tests vary copies of the records to exercise other outcomes.

This is a read-only check of one submission. It does not contact an external supplier, run a paid lookup, place a replacement order or establish that goods arrived. Session checks run inside the trusted application. They cannot revoke copies already released to a reader.

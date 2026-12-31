# Can this approval resolve the held purchase?

The mock shop receives a JPY 3,300 notebook order with a JPY 6,000 spending
limit. It lowers the limit to JPY 5,000 and sets `require_new_permit`. The
notebooks still cost JPY 3,300. The first receipt stays non-executable.

The [v0.3 receipt model](../../docs/receipt-model-v0.3.md) leaves the link
between admissions to the application. The rules below belong to this shop.

Run the [example](../mock-store/run_reauthorization.py) from the repository
root with the [mock shop prerequisites](../mock-store/README.md).

```sh
python3 -IB reference/mock-store/run_reauthorization.py
python3 -IB -m unittest discover -s reference/mock-store -p test_purchase_reauthorization.py
```

The two runs start with one held order and no other attempt. Neither places an
order. The buyer can make either of two decisions under this local rule.

| What the buyer authorizes | What the receiver can conclude after a fresh admission |
| --- | --- |
| Resolve this hold by its deadline | `hold_resolved` for the same offer, even if the permit lasts longer than the hold |
| Independently approve the same notebooks before or after the deadline | `independent_admission` needs no old receipt and leaves the earlier hold unresolved |

This shop uses the held receipt's expiry as its deadline for **admission**.
In this fixture the first proof expires after ten seconds, which limits the
receipt's lifetime. A merchant would need to choose its own rule.
The fixture assumes synchronized clocks. Even a small skew can put a permit
before its hold. All signed requests, including the first one, must end by
the expiry of the corresponding offer.

A linked permit names the held receipt. A standalone permit explicitly sets
`held_receipt_ref` to `null`. Attaching an old receipt leaves a standalone
purchase independent. Losing the named receipt cannot turn a linked permit
into a standalone one.

The tests also cover a JPY 4,000 pen set. For
`hold_resolved_with_revision`, the merchant must give the changed offer a
higher revision on the same order and the buyer must approve those exact
terms. The approved limit can be lower than the proposed limit if it still
covers the price.

## What the receiver needs

1. Select the buyer, the merchant's offer at admission, the receipt references
   and the permit reference from trusted sources. In this fixture one local
   operator supplies them. The receiver trusts the source to select receipts
   from the right store. A matching verifier ID alone cannot establish that.
   The source selecting the permit must confirm that the buyer's approval
   was still in force at admission. The permit carries no revocation history.
   The agent's statement and a successful admission alone leave approval
   unconfirmed. The example does not authenticate buyers or distribute trust.
2. Match the selected permit to the offer and purchase instruction. The shop's
   [request ID](../mock-store/authority.py) covers the whole offer, including
   SKU and revision, plus the reported approval. Supply the held request's
   original statement (`{}` in the first example) to reproduce this ID.
   It records what the agent reported. The buyer supplies approval separately.
   The [reader](purchase_reauthorization.py) checks the request, original,
   effective input when present and receipt for each selected admission using
   the [binding contract](CONTRACT.md).
3. Check the permit and evaluate the request at the same instant on the
   receiver's clock. This fixture keeps the offer fixed during admission.
   `admission_required` leaves the new decision open. The shop checks the signed
   request under current policy, [caller authority](../caller-authority/CONTRACT.md)
   and runtime evidence. The signed request must expire by both the permit
   and offer deadlines. The new receipt cannot extend that window.
   A further limit reduction can still admit the approved order. A denial
   or another hold leaves the earlier hold unresolved. The application
   decides whether to require another permit when it narrows the limit.
4. Check the returned records before selecting the new order for checkout.
   A reader with the selected copies can reconstruct the relationship offline.
   It checks deadlines at the new receipt's issue time, even on a later reading.
   It trusts the issuer to have performed the authority checks. The sources
   must establish authenticity, time and the offer current then. A key ID
   on a selected receipt carries no proof by itself.
   Missing selection, missing records and mismatches cannot establish resolution.

| Other result | What the reader is missing |
| --- | --- |
| `approval_unconfirmed` | The permit or a trusted selection of it |
| `admission_missing` | A copy of the selected later admission |
| `not_accepted_as_approved` | A positive decision on the new request |

Before returning `admission_missing`, the reader checks the reference,
the permit and any hold the permit names. If the permit began after the
hold expired, no admission could have resolved it. A late lookup alone
cannot establish that the admission was late.

An invalid comparison raises `Invalid`. For example, `OTHER_HOLD` can mean
the named hold is unavailable or a different hold was selected. Check the
inputs before requesting another approval.

Each resolution concerns one pair of admissions. Two pairs could satisfy the same
hold. The example does not select a unique successor. The fixture signs each
distinct request once. Reusing the same offer and permit after denial would
repeat the request ID. A new submission needs a fresh approval in this shop.

## Before checkout

No reader result authorizes dispatch. The two runs above stop before installing
a checkout approval. To follow a revised offer through checkout and a lost
reply, [trace the selected admission to the original order](../mock-store/APPROVED-ORDER.md).
Dispatching directly can consume the one attempt without
creating an order. The application must select the active order, check terms,
permit validity and authority at use, and account for other attempts.
The fixture provisions grants in a single thread. For trust updates shared
with dispatch, use the same [update guard](DISPATCH.md#update-order-and-concurrency).
A different agent needs its own current authority.
The merchant can still decline the order. An older executable instruction
can still run first. The existing
[durable store](DURABLE-STATE.md) blocks a second attempt for the same operation
in its scope, including when the first outcome is unknown. A new permit cannot
establish that nothing was ordered. See [order handoff](../mock-store/ORDER-HANDOFF.md)
and [lookup handoff](../mock-store/LOOKUP-HANDOFF.md) for evidence beyond one
admission pair.

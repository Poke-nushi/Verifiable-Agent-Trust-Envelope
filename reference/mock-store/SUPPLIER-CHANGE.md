# Can the buyer switch printers?

A buyer wants one batch of flyers. Printer A quoted JPY 4,000 for 11:00 UTC.
The buyer now wants printer B at JPY 3,800 for 08:00. A delayed checkout
can still reach A. Even one order is wrong if A takes it instead of B.

Run the [example](run_supplier_change.py) and [tests](test_supplier_change.py)
from the repository root with the [mock store prerequisites](README.md#run-the-example).

```sh
.venv/bin/python -IB reference/mock-store/run_supplier_change.py
.venv/bin/python -IB -m unittest discover -s reference/mock-store -p test_supplier_change.py -v
```

## When can the agent send the order?

The buyer registers all earlier attempts for one print job. A switch
requires at least one earlier attempt. In the change selection, `job`
identifies that print run across printers. In the order
selection, `job` identifies the selected printer's local cart and matches
`cart` in the change selection.

Both printers can use `batch-41`. The signed operation ID includes the
printer's identity. Each printer has its own verifier, grants, reservation
book and order database.

The [buyer](supplier_change.py) checks every attempt in that job before
releasing the new checkout. The buyer can compare quotes and prepare a
private delivery schedule while waiting.

| Earlier attempt | Next step |
| --- | --- |
| The printer denied this request. | Skip the lookup for this receipt. A later request can still succeed. |
| The original receipt requires a new permit. | This ticket cannot execute. Skip the supplier lookup for it. |
| The buyer applied for admission and lost the reply. | Recover the result or close the application before switching. |
| The printer issued an executable ticket and the buyer has no send record. | Check whether the printer can still take it. |
| The buyer sent it and lost the reply. | Check for acceptance and for any path that can still accept it. |
| The printer accepted it. | Ask the buyer to review the order or decide whether to seek cancellation. |
| The printer confirms in one answer that it never accepted this attempt and has closed both routes. | The buyer can set this attempt aside. |

Each cart has one slot for an executable approval. For example, A can
place a hold on `batch-41` and later approve a fresh request for that
same cart. Register both receipts. The buyer checks the executable one
even if the hold appears last. A separate retry uses a fresh cart.

In `before`, A finds no order. An empty search can miss an order that arrives
before a later stop. Each printer serializes its API and web intake with
its stop decision. The [merchant](store.py) also serializes full refusal with
order insertion. A full refusal fails if the order exists. Only a single
answer covering both routes with `sealed` and `final_empty` clears an executable
attempt. Closing one attempt leaves any other attempt open for review.

In `at_send`, the old attempts are clear. The buyer presents a separate
[permit](../request-binding/PURCHASE-REAUTHORIZATION.md) for B's displayed
offer. B checks the printer, product, price, delivery time and revision.
Approval and delegation must remain active at admission, dispatch and
acceptance. Each ends at its cutoff. The receipt and offer include their
last valid instant. At admission and again at release, the buyer checks the
printer replies. For orders sent through `PrintRun.send`, the buyer also
checks any reservations or journal entries in its submission archive.
For an attempt added only through `register`, the buyer relies on the
printer's replies about acceptance and closure.

The buyer matches a ticket's `disposition` to the original submission
before checking it alongside replies in the job inbox. A report that
intake reopened after a full stop blocks the switch.
A conflict that becomes visible during admission leaves B's issued ticket
unsent. The buyer includes it in the next switch. New orders use the API.
Delayed orders can reach A through either route. The synthetic clock
assigns the same instant to saving the submission and releasing it.
The printer can receive it later and checks the terms again on arrival.
At commit the printer records the actual intake route separately from
the reservation. If a delayed checkout reaches the web route, the
journal reports web. That order cannot confirm an API submission.

## What if the admission reply is lost?

Before applying, the buyer records the printer, cart, permit reference
and request time. A definite refusal leaves no new ticket. A timeout
leaves the application open, even if the buyer switches back to A.

`job.recover(printer)` looks up that application without repeating it.
An empty lookup leaves the buyer waiting. If B returns the matching
admission and the buyer still selects that checkout, the next `send`
can use it after rechecking the decision. Recovery itself sends no order.
If the buyer has moved on, B's ticket joins the earlier attempts.

To abandon the attempt, `job.recover(printer, stop=True)` asks the
printer to close intake and check for acceptance. If the application
has yet to arrive, the printer also blocks its later admission. The
answer identifies the application by its permit reference. Once a
ticket exists, the answer identifies that receipt. An accepted order
goes back to the buyer for review.

## Which ticket does an update cover?

The buyer matches the printer, cart and receipt. An update can refer to
the recovered ticket even when an earlier hold has the same cart ID.
An empty or inconclusive lookup on the selected ticket leaves the usual
checkout checks in place. A stop covering the API blocks that checkout.
A report of acceptance sends the buyer to review without submitting again.
After a full stop with no acceptance, the buyer can select a fresh cart.

## What can a successor confirm?

The buyer keeps the selected job, prior answers, displayed offer, permit
and exact submission before sending. A separately kept reference binds
the switch decision to that submission. The example discards B's reply.
The successor rechecks the original decision at send time and uses the
[order reader](ORDER-HANDOFF.md) to match B's journal, reservation and
the buyer's withdrawal history.

`PrintRun.review` checks both the selected order and the rest of the print
job. For example, B's order can be `recovered` while `confirmed` stays
false because another registered attempt at A could still go through.
If A reports in one answer that both routes have closed without an order,
the buyer checks that answer against any archived records for A. A
conflicting reservation or journal entry blocks a new checkout. If the
record arrives after checkout, it blocks confirmation of the whole job.
The buyer can still read the outcome of each submission separately.

Use the current time for `PrintRun.review`. It checks all registered
attempts and cannot reconstruct an earlier list of applications.

For offline review, pass a list or tuple of replies about the archived
submission and its earlier attempts to `reconcile` as `later`. This checks
only the attempts in the archive. A matching update from B preserves a
confirmed order. An API search that finds no order after the recorded
API acceptance contradicts it. A web-only empty search says nothing about
API acceptance. A reply alone cannot replace the reservation or journal
as proof of an order. Review never resubmits the order.

The fixture shows a 403 for A's late web request and one B order under
`controls`.
The tests also return to A with a fresh checkout ID and show how a shared
spending limit alone can let A win.

One local operator supplies the synthetic clock, authenticated observations
and both printers behind one checkout tool. The caller authorizes the
successor's access. One buyer controller keeps the application list in
memory and must register all attempts for the job. Restart recovery and
independent buyers are outside this example. Each printer must enforce its
own closure across every intake route. A VATE admission at B cannot stop A.
If A cannot account for a queue or honor a stop, the buyer needs to resolve
that uncertainty before an automatic switch. The example checks order
acceptance. It does not simulate printing, payment or cancellation.

# Two orders under a per-request cap and under a shared budget

Two distinct orders, A and B, each for USD 24.50 (2,450 minor units). This
non-normative reference example shows what VATE admits and dispatches today
under a USD 25.00 per-request cap (Example A), beside what a shared USD 25.00
budget for the same mandate and period would admit (Example B). Example B is
**proposed behaviour for discussion, not current VATE functionality**: VATE does
not define or enforce a shared budget. The inputs are synthetic and unsigned. No
purchase is sent.

| | A | B | Dispatched | Available afterwards |
| --- | --- | --- | ---: | ---: |
| **Example A, current:** per-request maximum 2,500 | admitted (`attenuate` to 2,500), dispatched | admitted (`attenuate` to 2,500), dispatched | 4,900 | not tracked |
| **Example B, proposed:** shared budget 2,500 | admitted, 2,450 reserved | refused: 2,450 of 2,500 already reserved or committed | not exercised (2,450 reserved) | 50 |

Neither request in Example A exceeds the per-request cap. The cap applies to
each request separately, so together they dispatch 4,900, more than either
could alone. In Example B, A fits the shared budget. B does not fit while A's
reservation or committed effect holds 2,450 of it, leaving 50.

- [`inputs.json`](inputs.json): the two orders and both semantics, in integer
  minor units.
- [`expected-results.json`](expected-results.json): the outcome of each.
- [`check.py`](check.py): runs Example A through the public `admit()` and
  `dispatch()` of [`request-binding`](../request-binding/README.md), with the
  optional durable store and the `DurableStateTests` fixture, recording
  admission and dispatch separately. For Example B it restates the proposed
  rule in integer arithmetic so the expected outcome can be checked. That is
  not an implementation.

```bash
python3 -B reference/shared-budget-examples/check.py
python3 -B -m unittest discover -s reference/shared-budget-examples -p 'test_*.py' -v
```

The separate [mock checkout](mock-checkout/README.md) runs the same two order amounts through a local merchant with one shared budget authority. Both orders receive per-request approval. A reservation immediately before submission determines which order proceeds, and the saved merchant records show when the hold can be committed or released.

## When the amount is set aside

A shared budget needs the amount set aside at some point. Which point a
merchant needs depends on what it takes the admission receipt to mean.

- **Guaranteed admission.** The verifier reserves the amount atomically, in the
  same durable transaction that admits the request, before it issues the
  receipt. The receipt then means that the budget was available and is held
  for this request.
- **Conditional admission.** The verifier reserves at dispatch. This is
  acceptable only if the receipt says explicitly that it does not guarantee the
  budget, because a request admitted earlier can still be refused at dispatch.

A merchant that treats the admission receipt as a budget commitment, for
example to confirm an order to its customer, needs guaranteed admission.
Reserving at dispatch would let two receipts be issued for one remaining
amount.

## What releases the amount

How a reservation ends follows the evidence about the effect, not the passage
of time:

| Evidence | Reservation |
| --- | --- |
| The effect is confirmed | Becomes committed consumption |
| Nonexecution is authoritatively confirmed | May be released, as policy says |
| The effect is unknown | Retained |
| A timeout alone | Not enough to release it |
| A lookup that found nothing, but is not final | Not enough to release it or to retry |
| A refund or compensation | A separate, authorized event, never an automatic reversal |

An unknown effect keeps its amount, because releasing it would let the same
budget be spent twice if the first effect did land.

## Source and credit

Example A was reproduced at `174fc2e` and at `7cd43f0` with the same result,
as part of the cumulative-spend review in
[issue #2](https://github.com/Poke-nushi/Verifiable-Agent-Trust-Envelope/issues/2).
The two-order framing and the question of when to set the amount aside are
@Poke-nushi's. A shared monthly cap enforced at decision time is already
published by @chopmob-cloud in
[AlgoVoi Agent Guard](https://github.com/chopmob-cloud/algovoi-agent-guard/blob/bfbf7e022d5ace64576b27884bd9004aa4768a21/examples/vate_cumulative_cap.py),
where a committed charge counts against the cap for the rest of the period.
This directory does not reproduce or include Guard's records.

The runtime and store are the trusted local ones of `request-binding`. This
example does not establish distributed exactly-once execution, and it changes
no VATE contract, schema or verifier.

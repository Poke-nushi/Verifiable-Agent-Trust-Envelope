# Can the next agent spend money to confirm an order?

The store recorded the [08:00 order](ORDER-HANDOFF.md), but the buyer still needs the supplier's reservation record to confirm when it accepted the order. The buyer allows **one lookup costing up to JPY 30**. The first agent stops. Can the next agent use that allowance?

Use the [mock store environment](README.md#run-the-example). From the repository root, run the example and its tests.

```sh
.venv/bin/python -IB reference/mock-store/run_lookup_handoff.py
.venv/bin/python -IB -m unittest discover -s reference/mock-store -p 'test_lookup_handoff.py' -v
```

[The example](run_lookup_handoff.py) uses one local checkout to try two alternative histories. Each agent runs in a separate Python process. The buyer keeps the records and controls the only way to send a lookup.

Read the results in the terminal. Check the order status, decision, allowance and cost known to the buyer on each line. Each history ends with `Lookup messages sent 1`. The first ends with a known cost of JPY 30. In the second, the cost remains `unknown` even after the order is confirmed.

| Where the first agent stopped | What the successor sees | What happens next |
| --- | --- | --- |
| After proposing the lookup, before claiming the allowance | The buyer can account for both lookup channels. The allowance is unused. | The successor proposes the lookup. The buyer checks again, sends it and receives a bill for JPY 30 and the reservation. |
| After the supplier processed the lookup, with the reply missing | The allowance is already claimed. The cost and result are unknown to the buyer. | The successor has no spending authority. A separate copy arrives after the lookup deadline and confirms the original order. The cost is still unknown. |

In both histories, `posted_unconfirmed` becomes `recovered` when the buyer can verify acceptance during the original approval period. Neither the lookup nor the review authorizes another order. The buyer can separately allow the agent to compare the 08:00 and 11:00 offers while confirmation is pending.

## Read a decision

1. The buyer checks the current assignment before opening the archive. The buyer must permit local record access (`inquire`) and extend that access to records from previous assignments (`covers_prior`). The agent can use a saved reservation without permission to spend.
2. The [order review](order_handoff.py) lists the evidence still needed in `order.needs`. This buyer pays for a reservation only when the journal entry matches and that record is the sole missing item. If the buyer also lacks the original display or withdrawal history, check those records first.
3. [assess](lookup_desk.py) returns a proposal in `request` or a reason for holding the lookup. A proposal leaves the allowance untouched. A missing reply tells the buyer nothing about whether the allowance remains.
4. The buyer's `send` checks the worker, evidence, original authorization, current quote, budget and remaining allowance again under the same lock used for reassignment. The proposal must still match the assignment generation, buyer's selection reference, ticket, intake route, lookup channel, price and quote deadline.

## When the allowance is available

The order came through the API (`intake`). The buyer authorized a web lookup (`channel`) for that ticket. The controller must account for earlier attempts through **both** the API and web channels and prevent competing sends. The order journal's search coverage cannot establish this. In `coverage`, `clear` lists the channels on which the buyer can rule out other attempts. Without that evidence or exclusive control, the buyer holds a new lookup. A known claim continues to count even if channel records later become unavailable.

The assignment, original lookup authorization and current quote all end at their respective `until` times, exclusive. The price must fit both the original allowance and the current `max_yen`. A value of zero permits only free lookups. A value of `None` bars any new lookup.

Claiming the allowance consumes it, even if the agent stops before sending. Once sent, the message can arrive after reassignment at the agreed price. A failed lookup costs the quoted amount. A free attempt also consumes the allowance. The buyer records the claim and send times separately from the bill (`spent_yen`) and reported `outcome`. A bill or a success notice alone cannot confirm the order. The authorized agent can still see a known charge if the original dispatch file becomes unavailable.

If the buyer receives two copies of the reservation, the observation times can differ. The desk checks each observation against its arrival time. It uses the first arrival when both copies agree on the supplier, purchase and acceptance time. Conflicting copies require reconciliation.

## What the simulation assumes

One operator controls the buyer, supplier, clock and authenticated local records. All agents use the same [desk](lookup_desk.py) for one submission. The controller alone assigns agents, supplies channel coverage and quotes, delivers records and inspects the simulation log. The agent receives a snapshot and can submit a proposal through its session. The controller serializes changes to the local records with desk operations. The fixture limits each encoded lookup offer or authorization window to 4 KiB.

The operator's `audit()` records the assignment and evidence references used at the claim, the send, the simulated supplier's charge and any later deliveries. To check the order again, retain the referenced records as well. The log alone cannot establish that the supplier accepted the order.

The desk stays alive when an agent exits. Restarting it without its records, coordinating independent suppliers and settling real charges are outside this example.

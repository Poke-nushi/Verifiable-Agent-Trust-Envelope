# Two mock checkouts against one shared budget

Two orders for USD 24.50 each have a VATE admission receipt under a USD 25.00 per-order cap. With that cap alone, the mock merchant records both orders, USD 49.00 in total. With a shared USD 25.00 monthly budget, only one can proceed while its USD 24.50 is held or committed.

Before taking a new hold, the merchant checks the current offer, the admission receipt’s validity window and any final refusal it has recorded. Each admission receipt names the per-order policy `usd-per-order-no-budget-guarantee`. The merchant separately selects the budget authority, mandate and month. The budget authority’s SQLite ledger reserves the amount against the exact request and admission receipt just before submission.

HTTP 201 means the merchant recorded the order. The amount stays held until the merchant matches its order record and VATE result receipt to the admitted purchase. The budget authority then marks the reservation committed.

## Run it

From the repository root, run these commands with Python 3.10+ and Node.js 22+ on PATH.

```sh
out=$(mktemp -d)
python3 -IB reference/shared-budget-examples/mock-checkout/run.py capture "$out/run"
python3 -IB reference/shared-budget-examples/mock-checkout/run.py replay "$out/run"
```

Capture creates fresh fixture keys, databases and authenticated checkout requests on loopback. Give it a new output directory. With the same source checkout, replay recomputes balances and checks the saved request, receipt and merchant records against each other. It runs offline with Python alone. Both commands print the amounts in USD cents.

| What happens | Evidence used by the merchant | Budget decision |
| --- | --- | --- |
| Two requests arrive together | Before either reaches the merchant's order routine, the ledger holds 2,450 cents for one order. The other sees only 50 cents available. Either order can win. | Submit the reserved order once. |
| The merchant writes the order and the response is lost | Retrying through a reopened ledger causes no second submission. A read-only order lookup and the linked result receipt match the selected purchase. | Move 2,450 cents from held to committed. |
| The attempt stops before the order is written | The first lookup finds no order. Later, the merchant records a final refusal that also prevents this order from being created. | Keep the hold on the empty lookup. Release it on final refusal. The other order can then use it. |

## Inspect one decision

Start with `budget-policy.json` and `parallel/selection.json` in the output directory. They identify the shared budget and the two requests selected before reservation. In `parallel/observations.json`, compare the request and admission references in `at_refusal.ledger.reservations` with the saved selection. Follow that order through `first_observation` (order lookup and result receipt) and `final_ledger`. In `no-row/observations.json`, compare `first_observation` with `terminal_observation` to see the additional evidence that permits release.

This is an application example of conditional checkout. One fixture operator controls the budget authority, merchant and reader. The order lookup and result receipt both come from this merchant. The fixture clock uses November 2026. The [two-order comparison](../README.md) also describes a different design that reserves funds when admission is issued.

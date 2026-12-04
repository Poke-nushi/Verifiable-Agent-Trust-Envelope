"""Recompute the expected balances, native receipt checks and order counts from a saved trial."""
from copy import deepcopy

from budget import POLICY, PURCHASE_POLICY, cents, ref, require
from checkout_gate import resolution, selected_binding
from trials import CARTS, EXAMPLE


def check_balance(snapshot, selections, expected):
    rows = {row["binding"]["order_id"]: row for row in snapshot["reservations"]}
    require(len(rows) == len(snapshot["reservations"]) and rows.keys() == expected.keys(), "reservation inventory")
    held = committed = 0
    for cart, (state, evidence) in expected.items():
        binding = selected_binding(selections[cart])
        require(rows[cart] == {"binding": binding, "state": state, "basis": ref(evidence) if evidence else None},
                "reservation identity, state or evidence differs")
        if state == "held":
            held += binding["amount_minor"]
        elif state == "committed":
            committed += binding["amount_minor"]
    totals = (snapshot["held"], snapshot["committed"], snapshot["available"])
    require(totals == (held, committed, POLICY["limit_minor"] - held - committed) and min(totals) >= 0, "budget totals")


def check_store(observation, calls, rows):
    for field in ("checkout_entries", "execution_callbacks"):
        require(sorted(observation[field]) == sorted(calls), "unexpected additional/missing merchant call: " + field)
    require(observation["stored_orders"] == sorted(rows), "merchant order inventory")


def status(response, http, value):
    require(response[0] == http and response[1]["status"] == value, "unexpected checkout response: " + value)


def rejected(test, message):
    try:
        test()
    except ValueError:
        return
    raise ValueError(message)


def check_case(mode, selections, data):
    require(set(selections) == set(CARTS), "different receiver choices")
    bindings = {cart: selected_binding(selections[cart]) for cart in CARTS}
    require(all(cart == x["order_id"] and x["currency"] == "USD" and x["amount_minor"] == 2450
                for cart, x in bindings.items()),
            "two selected USD 24.50 purchases required")
    require(all(len({bindings[c][k]["uri"] for c in CARTS}) == 2 for k in ("request_ref", "admission_ref")),
            "each order needs a distinct selected request and admission")
    winner = data["winner"]
    other, = (cart for cart in CARTS if cart != winner)
    first = data["first_observation"]
    held = {winner: ("held", None)}
    empty = mode == "no-row"
    store_rows = [] if empty else [winner]
    check_balance(data["before"], selections, {})
    if not empty:
        unavailable = data["unavailable_authority"]
        status(unavailable["response"], 503, "budget_or_selection_unconfirmed")
        check_store(unavailable["merchant"], [], [])
        require(unavailable["created_file"] is False, "missing ledger was recreated")
        refusal = data["at_refusal"]
        require(refusal["order_id"] == other, "concurrent loser")
        check_balance(refusal["ledger"], selections, held)
        check_store(refusal["merchant"], [], [])
    status(data["initial"][winner], None, "connection_closed_without_response")
    status(data["initial"][other], 403, "shared_budget_insufficient")
    require(data["dropped"] == ([[202, "reconcile_before_retry"]] if empty else [[201, "created"]]),
            "expected one lost response at the merchant")
    check_balance(data["after_loss"], selections, held)
    check_store(data["after_first_submit"], [winner], store_rows)
    status(data["retry"][winner], 202, "held_for_reconciliation")
    status(data["retry"][other], 403, "shared_budget_insufficient")
    check_balance(data["after_retry"], selections, held)
    check_store(data["after_retry_store"], [winner], store_rows)

    def decide(cart, evidence):
        return resolution(selections[cart], bindings[cart], evidence)

    expected_first = "held" if empty else "committed"
    require(decide(winner, first) == data["observed_state"] == expected_first, "first readback decision")
    last = data["terminal_observation"] if empty else first
    final_state = "released" if empty else "committed"
    require(decide(winner, last) == final_state, "resolution evidence")
    final = {winner: (final_state, last)}
    check_balance(data["after_observation"], selections, held if empty else final)
    check_balance(data["after_repeat_resolution"], selections, final)
    if empty:
        status(data["retry_after_empty_read"], 403, "shared_budget_insufficient")
        status(data["repeat_original"], 403, "operation_finally_declined")
        status(data["other_after_resolution"], 201, "created")
        other_result = data["other_observation"]
        require(decide(other, other_result) == "committed", "other order after justified release")
        final[other] = ("committed", other_result)
        check_store(data["final_store"], [winner, other], [other])
        rejected(lambda: decide(other, last), "accepted terminal evidence for the other order")
    else:
        status(data["repeat_original"], 200, "already_confirmed")
        status(data["other_after_resolution"], 403, "shared_budget_insufficient")
        check_store(data["final_store"], [winner], [winner])
        rejected(lambda: resolution(selections[winner], None, first), "accepted successful execution as a reservation")
        rejected(lambda: decide(other, first), "accepted another order's successful result")
        changed = deepcopy(first)
        changed["readback"][1]["order"]["sku"] = "different-notebook"
        rejected(lambda: decide(winner, changed), "accepted a mismatched merchant readback")
        wrong_receipt = {**selections[winner], "receipt": selections[other]["receipt"]}
        rejected(lambda: selected_binding(wrong_receipt), "accepted another order's admission receipt")
    rejected(lambda: resolution(selections[winner], bindings[other], first), "accepted another order's reservation")
    check_balance(data["final_ledger"], selections, final)
    return {"first_reserved_order": winner, "held_after_response_loss_minor": data["after_loss"]["held"], "first_merchant_rows": len(store_rows), "readback_decision": expected_first,
            "after_first_read_available_minor": data["after_observation"]["available"],
            "after_final_resolution_available_minor": data["after_repeat_resolution"]["available"],
            "final_recorded_orders": data["final_store"]["stored_orders"],
            "final_committed_minor": data["final_ledger"]["committed"]}


def check_control(data):
    shared = EXAMPLE["example_b"]["shared_budget"]
    require(shared["limit_minor"] == POLICY["limit_minor"] == 2500 and shared["mandate"] == POLICY["mandate"]
            and shared["currency"] == POLICY["currency"], "different shared budget terms")
    require(EXAMPLE["example_a"]["per_request_max_minor"] == cents(PURCHASE_POLICY["max_amount"]) == 2500,
            "different per-request cap")
    require(all(row["currency"] == "USD" and row["amount_minor"] == 2450 for row in EXAMPLE["orders"]),
            "expected two USD 24.50 orders")
    check_store(data["merchant"], CARTS, CARTS)
    total_minor = 0
    for cart in CARTS:
        result = data["responses"][cart]
        status(result, 201, "created")
        require(result[1]["order"]["order_id"] == cart and
                result[1]["order"]["amount"] == {"currency": "USD", "value": "24.50"}, "per-request control amount")
        total_minor += cents(result[1]["order"]["amount"])
    return {"orders": len(data["merchant"]["stored_orders"]), "total_minor": total_minor}

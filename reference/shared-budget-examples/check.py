"""Check the shared-budget reference examples.

    python3 -B reference/shared-budget-examples/check.py

Example A runs the two orders through the public ``admit()`` and ``dispatch()`` of
``reference/request-binding`` with the optional durable store, reusing that
directory's ``DurableStateTests`` fixture as its own test suite does. Admission and
dispatch are recorded separately; the dispatch callback only records the call.

Example B is proposed behaviour. VATE does not define or enforce a shared budget,
so nothing in VATE is run for it: ``proposed_shared_budget`` only restates the
proposed rule in integer minor units, so the expected outcome can be checked for
arithmetic. It is not an implementation and says nothing about VATE.

Exits 0 when both match ``expected-results.json``, 1 otherwise. Offline; synthetic
fixtures only; nothing is paid.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BINDING = HERE.parent / "request-binding"


def load(name: str) -> dict:
    return json.loads((HERE / name).read_text(encoding="utf-8"))


def minor(value: str) -> int:
    """A decimal money string of VATE's fixtures, such as "24.50", in minor units."""
    whole, _, fraction = value.partition(".")
    if not whole.isdigit() or not (fraction + "00")[:2].isdigit() or len(fraction) > 2:
        raise ValueError(f"not a two-place money string: {value!r}")
    return int(whole) * 100 + int((fraction + "00")[:2])


def run_example_a(inputs: dict) -> dict:
    """Run both orders through VATE's admit() and dispatch(); return what happened."""
    sys.path.insert(0, str(BINDING))
    import request_binding as b  # noqa: PLC0415
    import test_durable_state as tds  # noqa: PLC0415

    t = tds.DurableStateTests("test_admission_replay_survives_restart")
    t.setUp()
    try:
        f = t.fixture
        per_request_max = minor(f.policy["max_amount"]["value"])
        if per_request_max != inputs["example_a"]["per_request_max_minor"]:
            raise SystemExit("the fixture's per-request maximum is not the one of inputs.json")
        orders, dispatched = {}, 0
        for order in inputs["orders"]:
            if minor(f.original["payload"]["amount"]["value"]) != order["amount_minor"]:
                raise SystemExit("the fixture's purchase amount is not the one of inputs.json")
            f.original["operation_id"] = order["operation_id"]
            f.original["payload"]["order_id"] = order["order_id"]
            f.request["request_id"] = order["request_id"]
            f.request["transaction_id"] = order["operation_id"]
            f.request["input_hash"] = b.object_hash(f.original)
            f.claims["context_hash"] = b.runtime_context_hash(b.encode(f.request), b.encode(f.original))
            f.attach()
            bound = t.admit()
            outcome = {"admission": b.decode(bound.receipt)["decision"]["outcome"],
                       "admitted_max_minor": minor(b.decode(bound.effective)["constraints"]["max_amount"]["value"])}
            before = len(t.calls)
            t.verifier.dispatch(bound)
            outcome["dispatch"] = "callback_invoked" if len(t.calls) == before + 1 else "not_invoked"
            if outcome["dispatch"] == "callback_invoked":
                dispatched += order["amount_minor"]
            orders[order["label"]] = outcome
    finally:
        t.doCleanups()
    return {"status": "current", "orders": orders, "dispatched_minor": dispatched,
            "every_request_within_per_request_max": all(
                o["amount_minor"] <= per_request_max for o in inputs["orders"])}


def proposed_shared_budget(inputs: dict) -> dict:
    """Restate the proposed rule of Example B, in order, in integer minor units.

    An order is admitted only if what is already reserved or committed against the
    shared budget, plus its own amount, does not exceed the limit; its amount is then
    reserved. Only the arithmetic of the expected outcome is checked here.
    """
    limit = inputs["example_b"]["shared_budget"]["limit_minor"]
    held, orders = 0, {}
    for order in inputs["orders"]:
        before = limit - held
        if held + order["amount_minor"] <= limit:
            held += order["amount_minor"]
            orders[order["label"]] = {"admission": "admitted", "reserved_minor": order["amount_minor"],
                                      "available_before_minor": before, "available_after_minor": limit - held}
        else:
            orders[order["label"]] = {"admission": "refused",
                                      "reason": f"shared budget: {held} of {limit} reserved or committed; "
                                                f"{order['amount_minor']} more would exceed it",
                                      "available_before_minor": before, "available_after_minor": before}
    return {"status": "proposed", "orders": orders, "reserved_or_committed_minor": held,
            "available_minor": limit - held}


def main() -> int:
    inputs, expected = load("inputs.json"), load("expected-results.json")
    for order in inputs["orders"]:
        if type(order["amount_minor"]) is not int:
            print("amounts must be integer minor units", file=sys.stderr)
            return 1
    got = {"example_a": run_example_a(inputs), "example_b": proposed_shared_budget(inputs)}
    failed = 0
    for name in ("example_a", "example_b"):
        same = got[name] == expected[name]
        failed += not same
        print(f"{name} ({expected[name]['status']}): {'matches' if same else 'DIFFERS'}")
        if not same:
            print(json.dumps(got[name], indent=2, sort_keys=True), file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

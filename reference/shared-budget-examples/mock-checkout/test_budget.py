"""Regression tests for local reservation and reconciliation decisions."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
import sys
import tempfile
from threading import Barrier
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "mock-store")]

from authority import CHECKOUT_AT, PRINCIPAL, b
from budget import Ledger, ref
from checkout import Session, listeners
from checkout_gate import ConditionalCheckout, merchant_decline, reconcile, selected_binding
from trials import CARTS, ObservedShop, handler_for, observation, post, prepare


class ShortFirstOfferShop(ObservedShop):
    @classmethod
    def _offer(cls, db, cart):
        offer = super()._offer(db, cart)
        if cart == CARTS[0]:
            offer["expires_at"] = "2026-11-27T09:00:10Z"
        return offer


class BudgetTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="vate-budget-test-")
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.shop = ObservedShop(root / "merchant")
        self.ledger = Ledger.create(root / "budget.sqlite")

    def test_two_orders_that_fit_exactly_both_proceed(self):
        gate = ConditionalCheckout(self.shop, self.ledger, prepare(self.shop, price_minor=1250))
        for cart in reversed(CARTS):
            self.assertEqual(gate.confirm(cart, principal=PRINCIPAL)[0], 201)
        self.assertEqual(self.shop.order_ids(), sorted(CARTS))
        self.assertEqual(self.ledger.snapshot()["held"], 2500)
        self.assertEqual(self.ledger.snapshot()["available"], 0)

    def test_two_simultaneous_submissions_of_the_same_order(self):
        gate = ConditionalCheckout(self.shop, self.ledger, prepare(self.shop))
        together = Barrier(2)

        def submit():
            together.wait(timeout=5)
            return gate.confirm(CARTS[1], principal=PRINCIPAL)[0]

        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(submit) for _ in range(2)]
            self.assertEqual(sorted(j.result(timeout=15) for j in jobs), [201, 202])
        self.assertEqual(self.shop.entries, [CARTS[1]])
        self.assertEqual(self.ledger.snapshot()["available"], 50)

    def test_another_orders_result_cannot_resolve_a_hold(self):
        first, other = CARTS
        selection = prepare(self.shop)[first]
        binding = selected_binding(selection)
        self.ledger.reserve(binding, CHECKOUT_AT)
        before = self.ledger.snapshot()
        self.assertEqual(self.shop.confirm(other, principal=PRINCIPAL)[0], 201)
        other_result = {"readback": [200, {"status": "recorded", "order": self.shop.order(other)}],
                        "post": self.shop.post_receipt(other), "decline": None}
        with self.assertRaises(ValueError):
            reconcile(self.ledger, selection, other_result)
        self.assertEqual(self.ledger.snapshot(), before)
        self.shop.decline(first)
        declined = {"readback": [202, {"status": "no_record_at_read"}], "post": None,
                    "decline": merchant_decline(self.shop, binding)}
        self.assertEqual(reconcile(self.ledger, selection, declined), "released")
        self.assertEqual(self.ledger.snapshot()["available"], 2500)

    def test_order_names_must_match_the_retained_choices(self):
        left, right = CARTS
        selections = prepare(self.shop)
        with self.assertRaisesRegex(ValueError, "filed under another order"):
            ConditionalCheckout(self.shop, self.ledger, {left: selections[right], right: selections[left]})
        self.assertEqual(self.ledger.snapshot()["reservations"], [])

    def test_retry_after_response_loss_and_repricing(self):
        cart = CARTS[0]
        selections = prepare(self.shop)
        binding = selected_binding(selections[cart])
        gate = ConditionalCheckout(self.shop, self.ledger, selections)
        buyer, reader = Session(PRINCIPAL), Session(PRINCIPAL, read_only=True)
        with listeners(gate, sessions=[buyer], handler=handler_for("created", [])) as urls:
            self.assertEqual(post(next(iter(urls.values())), buyer, cart),
                             [None, {"status": "connection_closed_without_response"}])
        self.shop.revise(cart, yen=2250)
        ledger = Ledger(self.ledger.path)
        reopened = ConditionalCheckout(self.shop, ledger, selections)
        other_buyer = Session("did:web:other-buyer.example")
        with listeners(reopened, sessions=[buyer, reader, other_buyer], handler=handler_for(None, [])) as urls:
            read_url, retry_url = urls.values()
            self.assertEqual(post(retry_url, buyer, cart), [202, {"status": "held_for_reconciliation"}])
            evidence = observation(self.shop, read_url, reader, cart, binding)
            self.assertEqual(evidence["readback"][1]["order"]["amount"], {"currency": "USD", "value": "24.50"})
            self.assertEqual(reconcile(ledger, selections[cart], evidence), "committed")
            self.assertEqual(post(retry_url, buyer, cart),
                             [200, {"status": "already_confirmed", "reservation_ref": ref(binding)}])
            self.assertEqual(post(retry_url, other_buyer, cart), [404, {"status": "unavailable"}])
        self.assertEqual(self.shop.entries, [cart])
        self.assertEqual(self.shop.callbacks, [cart])
        self.assertEqual(self.shop.order_ids(), [cart])
        final = ledger.snapshot()
        self.assertEqual((final["held"], final["committed"], final["available"]), (0, 2450, 50))

    def test_changed_terms_cannot_start_a_new_reservation(self):
        price_change, sku_change = CARTS
        gate = ConditionalCheckout(self.shop, self.ledger, prepare(self.shop))
        self.shop.revise(price_change, yen=2250)
        self.shop.revise(sku_change, yen=2450, sku="another-item")
        for cart in CARTS:
            with self.subTest(cart=cart):
                http, result = gate.confirm(cart, principal=PRINCIPAL)
                self.assertEqual((http, result["status"]), (409, "terms_changed"))
                self.assertEqual(result["operation"], self.shop.offer(cart))
        self.assertEqual(self.shop.entries, [])
        self.assertEqual(self.shop.order_ids(), [])
        self.assertEqual(self.ledger.snapshot(), {"held": 0, "committed": 0, "available": 2500, "reservations": []})

    def test_first_checkout_outside_receipt_window_leaves_budget_for_a_valid_order(self):
        first, other = CARTS
        shop = ShortFirstOfferShop(self.ledger.path.parent / "short-offer-shop")
        selections = prepare(shop)
        receipt = b.decode(selections[first]["receipt"].encode())
        gate = ConditionalCheckout(shop, self.ledger, selections)
        before = self.ledger.snapshot()
        buyer = Session(PRINCIPAL)
        with listeners(gate, sessions=[buyer], handler=handler_for(None, [])) as urls:
            url = next(iter(urls.values()))
            for instant in (b.core.parse_time(receipt["issued_at"]) - timedelta(seconds=1),
                            b.core.parse_time(receipt["expires_at"]) + timedelta(seconds=1)):
                with self.subTest(instant=instant):
                    shop.now = instant
                    self.assertEqual(post(url, buyer, first),
                                     [403, {"status": "not_authorized", "reason": "DISPATCH_OUTSIDE_WINDOW"}])
                    self.assertEqual(self.ledger.snapshot(), before)
            self.assertEqual(post(url, buyer, other)[0], 201)
        self.assertEqual(shop.entries, [other])
        self.assertEqual(shop.order_ids(), [other])
        self.assertEqual(self.ledger.snapshot()["available"], 50)

    def test_order_declined_before_first_checkout_leaves_budget_for_another_order(self):
        first, other = CARTS
        gate = ConditionalCheckout(self.shop, self.ledger, prepare(self.shop))
        self.shop.decline(first)
        before = self.ledger.snapshot()
        self.assertEqual(gate.confirm(first, principal=PRINCIPAL), self.shop.decline_response())
        self.assertEqual(self.ledger.snapshot(), before)
        self.assertEqual(gate.confirm(other, principal=PRINCIPAL)[0], 201)
        self.assertEqual(self.shop.entries, [other])
        self.assertEqual(self.shop.order_ids(), [other])

    def test_recorded_order_stays_held_until_reconciled_even_after_expiry(self):
        cart = CARTS[0]
        selections = prepare(self.shop)
        receipt = b.decode(selections[cart]["receipt"].encode())
        gate = ConditionalCheckout(self.shop, self.ledger, selections)
        self.shop.now = b.core.parse_time(receipt["expires_at"])
        buyer, reader = Session(PRINCIPAL), Session(PRINCIPAL, read_only=True)
        with listeners(gate, sessions=[buyer, reader], handler=handler_for(None, [])) as urls:
            url = next(iter(urls.values()))
            self.assertEqual(post(url, buyer, cart)[0], 201)
            self.assertEqual(self.shop.order_ids(), [cart])
            held = self.ledger.snapshot()
            self.assertEqual((held["held"], held["committed"]), (2450, 0))
            self.shop.now += timedelta(seconds=1)
            self.assertEqual(post(url, buyer, cart), [202, {"status": "held_for_reconciliation"}])
            self.assertEqual(self.ledger.snapshot(), held)
            binding = selected_binding(selections[cart])
            evidence = observation(self.shop, url, reader, cart, binding)
            self.assertEqual(reconcile(self.ledger, selections[cart], evidence), "committed")
            self.assertEqual(post(url, buyer, cart), [200, {"status": "already_confirmed", "reservation_ref": ref(binding)}])
        self.assertEqual(self.shop.entries, [cart])
        self.assertEqual(self.ledger.snapshot()["committed"], 2450)

    def test_repricing_while_another_checkout_reserves_the_same_order(self):
        cart = CARTS[0]
        selections = prepare(self.shop)
        gate = ConditionalCheckout(self.shop, self.ledger, selections)
        other_gate = ConditionalCheckout(self.shop, Ledger(self.ledger.path), selections)
        lookup = self.ledger.lookup

        def finish_other_checkout_after_miss(binding):
            existing = lookup(binding)
            if existing is None:
                self.assertEqual(other_gate.confirm(cart, principal=PRINCIPAL)[0], 201)
                self.shop.revise(cart, yen=2250)
            return existing

        with patch.object(self.ledger, "lookup", side_effect=finish_other_checkout_after_miss):
            self.assertEqual(gate.confirm(cart, principal=PRINCIPAL), (202, {"status": "held_for_reconciliation"}))
        self.assertEqual(self.shop.entries, [cart])
        self.assertEqual(self.shop.callbacks, [cart])
        self.assertEqual(self.ledger.snapshot()["held"], 2450)

    def test_repriced_order_keeps_its_final_refusal(self):
        cart = CARTS[0]
        self.shop.no_row = cart
        selections = prepare(self.shop)
        gate = ConditionalCheckout(self.shop, self.ledger, selections)
        self.assertEqual(gate.confirm(cart, principal=PRINCIPAL)[0], 202)
        self.shop.decline(cart)
        self.assertEqual(gate.confirm(cart, principal=PRINCIPAL), (202, {"status": "held_for_reconciliation"}))
        self.assertEqual(self.ledger.snapshot()["held"], 2450)
        binding = selected_binding(selections[cart])
        evidence = {"readback": [202, {"status": "no_record_at_read"}], "post": None,
                    "decline": merchant_decline(self.shop, binding)}
        self.assertEqual(reconcile(self.ledger, selections[cart], evidence), "released")
        self.shop.revise(cart, yen=2250)
        self.assertEqual(gate.confirm(cart, principal=PRINCIPAL), (403, {"status": "operation_finally_declined"}))
        self.assertEqual(self.shop.entries, [cart])
        self.assertEqual(self.shop.order_ids(), [])
        self.assertEqual(self.ledger.snapshot()["available"], 2500)

    def test_same_order_id_with_a_different_approval_cannot_reuse_a_hold(self):
        cart = CARTS[0]
        gate = ConditionalCheckout(self.shop, self.ledger, prepare(self.shop))
        self.assertEqual(gate.confirm(cart, principal=PRINCIPAL)[0], 201)
        previous = self.ledger.snapshot()

        other_shop = ObservedShop(self.ledger.path.parent / "second-store")
        selections = prepare(other_shop)
        self.assertNotEqual(selected_binding(selections[cart])["admission_ref"],
                            previous["reservations"][0]["binding"]["admission_ref"])
        other_gate = ConditionalCheckout(other_shop, self.ledger, selections)
        self.assertEqual(other_gate.confirm(cart, principal=PRINCIPAL),
                         (503, {"status": "budget_or_selection_unconfirmed"}))
        self.assertEqual(self.ledger.snapshot(), previous)
        self.assertEqual(other_shop.entries, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)

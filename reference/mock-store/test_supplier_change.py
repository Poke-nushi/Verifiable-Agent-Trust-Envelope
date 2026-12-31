"""Business controls for delayed work at separate printers."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_supplier_change import (A, B, CART, EARLY, LATE, SECOND, Printer, PrintRun, at, b, capture,
                                 compare, decide, display, earlier, instant, instruction_for_cap,
                                 operation, reconcile, submit)
from store import Store
from supplier_change import review_job


def alter(reply, **changes):
    return replace(reply, raw=b.encode({**b.decode(reply.raw), **changes}))


def review(change, records, basis, **kwargs):
    return reconcile(change, records, basis, at=at(40), until=at(60), **kwargs)


class SwitchTests(unittest.TestCase):
    def setup_job(self, *, held=False, sent=False, until=at(25)):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.a, self.b = Printer(Path(tmp.name) / "a", A), Printer(Path(tmp.name) / "b", B)
        self.job = PrintRun("one-print-run")
        self.old = earlier(self.a, held=held)
        self.job.register(A, CART, self.old, sent_at=at(1) if sent else None)
        self.a.now = self.b.now = instant(at(2))
        self.b.add_cart(CART, sku="flyer", price_minor=3800)
        self.job.choose(self.b, CART, until=until)

    def stop(self, **kwargs):
        self.job.receive(self.a.inquire(CART, stop=True, **kwargs))

    def late(self, route="api"):
        return self.a.confirm(CART, route=route, expected_receipt_ref=b.reference(self.old.receipt))[0]

    def test_unsent_is_still_executable_and_late_a_alone_is_the_wrong_order(self):
        self.setup_job()
        self.assertEqual(self.job.send(self.b), ({"action": "check_prior",
                                                 "prior": {operation(A, CART): "executable_unsent"}}, None))
        self.assertIsNone(self.b.approval(CART))
        self.assertEqual(compare(display(self.a, CART), display(self.b, CART))["saving_yen"], 200)
        self.assertEqual(self.late(), 201)
        self.stop()
        self.assertEqual(self.job.send(self.b)[0]["action"], "review_or_cancel")
        self.assertEqual((self.a.order_ids(), self.b.order_ids()), ([CART], []))

    def test_original_hold_needs_no_supplier_lookup(self):
        self.setup_job(held=True)
        key = b.decode(self.old.request)["request_id"]
        with self.assertRaisesRegex(b.Invalid, "DISPATCH_NOT_EXECUTABLE"):
            self.a.verifier.restore_admission(key)
        with patch.object(self.a, "inquire", side_effect=AssertionError):
            gate, (change, records, basis) = self.job.send(self.b)
        self.assertEqual(gate["prior"], {operation(A, CART): "held"})
        self.assertFalse(change.replies)
        records.update(self.b.readback(CART, records["dispatch"]))
        self.assertTrue(review(change, records, basis)["confirmed"])
        self.assertEqual((self.a.order_ids(), self.b.order_ids()), ([], [CART]))

    def test_denial_covers_only_the_denied_request(self):
        self.setup_job(held=True)
        self.a.add_cart("dear", sku="flyer", price_minor=6000)
        offer = self.a.offer("dear")
        signed = instruction_for_cap(self.a, offer, {}, {"currency": "JPY", "value": "6000"},
                                     until=SECOND + 40)
        denied = submit(self.a, offer, signed)
        self.assertEqual(b.decode(denied.receipt)["decision"]["outcome"], "deny")
        self.assertIsNone(denied.effective)
        self.job.register(A, "dear", denied)
        with patch.object(self.a, "inquire", side_effect=AssertionError):
            gate, (change, rows, basis) = self.job.send(self.b)
        self.assertEqual(gate["prior"][operation(A, "dear")], "denied")
        rows.update(self.b.readback(CART, rows["dispatch"]))
        self.assertTrue(review(change, rows, basis)["confirmed"])
        altered = replace(denied, effective=denied.original)
        wrong = replace(change, earlier=(self.old, altered))
        self.assertFalse(review(wrong, rows, basis)["confirmed"])

    def test_fresh_approval_after_hold_on_the_same_cart(self):
        self.setup_job(held=True)
        self.job.choose(self.a, CART)
        _, (_, first, _) = self.job.send(self.a, queue=True)
        live = b.reference(b.decode(first["dispatch"])["admission"].encode())
        self.assertNotEqual(live, b.reference(self.old.receipt))
        self.job.choose(self.b, CART)
        self.assertEqual(self.job.send(self.b)[0]["action"], "check_prior")
        self.stop()
        gate, (change, rows, basis) = self.job.send(self.b)
        self.assertEqual(gate["prior"], {operation(A, CART): "closed"})
        self.assertEqual(len(change.earlier), 2)
        self.assertEqual(self.a.confirm(CART, expected_receipt_ref=live)[0], 403)
        rows.update(self.b.readback(CART, rows["dispatch"]))
        self.assertTrue(review(change, rows, basis)["confirmed"])

    def lose_admission(self, *, delivered=True):
        self.setup_job()
        self.stop()
        admit = self.b.admit

        def lose(*args):
            prior = decide(self.job.snapshot(), at=at(2))["prior"]
            self.assertEqual(prior[operation(B, CART)], "admission_unknown")
            if delivered:
                admit(*args)
            raise ConnectionError

        with patch.object(self.b, "admit", lose):
            self.assertEqual(self.job.send(self.b)[0]["reason"], "ADMISSION_UNKNOWN")
            self.assertEqual(self.job.send(self.b)[0]["action"], "check_prior")
        self.assertEqual(self.b.order_ids(), [])
        self.assertEqual(compare(display(self.a, CART), display(self.b, CART))["saving_yen"], 200)
        self.a.now = self.b.now = instant(at(4))

    def test_recover_the_matching_admission_and_submit_once(self):
        self.lose_admission()
        with self.assertRaisesRegex(b.Invalid, "OTHER_PRINTER"):
            self.job.recover(self.a)
        with patch.object(self.b, "lookup", side_effect=TimeoutError):
            self.assertEqual(self.job.recover(self.b), "admission_unknown")
        with patch.object(self.b, "lookup", return_value=(self.old, self.a.inquire(CART))):
            with self.assertRaisesRegex(b.Invalid, "OTHER_APPLICATION"):
                self.job.recover(self.b)
        other = earlier(self.b, "other")
        with patch.object(self.b, "lookup", return_value=(other, self.b.inquire("other"))):
            with self.assertRaisesRegex(b.Invalid, "OTHER_SUBMISSION"):
                self.job.recover(self.b)
        with patch.object(self.b, "admit", side_effect=AssertionError):
            self.assertEqual(self.job.send(self.b)[0]["action"], "check_prior")
            self.assertEqual(self.job.recover(self.b), "ready")
            self.assertEqual(self.b.order_ids(), [])
            _, (change, rows, basis) = self.job.send(self.b)
        rows.update(self.b.readback(CART, rows["dispatch"]))
        self.assertTrue(review(change, rows, basis)["confirmed"])
        self.assertEqual((self.a.order_ids(), self.b.order_ids()), ([], [CART]))

    def test_missing_admission_reply_cannot_hide_a_late_order(self):
        self.lose_admission()
        self.a.add_cart("return", sku="flyer", price_minor=4000)
        self.job.choose(self.a, "return")
        self.assertEqual(self.job.send(self.a)[0]["action"], "check_prior")
        ref = b.reference(self.b.approval(CART)["receipt"])
        self.assertEqual(self.b.confirm(CART, route="web", expected_receipt_ref=ref)[0], 201)
        self.job.recover(self.b, stop=True)
        self.assertEqual(self.job.send(self.a)[0]["action"], "review_or_cancel")
        self.assertEqual((self.a.order_ids(), self.b.order_ids()), ([], [CART]))

    def test_no_reply_close_the_application_or_the_issued_ticket_before_return(self):
        for delivered in (False, True):
            self.lose_admission(delivered=delivered)
            original = self.job.snapshot()
            if not delivered:
                self.assertEqual(self.job.recover(self.b), "admission_unknown")
            self.a.add_cart("return", sku="flyer", price_minor=4000)
            self.job.choose(self.a, "return")
            self.assertEqual(self.job.send(self.a)[0]["action"], "check_prior")
            self.job.recover(self.b, stop=True)
            _, (change, rows, basis) = self.job.send(self.a)
            if not delivered:
                with self.assertRaisesRegex(b.Invalid, "INTAKE_CLOSED"):
                    self.b.admit(CART, original.permit, b.reference(original.permit))
                self.assertIsNone(change.earlier[-1])
            else:
                ref = b.reference(change.earlier[-1].receipt)
                self.assertEqual(self.b.confirm(CART, expected_receipt_ref=ref)[0], 403)
            rows.update(self.a.readback("return", rows["dispatch"]))
            self.assertTrue(review(change, rows, basis)["confirmed"])
            self.assertEqual((self.a.order_ids(), self.b.order_ids()), (["return"], []))

    def test_recovered_ticket_remains_live_on_reselection(self):
        self.lose_admission()
        self.assertEqual(self.job.recover(self.b), "ready")
        self.a.add_cart("return", sku="flyer", price_minor=4000)
        self.job.choose(self.a, "return")
        self.assertEqual(self.job.send(self.a)[0]["prior"][operation(B, CART)], "executable_unsent")
        self.job.receive(self.b.inquire(CART, stop=True))
        self.assertEqual(self.job.send(self.a)[0]["action"], "try_checkout")

    def test_selected_updates_during_recovery_and_after_checkout(self):
        self.lose_admission()
        self.assertTrue(self.job.receive(self.b.inquire(CART)))
        self.assertEqual(self.job.recover(self.b), "ready")
        self.job.receive(self.b.inquire(CART, routes=("web",)))
        self.job.receive(self.b.inquire(CART, report_ledger=False))
        self.b.now = instant(at(5))
        with patch.object(self.b, "admit", side_effect=AssertionError):
            _, (change, rows, basis) = self.job.send(self.b)
        rows.update(self.b.readback(CART, rows["dispatch"]))
        self.assertTrue(review(change, rows, basis)["confirmed"])
        self.b.now = instant(at(6))
        update = self.b.inquire(CART)
        for reply in (update, self.b.inquire(CART, routes=("web",)), self.b.inquire(CART, report_ledger=False)):
            self.assertTrue(self.job.receive(reply))
            self.assertTrue(self.job.review(B, CART, at=at(7), until=at(60))["confirmed"])
        for bad in (alter(update, ledger="final_empty", state="sealed"), alter(update, ledger="empty_at_read"),
                    alter(update, checked=["web"]), replace(update, source=A)):
            self.assertFalse(review(change, rows, basis, later=(bad,))["confirmed"])
        self.assertEqual(self.b.order_ids(), [CART])

    def test_selected_stop_allows_a_fresh_cart_but_acceptance_requires_review(self):
        for accepted in (False, True):
            self.lose_admission()
            self.job.recover(self.b)
            if accepted:
                ref = b.reference(self.b.approval(CART)["receipt"])
                self.assertEqual(self.b.confirm(CART, expected_receipt_ref=ref)[0], 201)
            self.job.receive(self.b.inquire(CART, stop=True))
            with patch.object(self.b, "confirm", side_effect=AssertionError):
                gate, archive = self.job.send(self.b)
            self.assertIsNone(archive)
            if accepted:
                self.assertEqual(gate["action"], "review_or_cancel")
            else:
                self.assertEqual(gate["reason"], "CURRENT_INTAKE_CLOSED")
            self.a.add_cart("return", sku="flyer", price_minor=4000)
            self.job.choose(self.a, "return")
            action = self.job.send(self.a)[0]["action"]
            self.assertEqual(action, "review_or_cancel" if accepted else "try_checkout")

    def test_an_update_for_a_new_ticket_on_the_held_cart(self):
        self.setup_job(held=True)
        self.job.choose(self.a, CART)
        _, (change, rows, basis) = self.job.send(self.a)
        rows.update(self.a.readback(CART, rows["dispatch"]))
        update = self.a.inquire(CART)
        self.assertTrue(review(change, rows, basis, later=(update,))["confirmed"])
        other = alter(update, receipt_ref=b.reference(self.old.receipt))
        self.assertFalse(review(change, rows, basis, later=(other,))["confirmed"])

    @staticmethod
    def ticket_answer(rows, answer):
        dispatch = b.decode(rows["dispatch"])
        values = b.decode(answer.raw)
        disposition = {key: values[key] for key in (
            "principal", "checked", "observed_at", "ledger", "state", "receipt_ref")}
        return replace(answer, raw=b.encode({
            **disposition, "ticket": dispatch["ticket"], "route": dispatch["route"]}))

    def test_a_ticket_answer_and_an_inbox_answer_have_the_same_scope(self):
        for first, second in (("ticket", "inbox"), ("inbox", "ticket")):
            with self.subTest(first=first):
                self.setup_job()
                self.stop()
                _, (_, rows, _) = self.job.send(self.b, queue=True)

                def receive(channel, answer):
                    if channel == "ticket":
                        rows["disposition"] = self.ticket_answer(rows, answer)
                    else:
                        self.job.receive(answer)

                self.b.now = instant(at(3))
                receive(first, alter(self.b.inquire(CART), state="sealed", ledger="final_empty"))
                self.b.now = instant(at(4))
                receive(second, self.b.inquire(CART))
                self.assertEqual(self.job.review(B, CART, at=at(4), until=at(60))["reason"], "INTAKE_REOPENED")
                self.a.now = instant(at(5))
                self.a.add_cart("next", sku="flyer", price_minor=4000)
                self.job.choose(self.a, "next")
                self.assertEqual(self.job.send(self.a)[0]["reason"], "INTAKE_REOPENED")
                self.assertEqual(self.a.order_ids(), [])

    def test_ticket_stop_must_match_the_bound_dispatch_before_releasing_a_replacement(self):
        self.setup_job()
        self.stop()
        _, (_, rows, _) = self.job.send(self.b, queue=True)
        self.b.now = instant(at(3))
        proof = self.ticket_answer(rows, self.b.inquire(CART, stop=True))
        self.a.now = instant(at(4))
        self.a.add_cart("next", sku="flyer", price_minor=4000)
        self.job.choose(self.a, "next")
        for other in (alter(proof, ticket="other"), replace(proof, source=A),
                      alter(proof, checked=["api"]), replace(proof, received_at=at(6))):
            rows["disposition"] = other
            self.assertIsNone(self.job.send(self.a)[1])
        rows["disposition"] = proof
        _, (_, recent, _) = self.job.send(self.a)
        recent.update(self.a.readback("next", recent["dispatch"]))
        self.assertTrue(self.job.review(A, "next", at=at(8), until=at(60))["confirmed"])
        self.assertEqual(self.a.order_ids() + self.b.order_ids(), ["next"])

    def test_order_reader_checks_empty_answers_after_posting_by_intake(self):
        self.setup_job()
        self.stop()
        _, (change, rows, basis) = self.job.send(self.b)
        rows.update(self.b.readback(CART, rows["dispatch"]))
        self.b.now = instant(at(4))
        for route in ("api", "web"):
            answer = alter(self.b.inquire(CART, routes=(route,)), ledger="empty_at_read")
            rows["disposition"] = self.ticket_answer(rows, answer)
            result = review(change, rows, basis)
            self.assertEqual(result["confirmed"], route == "web")
            self.assertEqual(self.job.review(B, CART, at=at(4), until=at(60)), result)

    def test_an_identical_answer_during_admission_keeps_the_selection(self):
        self.setup_job()
        reply = self.a.inquire(CART, stop=True)
        self.job.receive(reply)
        admit = self.b.admit

        def repeat(*args):
            result = admit(*args)
            self.job.receive(reply)
            return result

        with patch.object(self.b, "admit", repeat):
            self.assertIsNotNone(self.job.send(self.b)[1])
        self.assertEqual(self.b.order_ids(), [CART])

    def test_later_cart_updates_leave_the_earlier_submission_readable(self):
        for supplier, cart in ((A, "next"), (B, "next"), (A, CART)):
            with self.subTest(replacement=supplier, cart=cart):
                self.setup_job(held=cart == CART)
                if cart != CART:
                    self.stop()
                _, (_, original, _) = self.job.send(self.b, queue=True)
                self.a.now = self.b.now = instant(at(3))
                final = self.b.inquire(CART, stop=True)
                self.assertTrue(self.job.receive(final))
                original.update(self.b.readback(CART, original["dispatch"]))
                original["disposition"] = self.ticket_answer(original, final)

                def read():
                    return self.job.review(B, CART, at=at(8), until=at(60))
                earlier = read()
                self.assertEqual(earlier["order"]["status"], "closed_without_order")

                shop = self.a if supplier == A else self.b
                shop.now = instant(at(4))
                if cart != CART:
                    shop.add_cart(cart, sku="flyer", price_minor=4000 if supplier == A else 3800)
                self.job.choose(shop, cart)
                _, (_, latest, _) = self.job.send(shop)
                latest.update(shop.readback(cart, latest["dispatch"]))
                self.assertTrue(self.job.receive(shop.inquire(cart)))
                self.assertTrue(self.job.review(supplier, cart, at=at(8), until=at(60))["confirmed"])
                self.assertEqual(self.a.order_ids() + self.b.order_ids(), [cart])
                self.assertEqual(read(), earlier)

                # Contradictory reports about the original attempt still matter.
                self.assertTrue(self.job.receive(alter(final, ledger="accepted", state="open")))
                self.assertFalse(self.job.review(supplier, cart, at=at(8), until=at(60))["confirmed"])
                self.assertEqual(read().get("reason"), "CONFLICTING_ACCEPTANCE")

    def test_a_single_final_reply_can_settle_an_unaccepted_submission(self):
        self.setup_job()
        self.stop()
        _, (_, rows, _) = self.job.send(self.b, queue=True)
        self.b.now = instant(at(3))
        rows.update(self.b.readback(CART, rows["dispatch"]))

        def read():
            return self.job.review(B, CART, at=at(8), until=at(60))

        for route in ("api", "web"):
            self.job.receive(self.b.inquire(CART, stop=True, routes=(route,)))
            self.assertEqual(read()["order"]["status"], "unresolved")
        self.job.receive(self.b.inquire(CART, report_ledger=False))
        self.assertEqual(read()["order"]["status"], "unresolved")
        final = self.b.inquire(CART)
        self.job.receive(final)
        result = read()
        self.assertFalse(result["confirmed"])
        self.assertEqual(result["order"]["status"], "closed_without_order")
        self.assertEqual(result["order"]["needs"], [])
        self.assertNotIn("disposition", rows)
        self.job.receive(alter(final, ledger="accepted", state="open"))
        self.assertEqual(read()["reason"], "CONFLICTING_ACCEPTANCE")

    def test_final_empty_conflicts_even_if_one_supplier_record_is_missing(self):
        for missing in ("posting", "reservation"):
            with self.subTest(missing=missing):
                self.setup_job()
                self.stop()
                _, (_, rows, _) = self.job.send(self.b)
                rows.update(self.b.readback(CART, rows["dispatch"]))
                del rows[missing]
                self.b.now = instant(at(3))
                self.job.receive(alter(self.b.inquire(CART), ledger="final_empty", state="sealed"))
                result = self.job.review(B, CART, at=at(8), until=at(60))
                self.assertEqual(result.get("reason"), "CONFLICTING_ACCEPTANCE")
                self.assertFalse(result["confirmed"])

    def test_a_route_specific_stop_is_checked_against_the_recorded_intake(self):
        self.setup_job()
        self.stop()
        _, (_, rows, _) = self.job.send(self.b)
        self.b.now = instant(at(4))
        rows.update(self.b.readback(CART, rows["dispatch"]))
        del rows["reservation"]
        for route in ("web", "api"):
            answer = self.b.inquire(CART, routes=(route,))
            self.job.receive(alter(answer, ledger="final_empty", state="sealed"))
            result = self.job.review(B, CART, at=at(8), until=at(60))
            self.assertFalse(result["confirmed"])
            if route == "web":
                self.assertEqual(result["order"]["status"], "posted_unconfirmed")
            else:
                self.assertEqual(result.get("reason"), "CONFLICTING_ACCEPTANCE")

    def test_stopping_a_later_application_preserves_the_earlier_order_review(self):
        for same_cart in (False, True):
            for delivered in (False, True):
                with self.subTest(reuse_hold=same_cart, delivered=delivered):
                    self.setup_job(held=same_cart)
                    if not same_cart:
                        self.stop()
                    self.job.send(self.b, queue=True)
                    self.a.now = self.b.now = instant(at(3))
                    self.job.receive(self.b.inquire(CART, stop=True))
                    original = self.job.review(B, CART, at=at(8), until=at(60))
                    self.assertEqual(original["order"]["status"], "closed_without_order")

                    cart = CART if same_cart else "next"
                    if not same_cart:
                        self.a.add_cart(cart, sku="flyer", price_minor=4000)
                    self.job.choose(self.a, cart)
                    admit = self.a.admit

                    def lose(*args):
                        if delivered:
                            admit(*args)
                        raise ConnectionError

                    with patch.object(self.a, "admit", lose):
                        self.assertEqual(self.job.send(self.a)[0]["reason"], "ADMISSION_UNKNOWN")
                    self.a.now = instant(at(5))
                    self.assertEqual(self.job.recover(self.a, stop=True), "recorded")
                    self.assertEqual(self.job.review(B, CART, at=at(8), until=at(60)), original)
                    self.assertEqual(self.a.order_ids() + self.b.order_ids(), [])

    def test_inbox_before_recovery_does_not_erase_a_closed_order(self):
        for same_cart in (False, True):
            with self.subTest(reuse_hold=same_cart):
                self.setup_job(held=same_cart)
                if not same_cart:
                    self.stop()
                self.job.send(self.b, queue=True)
                self.a.now = self.b.now = instant(at(3))
                self.job.receive(self.b.inquire(CART, stop=True))
                initial = self.job.review(B, CART, at=at(8), until=at(60))
                self.assertEqual(initial["order"]["status"], "closed_without_order")
                cart = CART if same_cart else "next"
                if not same_cart:
                    self.a.add_cart(cart, sku="flyer", price_minor=4000)
                self.job.choose(self.a, cart)
                admit = self.a.admit

                def lose(*args):
                    admit(*args)
                    raise ConnectionError

                with patch.object(self.a, "admit", lose):
                    self.assertEqual(self.job.send(self.a)[0]["reason"], "ADMISSION_UNKNOWN")
                update = self.a.inquire(cart)
                self.job.receive(update)
                self.assertEqual(self.job.review(B, CART, at=at(8), until=at(60)), initial)
                self.assertEqual(self.job.send(self.a)[0]["action"], "hold")
                if same_cart:
                    self.job.receive(alter(update, receipt_ref=b.reference(self.old.receipt), ledger="accepted"))
                    conflict = self.job.review(B, CART, at=at(8), until=at(60))
                    self.assertEqual(conflict["reason"], "CONFLICTING_ACCEPTANCE")

    def test_a_stop_cannot_clear_an_order_that_the_buyer_already_observed(self):
        for slot in ("reservation", "posting"):
            for arrival in ("before", "at_release", "after"):
                with self.subTest(slot=slot, arrival=arrival):
                    self.setup_job()
                    self.stop()
                    _, (_, rows, _) = self.job.send(self.b)
                    self.b.now = instant(at(4))
                    record = self.b.readback(CART, rows["dispatch"])[slot]
                    # One inconsistent printer answer. The original records are real fixture records.
                    self.job.receive(alter(self.b.inquire(CART), ledger="final_empty", state="sealed"))
                    self.a.now = instant(at(5))
                    self.a.add_cart("next", sku="flyer", price_minor=4000)
                    self.job.choose(self.a, "next")
                    if arrival == "before":
                        rows[slot] = record
                    admit = self.a.admit

                    def apply(*args):
                        outcome = admit(*args)
                        if arrival == "at_release":
                            rows[slot] = record
                        return outcome

                    with patch.object(self.a, "admit", apply):
                        gate, archive = self.job.send(self.a)
                    if arrival == "after":
                        self.assertIsNotNone(archive)
                        rows[slot] = record
                        latest = archive[1]
                        latest.update(self.a.readback("next", latest["dispatch"]))
                        result = self.job.review(A, "next", at=at(8), until=at(60))
                        self.assertFalse(result["confirmed"])
                        self.assertEqual(result["order"]["status"], "recovered")
                        self.assertEqual(result["reason"], "CONFLICTING_ACCEPTANCE")
                        self.assertEqual(self.a.order_ids(), ["next"])
                    else:
                        self.assertIsNone(archive)
                        self.assertEqual(gate["action"], "hold")
                        self.assertEqual(gate["reason"], "CONFLICTING_ACCEPTANCE")
                        self.assertEqual(self.a.order_ids(), [])
                        self.assertEqual(self.a.approval("next") is None, arrival == "before")
                    self.assertEqual(self.b.order_ids(), [CART])

    def test_offline_review_accepts_a_list_and_reports_the_actual_conflict(self):
        self.setup_job()
        self.stop()
        _, (change, rows, basis) = self.job.send(self.b)
        rows.update(self.b.readback(CART, rows["dispatch"]))
        matching = self.b.inquire(CART)
        conflicting = alter(self.a.inquire(CART), state="open", ledger="accepted")
        self.assertTrue(review(change, rows, basis, later=[matching])["confirmed"])
        for update in (matching, conflicting):
            self.assertEqual(review(change, rows, basis, later=[update]),
                             review(change, rows, basis, later=(update,)))
        self.assertEqual(review(change, rows, basis, later=[conflicting])["reason"], "CONFLICTING_ACCEPTANCE")

    def test_a_ticket_reply_does_not_resolve_a_pending_application(self):
        self.lose_admission()
        self.job.receive(self.b.inquire(CART))
        with patch.object(self.b, "lookup", side_effect=TimeoutError):
            self.assertEqual(self.job.recover(self.b), "admission_unknown")
        self.assertEqual(self.job.send(self.b)[0], {"action": "hold", "reason": "ADMISSION_UNKNOWN"})
        self.assertEqual(self.b.order_ids(), [])
        self.assertEqual(self.job.recover(self.b), "ready")
        self.assertIsNotNone(self.job.send(self.b)[1])
        self.assertEqual(self.b.order_ids(), [CART])

    def test_an_unmatched_later_ticket_keeps_the_recovered_order_visible(self):
        self.setup_job()
        self.stop()
        _, archive = self.job.send(self.b)
        _, rows, _ = archive
        rows.update(self.b.readback(CART, rows["dispatch"]))

        # The successor has the application reference but not its admission reply.
        self.a.now = instant(at(4))
        earlier(self.a, "next")
        pin = {"source": A, "cart": "next", "requested_at": at(4),
               "permit_ref": b.reference(self.a.approval("next")["approval"])}
        for replies in ([], [self.a.inquire("next")]):
            with self.subTest(ticket_report=bool(replies)):
                result = review_job(*archive, at=at(8), until=at(60), later=replies, extra=[(pin, None)])
                self.assertFalse(result["confirmed"])
                self.assertEqual(result["order"]["status"], "recovered")
                self.assertEqual(result["reason"], "OTHER_ATTEMPT_UNRESOLVED")
        self.assertEqual((self.a.order_ids(), self.b.order_ids()), ([], [CART]))

    def test_job_confirmation_accounts_for_a_new_attempt_even_before_a_reply(self):
        for accepted in (True, False):
            with self.subTest(accepted=accepted):
                self.setup_job()
                self.stop()
                _, (_, rows, _) = self.job.send(self.b)
                rows.update(self.b.readback(CART, rows["dispatch"]))
                self.a.now = instant(at(5))
                extra = earlier(self.a, "second")
                self.job.register(A, "second", extra, sent_at=at(5) if accepted else None)
                if accepted:
                    self.assertEqual(self.a.confirm("second", expected_receipt_ref=b.reference(extra.receipt))[0], 201)
                before = self.job.review(B, CART, at=at(8), until=at(60))
                self.assertFalse(before["confirmed"])
                self.assertEqual(before["order"]["status"], "recovered")
                self.job.receive(self.a.inquire("second", stop=True))
                after = self.job.review(B, CART, at=at(8), until=at(60))
                self.assertEqual(after["confirmed"], not accepted)
                self.assertEqual(after["order"]["status"], "recovered")
                self.assertEqual(self.a.order_ids(), ["second"] if accepted else [])
                self.assertEqual(self.b.order_ids(), [CART])

    def test_late_registration_is_not_a_new_submission_by_this_controller(self):
        self.setup_job()
        second = earlier(self.a, "second")
        self.stop()
        _, (_, rows, _) = self.job.send(self.b)
        rows.update(self.b.readback(CART, rows["dispatch"]))
        self.job.register(A, "second", second)
        self.a.confirm("second", expected_receipt_ref=b.reference(second.receipt))
        self.assertTrue(self.job.receive(self.a.inquire("second")))
        self.assertFalse(self.job.review(B, CART, at=at(8), until=at(60))["confirmed"])

    def test_journal_keeps_the_actual_intake_even_without_the_reservation(self):
        for source in (A, B):
            for route, other in (("web", "api"), ("api", "web")):
                with self.subTest(source=source, route=route):
                    self.setup_job(held=source == A)
                    shop = self.a if source == A else self.b
                    if source == A:
                        self.job.choose(shop, CART)
                    else:
                        self.stop()
                    _, (change, rows, basis) = self.job.send(shop, queue=True)
                    ref = b.reference(b.decode(rows["dispatch"])["admission"].encode())
                    self.assertEqual(shop.confirm(CART, route=route, expected_receipt_ref=ref)[0], 201)
                    rows.update(shop.readback(CART, rows["dispatch"]))
                    for key in ("reservation", "posting"):
                        self.assertEqual(b.decode(rows[key].raw)["route"], route)
                    self.assertEqual(review(change, rows, basis)["confirmed"], route == "api")
                    shop.reservations.pop(CART)
                    self.assertEqual(shop.confirm(CART, route=other, expected_receipt_ref=ref)[0], 200)
                    read = shop.readback(CART, rows["dispatch"])
                    self.assertNotIn("reservation", read)
                    self.assertEqual(b.decode(read["posting"].raw)["route"], route)
                    self.assertEqual(shop.order_ids(), [CART])

    def test_failed_archive_still_leaves_an_executable_ticket(self):
        self.setup_job()
        self.stop()
        with patch("run_supplier_change.retain_submission", side_effect=ConnectionError):
            with self.assertRaises(ConnectionError):
                self.job.send(self.b)
        self.a.add_cart("return", sku="flyer", price_minor=4000)
        self.job.choose(self.a, "return")
        self.assertEqual(self.job.send(self.a)[0]["prior"][operation(B, CART)], "executable_unsent")

    def test_a_definite_application_refusal_does_not_leave_a_pending_ticket(self):
        self.setup_job()
        self.stop()
        self.b.withdraw(CART)
        self.assertEqual(self.job.send(self.b)[0]["reason"], "BUYER_APPROVAL_WITHDRAWN")
        self.assertIsNone(self.b.approval(CART))
        self.a.add_cart("return", sku="flyer", price_minor=4000)
        self.job.choose(self.a, "return")
        self.assertEqual(self.job.send(self.a)[0]["action"], "try_checkout")

    def test_swapping_the_original_and_effective_inputs_of_a_hold(self):
        self.setup_job(held=True)
        _, (change, records, basis) = self.job.send(self.b)
        records.update(self.b.readback(CART, records["dispatch"]))
        for original, effective in ((self.old.effective, self.old.original),
                                    (self.old.original, self.old.original)):
            old = replace(self.old, original=original, effective=effective)
            view = replace(change, earlier=(old,))
            self.assertEqual(decide(view, at=at(3))["reason"], "UNBOUND_PRIOR")
            self.assertFalse(review(view, records, basis)["confirmed"])

    def test_newly_visible_conflict_at_release_retains_the_unsent_admission(self):
        self.setup_job()
        refusal = self.a.inquire(CART, stop=True)
        self.job.receive(refusal)
        self.job.receive(replace(alter(refusal, state="open", ledger="accepted"), received_at=at(3)))
        self.assertEqual(decide(self.job.snapshot(), at=at(2))["action"], "try_checkout")
        admit = self.b.admit

        def advance(*args):
            result = admit(*args)
            self.b.now = instant(at(3))
            return result

        with patch.object(self.b, "admit", advance), patch.object(self.b, "confirm") as send:
            gate, archive = self.job.send(self.b)
        self.assertEqual(gate["reason"], "CONFLICTING_ACCEPTANCE")
        send.assert_not_called()
        self.assertIsNone(archive)
        self.assertEqual(self.b.order_ids(), [])
        self.assertIsNotNone(self.b.approval(CART))
        self.a.add_cart("back", sku="flyer")
        self.job.choose(self.a, "back")
        last = b.decode(self.job.snapshot().selection)["attempts"][-1]
        self.assertEqual(last["receipt_ref"], b.reference(self.b.approval(CART)["receipt"]))
        self.assertIsNone(last["sent_at"])

    def test_review_includes_subsequent_replies_without_changing_the_release_copy(self):
        self.setup_job()
        refusal = self.a.inquire(CART, stop=True)
        self.job.receive(refusal)
        _, (change, rows, _) = self.job.send(self.b)
        rows.update(self.b.readback(CART, rows["dispatch"]))
        self.job.receive(replace(alter(refusal, state="open", ledger="accepted"), received_at=at(4)))
        self.assertTrue(self.job.review(B, CART, at=at(3), until=at(60))["confirmed"])
        late = self.job.review(B, CART, at=at(4), until=at(60))
        self.assertFalse(late["confirmed"])
        self.assertEqual(late["reason"], "CONFLICTING_ACCEPTANCE")
        self.assertEqual(change.replies, (refusal,))

    def test_separate_stop_and_search_do_not_establish_finality(self):
        self.setup_job(sent=True)
        self.job.receive(self.a.inquire(CART))
        self.a.now = self.b.now = instant(at(3))
        self.stop(report_ledger=False)
        gate, archive = self.job.send(self.b)
        self.assertIsNone(archive)
        self.assertEqual(gate["prior"], {operation(A, CART): "sent_unknown"})
        self.assertEqual(self.late(), 403)
        self.job.receive(self.a.inquire(CART))
        self.assertEqual(self.job.send(self.b)[0]["action"], "try_checkout")
        self.assertEqual((self.a.order_ids(), self.b.order_ids()), ([], [CART]))

    def test_web_can_still_accept_after_api_only_stop(self):
        self.setup_job(sent=True)
        self.stop(routes=("api",))
        self.assertEqual(self.job.send(self.b)[0]["action"], "check_prior")
        self.assertEqual((self.late(), self.late("web")), (403, 201))
        self.stop()
        self.assertEqual(self.job.send(self.b)[0]["action"], "review_or_cancel")

    def test_partially_observed_refusals_do_not_combine(self):
        self.setup_job()
        self.stop(routes=("api",))
        self.stop(routes=("web",))
        self.assertEqual(self.job.send(self.b)[0]["action"], "check_prior")
        self.assertEqual((self.late(), self.late("web")), (403, 403))
        self.job.receive(self.a.inquire(CART))
        self.assertIsNotNone(self.job.send(self.b)[1])

    def test_store_commit_survives_lost_call_and_missing_reservation(self):
        self.setup_job(sent=True)
        original = Store.confirm

        def lose(shop, *args, **kwargs):
            self.assertEqual(original(shop, *args, **kwargs)[0], 201)
            raise ConnectionError

        with patch.object(Store, "confirm", lose), self.assertRaises(ConnectionError):
            self.late()
        self.assertNotIn(CART, self.a.reservations)
        self.assertEqual(self.job.send(self.b)[0]["action"], "check_prior")
        self.stop()
        self.assertEqual(self.job.send(self.b)[0]["action"], "review_or_cancel")
        self.assertEqual((self.a.order_ids(), self.b.order_ids()), ([CART], []))

    def test_old_attempt_issued_after_approval_is_included_at_send(self):
        self.setup_job()
        self.stop()
        self.assertEqual(decide(self.job.snapshot(), at=at(2))["action"], "try_checkout")
        self.a.now = self.b.now = instant(at(3))
        again = earlier(self.a, "second")
        self.job.register(A, "second", again)
        self.assertEqual(self.job.send(self.b)[0]["action"], "check_prior")
        self.assertIsNone(self.b.approval(CART))
        self.job.receive(self.a.inquire("second", stop=True))
        gate, (change, records, basis) = self.job.send(self.b)
        self.assertEqual(list(gate["prior"].values()), ["closed", "closed"])
        self.assertEqual(self.a.confirm("second", expected_receipt_ref=b.reference(again.receipt))[0], 403)
        records.update(self.b.readback(CART, records["dispatch"]))
        self.assertTrue(review(change, records, basis)["confirmed"])
        self.assertFalse(review(replace(change, earlier=change.earlier[:1]), records, basis)["confirmed"])

    def test_return_to_a_and_an_unrelated_order(self):
        self.setup_job()
        other = earlier(self.a, "unrelated")
        self.assertFalse(self.job.receive(self.a.inquire("unrelated")))
        self.stop()
        _, (_, sent, _) = self.job.send(self.b, queue=True)
        second = b.reference(b.decode(sent["dispatch"])["admission"].encode())
        self.a.now = self.b.now = instant(at(4))
        self.a.add_cart("return", sku="flyer", price_minor=4000)
        self.job.choose(self.a, "return")
        self.assertEqual(self.job.send(self.a)[0]["action"], "check_prior")
        self.job.receive(self.b.inquire(CART, stop=True))
        _, (change, records, basis) = self.job.send(self.a)
        self.assertEqual((self.late(), self.b.confirm(CART, expected_receipt_ref=second)[0]), (403, 403))
        self.assertEqual(self.a.confirm("unrelated", expected_receipt_ref=b.reference(other.receipt))[0], 201)
        self.assertEqual((self.a.order_ids(), self.b.order_ids()), (["return", "unrelated"], []))
        records.update(self.a.readback("return", records["dispatch"]))
        result = review(change, records, basis)
        self.assertTrue(result["confirmed"])
        self.assertEqual(result["order"]["recovered"]["order_id"], "return")
        self.assertEqual(set(result["prior"]), {operation(A, CART), operation(B, CART)})

    def test_checkout_exception_keeps_the_original_buyer_copy(self):
        self.setup_job()
        self.stop()
        original = self.b.confirm

        def lost(*args, **kwargs):
            self.assertEqual(original(*args, **kwargs)[0], 201)
            raise ConnectionError

        with patch.object(self.b, "confirm", lost), self.assertRaises(ConnectionError):
            self.job.send(self.b)
        change, records, basis = self.job.submissions[operation(B, CART)]
        self.assertFalse(review(change, records, basis)["confirmed"])
        with self.assertRaisesRegex(b.Invalid, "NEW_SELECTION_REQUIRED"):
            self.job.send(self.b)
        records.update(self.b.readback(CART, records["dispatch"]))
        self.assertTrue(review(change, records, basis)["confirmed"])
        self.assertEqual(self.b.order_ids(), [CART])

    def test_shared_spending_limit_alone_cannot_select_the_printer(self):
        # Control policy only. Release both independent approvals and pay in arrival order.
        for limit, expected in ((4000, ([CART], [])), (7800, ([CART], [CART]))):
            self.setup_job()
            change = self.job.snapshot()
            permit = b.decode(change.selection)["permit_ref"]
            other = self.b.admit(CART, change.permit, permit)
            remaining = limit
            for shop, admission in ((self.a, self.old), (self.b, other)):
                price = int(b.decode(admission.offer)["terms"]["amount"]["value"])
                if price <= remaining:
                    self.assertEqual(shop.confirm(CART, expected_receipt_ref=b.reference(admission.receipt))[0], 201)
                    remaining -= price
            self.assertEqual((self.a.order_ids(), self.b.order_ids()), expected)

    def test_concurrent_arrival_or_final_refusal(self):
        self.setup_job(sent=True)
        with ThreadPoolExecutor(max_workers=2) as pool:
            arriving = pool.submit(self.late)
            self.stop()
            status = arriving.result()
        gate, _ = self.job.send(self.b)
        self.assertIn((status, gate["action"], self.a.order_ids(), self.b.order_ids()),
                      [(201, "review_or_cancel", [CART], []), (403, "try_checkout", [], [CART])])

    def test_actual_admission_time_and_buyer_cutoffs(self):
        for until, cutoff in ((at(4), 4), (at(40), 35)):
            for offset in (-0.000001, 0, 0.000001):
                with self.subTest(until=until, offset=offset):
                    self.setup_job(until=until)
                    self.stop()
                    when = at(cutoff + offset)

                    def delayed(*args, **kwargs):
                        self.b.now = instant(when)
                        return submit(*args, **kwargs)

                    with patch("run_reauthorization.submit", delayed):
                        gate, archive = self.job.send(self.b)
                    if offset < 0:
                        change, records, basis = archive
                        sent = b.decode(records["dispatch"])
                        self.assertEqual((sent["sent_at"], b.decode(sent["admission"].encode())["issued_at"]),
                                         (when, when))
                        self.assertEqual(self.b.order_ids(), [CART])
                        records.update(self.b.readback(CART, records["dispatch"]))
                        self.assertTrue(review(change, records, basis)["confirmed"])
                    else:
                        self.assertEqual(gate["reason"], "BUYER_APPROVAL_INACTIVE")
                        self.assertIsNone(archive)
                        self.assertIsNone(self.b.approval(CART))
                        self.assertEqual(self.b.order_ids(), [])

    def test_clock_advances_after_admission_before_release(self):
        for when in (at(3), at(4)):
            self.setup_job(until=at(4))
            self.stop()
            admit = self.b.admit

            def advance(*args):
                result = admit(*args)
                self.b.now = instant(when)
                return result

            with patch.object(self.b, "admit", advance):
                gate, archive = self.job.send(self.b)
            self.assertIsNotNone(self.b.approval(CART))
            if when == at(3):
                change, records, basis = archive
                self.assertEqual(b.decode(records["dispatch"])["sent_at"], at(3))
                self.assertEqual(self.b.order_ids(), [CART])
            else:
                self.assertEqual(gate["reason"], "BUYER_APPROVAL_INACTIVE")
                self.assertEqual(self.b.order_ids(), [])

    def test_another_supplier_or_changed_terms_cannot_use_selected_permit(self):
        self.setup_job()
        self.stop()
        self.assertEqual(self.job.send(self.a)[0]["reason"], "OTHER_PRINTER")
        self.assertEqual(self.job.send(self.b, queue=True)[0]["action"], "try_checkout")
        self.assertNotEqual(self.a.verifier.verifier_id, self.b.verifier.verifier_id)
        self.assertEqual(self.b.confirm(CART, expected_receipt_ref=b.reference(self.old.receipt))[0], 409)
        self.assertEqual(self.b.order_ids(), [])
        for sku, amount in (("cards", 3800), ("flyer", 3900), ("flyer", 3800)):
            self.setup_job()
            self.stop()
            self.b.revise(CART, sku=sku, yen=amount)
            self.assertEqual(self.b.offer(CART)["terms"]["delivery_at"], LATE)
            self.assertEqual(self.job.send(self.b)[0]["reason"], "OFFER_CHANGED")
            self.assertIsNone(self.b.approval(CART))

    def test_withdrawal_and_delay_after_release(self):
        self.setup_job()
        self.stop()
        self.b.withdraw(CART)
        self.assertEqual(self.job.send(self.b)[0]["reason"], "BUYER_APPROVAL_WITHDRAWN")
        for fault in ("withdraw", "change", "expiry"):
            self.setup_job()
            self.stop()
            _, (change, records, basis) = self.job.send(self.b, queue=True)
            self.b.now = instant(at(25 if fault == "expiry" else 3))
            if fault == "withdraw":
                self.b.withdraw(CART)
            if fault == "change":
                self.b.revise(CART, sku="flyer", yen=3800)
            self.assertIn(self.b.confirm(CART, expected_receipt_ref=b.reference(self.b.approval(CART)["receipt"]))[0],
                          (403, 409))
            self.assertEqual(self.b.order_ids(), [])
            records.update(self.b.readback(CART, records["dispatch"]))
            self.assertFalse(review(change, records, basis)["confirmed"])

    def test_change_inside_dispatch_after_the_final_caller_check(self):
        commit = Printer._commit_order

        def late_commit(shop, *args):
            shop.now = instant(at(25))
            commit(shop, *args)

        # The dispatch callback is captured when the printer starts.
        with patch.object(Printer, "_commit_order", late_commit):
            self.setup_job()
            self.stop()
            _, (change, records, basis) = self.job.send(self.b)
        self.assertEqual(self.b.order_ids(), [])
        records.update(self.b.readback(CART, records["dispatch"]))
        self.assertFalse(review(change, records, basis)["confirmed"])


class BuyerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archive, cls.result = capture()

    def setUp(self):
        self.change, self.records, self.basis = self.archive

    def test_only_the_selected_order_was_recovered(self):
        self.assertEqual(self.result["controls"], {"late_a": 403, "orders": {"A": [], "B": [CART]}})
        self.assertEqual(self.result["comparison"]["prepare_by"], EARLY)
        answer = review(*self.archive)
        self.assertTrue(answer["confirmed"])
        self.assertEqual(answer["order"]["reauthorization"], "independent_admission")
        self.assertEqual(answer["order"]["submitted_terms"], {
            "order_id": CART, "sku": "flyer", "delivery_at": EARLY,
            "amount": {"currency": "JPY", "value": "3800"}})

    def test_final_answer_must_cover_the_buyers_attempt_and_both_routes(self):
        empty, final = self.change.replies
        for wrong in (replace(final, source=B), alter(final, principal="other"),
                      alter(final, receipt_ref=b.reference(self.change.permit)),
                      alter(final, checked=["web"]), alter(final, checked=["api", "api"]),
                      alter(final, operation_id=operation(A, "other")), alter(final, observed_at=at(4)),
                      alter(final, ledger="empty_at_read"), replace(final, received_at=at(4))):
            view = replace(self.change, replies=(empty, wrong))
            self.assertNotEqual(decide(view, at=at(3))["action"], "try_checkout")
            self.assertFalse(review(view, self.records, self.basis)["confirmed"])

    def test_conflicts_survive_message_reordering_and_late_delivery(self):
        _, final = self.change.replies
        for other in (alter(final, ledger="accepted", state="open"),
                      replace(alter(final, state="open", observed_at=at(4), ledger="empty_at_read"),
                              received_at=at(4))):
            for pair in ((other, final), (final, other)):
                self.assertEqual(decide(replace(self.change, replies=pair), at=at(5))["action"], "hold")
            self.assertFalse(review(*self.archive, later=(other,))["confirmed"])

    def test_missing_or_replaced_buyer_records(self):
        self.assertFalse(review(self.change, self.records, None)["confirmed"])
        for view in (replace(self.change, permit=None), replace(self.change, display=None),
                     replace(self.change, earlier=()), replace(self.change, replies=()),
                     replace(self.change, permit=self.change.permit + b" "),
                     replace(self.change, display=replace(self.change.display, received_at=at(9)))):
            self.assertNotEqual(decide(view, at=at(3))["action"], "try_checkout")
            self.assertFalse(review(view, self.records, self.basis)["confirmed"])
        for key in self.records:
            rows = dict(self.records)
            del rows[key]
            self.assertFalse(review(self.change, rows, self.basis)["confirmed"], key)
        for key in ("reservation", "posting"):
            rows = {**self.records, key: replace(self.records[key], source=A)}
            self.assertFalse(review(self.change, rows, self.basis)["confirmed"])

    def test_history_is_needed_at_admission_and_acceptance(self):
        for updates, expected in (({"observed_at": at(2)}, "history_unconfirmed"),
                                  ({"withdrawn_at": at(3)}, "withdrawn"),
                                  ({"withdrawn_at": at(3.000001)}, "independent_admission")):
            rows = {**self.records, "history": alter(self.records["history"], **updates)}
            result = review(self.change, rows, self.basis)
            self.assertEqual(result["order"]["reauthorization"], expected)
            self.assertEqual(result["confirmed"], expected == "independent_admission")

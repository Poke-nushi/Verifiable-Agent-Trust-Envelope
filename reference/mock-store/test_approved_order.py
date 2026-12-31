"""Exercise the selected purchase from a held request through a lost checkout reply."""

from dataclasses import replace
from datetime import timedelta
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_approved_order import ApprovedStore, JOB, NOW, PRINCIPAL, SUPPLIER, at, b, capture, delivery_note, prepare, run
from order_handoff import Observation, instant
from run_handoff import EARLY, LATE, retain_submission
from run_lookup_handoff import assess, buyer
from run_reauthorization import request_id, submit


def key(admission):
    return b.decode(admission.request)["request_id"]


def change(observation, **updates):
    return replace(observation, raw=b.encode({**b.decode(observation.raw), **updates}))


class CheckoutTests(unittest.TestCase):
    def setup_order(self, *, store=ApprovedStore, independent=False, **limits):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.shop = store(Path(work.name) / "shop")
        self.held, self.display = prepare(self.shop)
        self.shop.now = NOW + timedelta(seconds=2)
        ref = None if independent else b.reference(self.held.receipt)
        self.permit = self.shop.select(self.display, held_ref=ref, **limits)
        self.shop.now += timedelta(seconds=1)

    def admit(self, *, independent=False):
        self.later = self.shop.admit_selected(self.permit, held=None if independent else self.held)
        self.ref = b.reference(self.later.receipt)

    def order(self):
        return self.shop.confirm(JOB, expected_receipt_ref=self.ref)

    def test_one_admission_from_buyer_permit_to_checkpoint_and_post_receipt(self):
        self.setup_order()
        shop = self.shop
        before, narrowed = map(b.decode, (self.held.original, self.held.effective))
        self.assertEqual(before["constraints"]["max_amount"]["value"], "6000")
        self.assertEqual(narrowed["constraints"]["max_amount"]["value"], "5000")
        self.assertEqual(before["payload"], narrowed["payload"])
        self.assertEqual(narrowed["payload"]["amount"]["value"], "3300")
        self.assertTrue(b.decode(self.held.receipt)["attenuation"]["require_new_permit"])
        self.assertIsNone(shop.approval(JOB))
        self.admit()
        row = shop.approval(JOB)
        self.assertEqual((row["approval"], row["selected_request"], row["original"], row["effective"],
                          row["receipt"]), (self.permit, self.later.request, self.later.original,
                                            self.later.effective, self.later.receipt))
        self.assertEqual(b.decode(self.permit)["display_ref"], b.reference(self.display.raw))
        self.assertEqual(b.decode(self.permit)["offer_ref"], b.reference(self.later.offer))
        self.assertEqual(shop.order_ids(), [])
        self.assertEqual(shop.confirm(JOB)[0], 409)
        self.assertEqual(shop.confirm(JOB, expected_receipt_ref=b.reference(self.held.receipt))[0], 409)
        self.assertEqual(shop.verifier.dispatch_status(key(self.later)).state, "ready")
        self.assertEqual(self.order()[0], 201)
        self.assertEqual(self.order()[0], 200)
        self.assertEqual(shop.order_ids(), [JOB])
        order = shop.order(JOB)
        self.assertEqual((order["sku"], order["amount"], order["revision"]),
                         ("pen-set", {"currency": "JPY", "value": "4000"}, "2"))
        self.assertNotIn("delivery_at", order)
        self.assertEqual(b.decode(shop.verifier.dispatch_status(key(self.later)).checkpoint)["receipt_ref"], self.ref)
        self.assertEqual(shop.reservation["receipt_ref"], self.ref)
        post = shop.post_receipt(JOB)
        self.assertEqual(post["admission"]["uri"], self.ref["uri"])
        self.assertEqual(shop.audit(JOB, post)["receipt_linkage"], "success")
        with self.assertRaisesRegex(b.Invalid, "DISPATCH_NOT_EXECUTABLE"):
            shop.verifier.restore_admission(key(self.held))

    def test_wrong_or_incomplete_display_cannot_be_approved(self):
        with TemporaryDirectory() as tmp:
            shop = ApprovedStore(Path(tmp) / "shop")
            held, display = prepare(shop)
            shop.now += timedelta(seconds=1)
            for updates in ({"delivery_at": LATE}, {"sku": "ink"}, {"amount": {"currency": "JPY", "value": "3999"}}, {}):
                offer = shop.offer(JOB)
                if updates:
                    offer["terms"].update(updates)
                else:
                    del offer["terms"]["delivery_at"]
                with self.assertRaisesRegex(b.Invalid, "OTHER_DISPLAY"):
                    shop.select(change(display, offer=offer), held_ref=b.reference(held.receipt))
            with self.assertRaisesRegex(b.Invalid, "DISPLAY_AFTER_APPROVAL"):
                shop.select(change(display, observed_at=at(3)), held_ref=b.reference(held.receipt))
            self.assertIsNone(shop.permit)
            self.assertEqual(shop.order_ids(), [])

    def test_permit_selection_and_real_hold_are_required_before_checkout(self):
        self.setup_order()
        with self.assertRaisesRegex(b.Invalid, "UNSELECTED_PERMIT"):
            self.shop.admit_selected(self.permit + b" ", held=self.held)
        with self.assertRaisesRegex(b.Invalid, "OTHER_HOLD"):
            self.shop.admit_selected(self.permit)
        self.shop.revise(JOB, sku="pen-set", yen=4000)
        with self.assertRaisesRegex(b.Invalid, "OFFER_CHANGED"):
            self.admit()
        self.assertIsNone(self.shop.approval(JOB))
        self.assertEqual(self.shop.order_ids(), [])

    def test_no_checkout_slot_on_fresh_denial(self):
        self.setup_order()
        self.shop.verifier.policy = {**self.shop.purchase_policy, "allowed_actions": ["other"]}
        with self.assertRaisesRegex(b.Invalid, "STORE_NOT_ADMITTED"):
            self.admit()
        self.assertIsNone(self.shop.approval(JOB))
        self.assertNotIn(JOB, self.shop.proofs)
        self.assertEqual(self.shop.order_ids(), [])

    def test_another_store_can_have_the_same_job_and_request_id(self):
        with TemporaryDirectory() as tmp:
            here = ApprovedStore(Path(tmp) / "here")
            there = ApprovedStore(Path(tmp) / "there")
            there.now += timedelta(seconds=1)
            local, display = prepare(here)
            other, _ = prepare(there)
            self.assertEqual(key(local), key(other))
            self.assertNotEqual(local.receipt, other.receipt)
            here.now = instant(at(3))
            permit = here.select(display, held_ref=b.reference(other.receipt))
            with self.assertRaisesRegex(b.Invalid, "OTHER_HOLD"):
                here.admit_selected(permit, held=other)
            self.assertIsNone(here.approval(JOB))
            self.assertEqual(here.order_ids(), [])

    def test_unsupported_buyer_ceiling_stops_before_admission(self):
        self.setup_order()
        # A different permit source can express a lower ceiling than select() offers here.
        decision = b.decode(self.permit)
        decision["operation"]["constraints"]["max_amount"]["value"] = "4500"
        other = b.encode(decision)
        with patch.object(self.shop, "permit", other), self.assertRaisesRegex(b.Invalid, "UNSUPPORTED_BUYER_CAP"):
            self.shop.admit_selected(other, held=self.held)
        with self.assertRaisesRegex(b.Invalid, "STATE_ADMISSION_NOT_FOUND"):
            self.shop.verifier.dispatch_status(request_id(self.shop.offer(JOB), decision))
        self.assertIsNone(self.shop.approval(JOB))
        self.assertEqual(self.shop.order_ids(), [])

    def test_same_price_substitution_after_admission(self):
        self.setup_order()
        self.admit()
        # Keep even the revision fixed, so each change tests one term in isolation.
        offer = self.shop.offer(JOB)
        for field, value in (("sku", "ink"), ("delivery_at", LATE)):
            other = {**offer, "terms": {**offer["terms"], field: value}}
            with self.subTest(field=field), patch.object(self.shop, "offer", return_value=other):
                self.assertEqual(self.order()[0], 409)
                self.assertEqual(self.shop.order_ids(), [])
        self.assertEqual(self.order()[0], 201)

    def test_delivery_changes_during_checkout(self):
        class Rescheduled(ApprovedStore):
            def _commit_order(self, effective, checkpoint):
                self.revise(JOB, sku="pen-set", yen=4000)
                super()._commit_order(effective, checkpoint)

        self.setup_order(store=Rescheduled)
        self.admit()
        self.assertEqual(self.order()[0], 202)
        self.assertEqual(self.shop.offer(JOB)["terms"]["delivery_at"], LATE)
        self.assertEqual(self.shop.verifier.dispatch_status(key(self.later)).state, "outcome_unknown")
        self.assertEqual(self.order()[0], 202)
        self.assertEqual(self.shop.order_ids(), [])

    def test_withdrawal_before_admission_and_at_submission(self):
        self.setup_order()
        self.shop.withdraw()
        with self.assertRaisesRegex(b.Invalid, "BUYER_APPROVAL_WITHDRAWN"):
            self.admit()
        self.assertIsNone(self.shop.approval(JOB))
        self.setup_order()
        self.admit()
        self.shop.now += timedelta(seconds=1)
        self.shop.withdraw()
        self.assertEqual(self.order()[1]["reason"], "BUYER_APPROVAL_WITHDRAWN")
        self.assertEqual(self.shop.order_ids(), [])
        self.assertEqual(self.shop.verifier.dispatch_status(key(self.later)).state, "ready")

    def test_actor_authority_is_checked_again_even_with_selected_permit(self):
        self.setup_order()
        self.admit()
        with self.shop.boundary.update():
            self.shop.authority.actor_grants.pop()
        self.assertEqual(self.order()[1]["reason"], "CALLER_AUTHORIZATION_FAILED")
        self.assertEqual(self.shop.order_ids(), [])

    def test_buyer_cutoffs_and_receipt_endpoints(self):
        for limits, last, included in (({}, 8, False), ({"authority_until": at(6)}, 6, False),
                                       ({"until": at(60), "authority_until": at(60)}, 48, True)):
            for offset in (-1, 0, 1):
                with self.subTest(last=last, microseconds=offset):
                    self.setup_order(**limits)
                    self.admit()
                    shop = self.shop
                    end = instant(at(last))
                    if included:
                        self.assertEqual(instant(b.decode(self.later.receipt)["expires_at"]), end)
                    shop.now = end + timedelta(microseconds=offset)
                    valid = offset < 0 or (included and offset == 0)
                    rejected = 503 if included else 403
                    self.assertEqual(self.order()[0], 201 if valid else rejected)
                    self.assertEqual(shop.order_ids(), [JOB] if valid else [])

    def test_hold_deadline_limits_readmission_only(self):
        for offset in (-1, 0, 1):
            with self.subTest(microseconds=offset):
                self.setup_order(until=at(20))
                end = instant(b.decode(self.held.receipt)["expires_at"])
                self.shop.now = end + timedelta(microseconds=offset)
                if offset > 0:
                    with self.assertRaisesRegex(b.Invalid, "HOLD_EXPIRED"):
                        self.admit()
                    self.assertIsNone(self.shop.approval(JOB))
                    self.assertEqual(self.shop.order_ids(), [])
                else:
                    self.admit()
                    self.shop.now = end + timedelta(seconds=1)
                    self.assertEqual(self.order()[0], 201)

    def test_check_both_buyer_cutoffs_at_the_instant_used_for_readmission(self):
        for field in ("until", "authority_until"):
            for offset in (-1, 0, 1):
                with self.subTest(field=field, microseconds=offset):
                    self.setup_order(**{field: at(4)})
                    shop = self.shop
                    request = request_id(shop.offer(JOB), b.decode(self.permit))
                    when = instant(at(4)) + timedelta(microseconds=offset)

                    def delayed(*args, **kwargs):
                        shop.now = when
                        return submit(*args, **kwargs)

                    with patch("run_reauthorization.submit", delayed):
                        if offset < 0:
                            self.admit()
                            self.assertEqual(b.decode(self.later.receipt)["issued_at"], b.core.iso(when))
                            self.assertEqual(self.order()[0], 201)
                        else:
                            with self.assertRaisesRegex(b.Invalid, "BUYER_APPROVAL_INACTIVE"):
                                self.admit()
                            with self.assertRaisesRegex(b.Invalid, "STATE_ADMISSION_NOT_FOUND"):
                                shop.verifier.dispatch_status(request)
                            self.assertIsNone(shop.approval(JOB))
                            self.assertNotIn(JOB, shop.proofs)
                            self.assertEqual(shop.order_ids(), [])

    def test_buyer_and_receipt_cutoffs_inside_callback(self):
        class Late(ApprovedStore):
            def _commit_order(self, effective, checkpoint):
                self.now = self.record_at
                super()._commit_order(effective, checkpoint)

        for seconds, offset, allowed in ((8, 0, False), (48, 0, True), (48, 1, False)):
            with self.subTest(seconds=seconds, microseconds=offset):
                self.setup_order(store=Late, until=at(8 if seconds == 8 else 60), authority_until=at(60))
                self.admit()
                self.shop.record_at = instant(at(seconds)) + timedelta(microseconds=offset)
                self.assertEqual(self.order()[0], 201 if allowed else 202)
                self.assertEqual(self.shop.order_ids(), [JOB] if allowed else [])

    def purchase_records(self, independent, *, merchant_cap=None):
        self.setup_order(independent=independent)
        if merchant_cap:
            self.shop.verifier.policy = {**self.shop.purchase_policy, "max_amount": merchant_cap}
        self.admit(independent=independent)
        shop = self.shop
        shop.now = instant(at(4))
        rows = retain_submission(shop, selected_at=shop.now, sent_at=at(4), authority_from=shop.authority_from,
                                 authority_until=shop.authority_until, permit_ref=b.reference(self.permit))
        rows["display"] = self.display
        rows["permit"] = self.permit
        if not independent:
            rows["held"] = self.held
        self.order()
        rows["posting"] = shop.posting(JOB, observed_at=at(5), received_at=at(6))
        rows["reservation"] = Observation(SUPPLIER, at(6), b.encode({**shop.reservation, "observed_at": at(5)}))
        rows["history"] = Observation(PRINCIPAL, at(6), b.encode({
            "observed_at": at(5), "checked_from": shop.authority_from,
            "dispatch_ref": b.reference(rows["dispatch"]), "withdrawn_at": None}))
        return rows

    def test_lower_merchant_ceiling_keeps_the_same_offer_and_order(self):
        cap = {"currency": "JPY", "value": "4500"}
        rows = self.purchase_records(False, merchant_cap=cap)
        original, effective = map(b.decode, (self.later.original, self.later.effective))
        self.assertEqual(original["constraints"]["max_amount"]["value"], "5000")
        self.assertEqual(effective["constraints"]["max_amount"], cap)
        self.assertEqual(original["payload"], effective["payload"])
        self.assertEqual(self.shop.order_ids(), [JOB])
        desk = buyer(rows)
        view = desk.snapshot(desk.assign(until=at(60), inquire=True, covers_prior=True))
        self.assertEqual(view["order"]["status"], "recovered")
        self.assertEqual(view["order"]["submitted_terms"], b.decode(self.display.raw)["offer"]["terms"])

    def test_permission_at_admission_is_separate_from_permission_at_acceptance(self):
        for independent in (True, False):
            rows = self.purchase_records(independent)
            desk = buyer(rows)
            worker = desk.assign(until=at(60), inquire=True, covers_prior=True)
            history = rows.pop("history")
            valid = "independent_admission" if independent else "hold_resolved_with_revision"
            unknown = "history_unconfirmed"
            for changes, at_admission, outcome in (
                (None, unknown, "posted_unconfirmed"),
                ({"observed_at": at(2.999999)}, unknown, "posted_unconfirmed"),
                ({"checked_from": at(0)}, unknown, "posted_unconfirmed"),
                ({"observed_at": at(3)}, valid, "posted_unconfirmed"),
                ({"withdrawn_at": at(2.999999)}, "withdrawn", "withdrawn"),
                ({"withdrawn_at": at(3), "checked_from": at(1)}, "withdrawn", "withdrawn"),
                ({"withdrawn_at": at(3.000001)}, valid, "withdrawn"),
                ({"withdrawn_at": at(4.000001)}, valid, "recovered"),
                ({}, valid, "recovered"),
            ):
                with self.subTest(independent=independent, changes=changes):
                    if changes is not None:
                        rows["history"] = change(history, **changes)
                    view = desk.snapshot(worker)
                    order = view["order"]
                    self.assertEqual(order["admitted_at"], at(3))
                    self.assertEqual(order["approval_scope"], "independent" if independent else "linked_hold")
                    self.assertEqual(order["reauthorization"], at_admission)
                    self.assertEqual(order["status"], outcome)
                    self.assertEqual("held" in view["evidence"], not independent)

    def test_delegation_must_still_cover_admission(self):
        for independent in (True, False):
            rows = self.purchase_records(independent)
            original = b.decode(rows["dispatch"])
            for cutoff in (at(2.999999), at(3), at(3.000001)):
                with self.subTest(independent=independent, cutoff=cutoff):
                    rows["dispatch"] = b.encode({**original, "authority_until": cutoff})
                    ref = b.reference(rows["dispatch"])
                    rows["selection"] = b.encode({**b.decode(rows["selection"]), "dispatch_ref": ref})
                    rows["history"] = change(rows["history"], dispatch_ref=ref)
                    desk = buyer(rows)
                    worker = desk.assign(until=at(60), inquire=True, covers_prior=True)
                    order = desk.snapshot(worker)["order"]
                    valid = "independent_admission" if independent else "hold_resolved_with_revision"
                    expected = valid if instant(cutoff) > instant(at(3)) else "outside_authority"
                    self.assertEqual(order["reauthorization"], expected)
                    self.assertEqual(order["status"], "outside_authority")


class RecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archive, reservation, _ = capture()
        cls.copy = Observation(SUPPLIER, at(7), b.encode({**reservation, "observed_at": at(7)}))

    def setUp(self):
        self.rows = dict(self.archive)
        self.desk = buyer(self.rows)
        self.worker = self.desk.assign(until=at(60), compare=True, inquire=True, covers_prior=True, max_yen=30)

    def view(self):
        view = self.desk.snapshot(self.worker)
        self.assertFalse(view["new_order"])
        return view

    def test_original_order_recovered_once_without_the_checkout_reply(self):
        result = run()
        self.assertEqual(result["store_order_ids"], [JOB])
        self.assertEqual((result["lookup_sends"], result["spent_yen"]), (1, 30))
        self.assertEqual(result["before"]["reauthorization"], "hold_resolved_with_revision")
        self.assertEqual(result["before"]["status"], "posted_unconfirmed")
        self.assertEqual(result["before"]["needs"], ["reservation"])
        self.assertEqual(result["delivery_note"]["alternative_delivery"], LATE)
        self.assertEqual(result["after"]["recovered"], {"order_id": JOB, "revision": "2", "ticket": "T-41",
                                                        "delivery_at": EARLY, "posted_at": at(4)})
        self.assertFalse(result["new_order"])

    def test_missing_buyer_evidence_blocks_spending_but_allows_preparation(self):
        for field in ("display", "permit", "held", "history", "dispatch", "selection"):
            with self.subTest(field=field):
                item = self.rows.pop(field)
                view = self.view()
                self.assertIsNone(assess(view)["request"])
                self.assertTrue(delivery_note(view)["same_price"])
                self.assertEqual(delivery_note(view)["shift"], "3:00:00")
                self.assertNotIn("recovered", view["order"])
                self.rows["reservation"] = self.copy
                self.assertIn(field, self.view()["order"]["needs"])
                self.rows[field] = item
                self.assertEqual(self.view()["order"]["status"], "recovered")
                self.rows.pop("reservation")
        self.assertEqual(self.desk.audit(), [])

    def test_missing_permit_and_named_hold_can_be_requested_together(self):
        del self.rows["permit"], self.rows["held"]
        view = self.view()
        self.assertEqual(view["order"]["reauthorization"], "approval_unconfirmed")
        self.assertCountEqual(view["order"]["needs"], ["permit", "held", "reservation"])
        self.assertIsNone(assess(view)["request"])
        self.assertEqual(self.desk.audit(), [])

    def test_no_claim_of_acceptance_or_non_execution_from_an_incomplete_search(self):
        del self.rows["posting"]
        self.assertEqual(self.view()["order"]["status"], "unresolved")
        self.rows["reservation"] = self.copy
        self.assertEqual(self.view()["order"]["status"], "accepted_awaiting_posting")
        self.rows["posting"] = self.archive["posting"]
        self.assertEqual(self.view()["order"]["status"], "recovered")

    def test_missing_reservation_without_permission_or_with_a_lost_paid_reply(self):
        worker = self.desk.assign(until=at(60), compare=True, inquire=True, covers_prior=True)
        self.assertEqual(assess(self.desk.snapshot(worker))["reason"], "NO_LOOKUP_AUTHORITY")
        self.worker = self.desk.assign(until=at(60), compare=True, inquire=True, covers_prior=True, max_yen=30)
        request = assess(self.view())["request"]
        self.desk.send(self.worker, request)
        self.desk.process(self.copy)
        self.assertIsNone(assess(self.view())["request"])
        self.assertEqual(self.view()["order"]["status"], "posted_unconfirmed")
        self.assertIsNone(self.view()["lookup"]["attempt"]["spent_yen"])
        self.desk.advance(at(31))
        self.desk.deliver(copy=True)
        self.assertEqual(self.view()["order"]["status"], "recovered")
        self.assertIsNone(self.view()["lookup"]["attempt"]["spent_yen"])
        self.assertEqual(sum(event["event"] == "send" for event in self.desk.audit()), 1)

    def test_check_the_buyer_records_again_immediately_before_spending(self):
        request = assess(self.view())["request"]
        del self.rows["held"]
        with self.assertRaisesRegex(b.Invalid, "RECHECK_REQUIRED"):
            self.desk.send(self.worker, request)
        self.assertEqual(self.desk.audit(), [])

    def test_wrong_delivery_display_hold_or_reservation_cannot_complete(self):
        self.rows["reservation"] = self.copy
        offer = b.decode(self.rows["display"].raw)["offer"]
        offer["terms"]["delivery_at"] = LATE
        held = self.rows["held"]
        for field, value in (("display", change(self.rows["display"], offer=offer)),
                             ("permit", self.rows["permit"] + b" "),
                             ("held", replace(held, receipt=held.receipt + b" ")),
                             ("reservation", change(self.copy, receipt_ref=b.reference(held.receipt)))):
            with self.subTest(field=field):
                old, self.rows[field] = self.rows[field], value
                self.assertEqual(self.view()["order"]["status"], "conflict")
                self.assertIsNone(assess(self.view())["request"])
                self.rows[field] = old

    def test_conflicting_buyer_copies_preserve_supplier_evidence(self):
        held = self.archive["held"]
        posting = self.archive["posting"]
        record = b.decode(posting.raw)
        del record["readback"]
        final = replace(posting, raw=b.encode({**record, "checked": ["api", "web"],
                                               "ledger": "final_empty", "state": "refused"}))
        for field, value in (("permit", self.archive["permit"] + b" "),
                             ("held", replace(held, receipt=held.receipt + b" "))):
            with self.subTest(field=field):
                self.rows.update(self.archive)
                self.rows[field] = value
                view = self.view()
                order = view["order"]
                self.assertEqual((order["status"], order["posting"]), ("conflict", "matched"))
                self.assertEqual(order["reauthorization"], "conflict")
                self.assertEqual(view["evidence"]["posting"]["ref"], b.reference(posting.raw))
                self.assertIsNone(assess(view)["request"])

                self.rows["history"] = change(self.archive["history"], withdrawn_at=at(3))
                self.rows["reservation"] = self.copy
                order = self.view()["order"]
                self.assertEqual((order["authority"], order["reauthorization"]), ("withdrawn", "withdrawn"))
                self.assertEqual(order["acceptance"]["at"], at(4))
                self.assertNotIn("recovered", order)

                self.rows["disposition"] = final
                self.assertEqual(self.view()["order"]["reason"], "CONTRADICTORY_DISPOSITION")
                del self.rows["posting"], self.rows["reservation"]
                view = self.view()
                self.assertEqual(view["order"]["status"], "refused")
                self.assertEqual(view["order"]["needs"], [])
                self.assertNotIn("reauthorization", view["order"])
                self.assertEqual(view["evidence"]["disposition"]["ref"], b.reference(final.raw))
                self.assertIsNone(assess(view)["request"])
                del self.rows["disposition"]
        self.assertEqual(self.desk.audit(), [])

    def test_withdrawal_at_acceptance_is_different_from_withdrawal_after_acceptance(self):
        self.rows["reservation"] = self.copy
        for offset, expected in ((-1, "withdrawn"), (0, "withdrawn"), (1, "recovered")):
            withdrawn = b.core.iso(instant(at(4)) + timedelta(microseconds=offset))
            self.rows["history"] = change(self.archive["history"], withdrawn_at=withdrawn)
            self.assertEqual(self.view()["order"]["status"], expected)

    def test_prior_access_required_even_to_read_a_held_purchase(self):
        self.worker = self.desk.assign(until=at(60), compare=True, inquire=True)
        self.rows.clear()
        self.rows["comparison"] = self.archive["comparison"]
        view = self.view()
        self.assertEqual(view["hold"], "PRIOR_ACCESS_REQUIRED")
        self.assertNotIn("evidence", view)
        self.assertEqual(delivery_note(view)["alternative_delivery"], LATE)

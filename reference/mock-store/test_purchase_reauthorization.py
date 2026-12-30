"""A permit can explain one hold. A new admission alone cannot."""

from dataclasses import replace
from datetime import timedelta
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_access_trial import FaultTrialStore
from run_reauthorization import (NOW, PRINCIPAL, SECOND, Store, approve, b, check_submission, example,
                                 instruction_for_cap, readmit, request_id, review, start, submit)


def edit(raw, **changes):
    return b.encode({**b.decode(raw), **changes})


def at(seconds):
    return b.core.iso(NOW + timedelta(seconds=seconds))


def key(admission):
    return b.decode(admission.request)["request_id"]


def setup_shop(case):
    tmp = TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    return Store(Path(tmp.name) / "shop")


class ReauthorizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with TemporaryDirectory() as tmp:
            shop = Store(Path(tmp) / "shop")
            prior = start(shop)
            shop.revise("A", yen=4000, sku="pen-set")
            offer = shop.offer("A")
            held_ref = b.reference(prior.receipt)
            approved = approve(offer, NOW + timedelta(seconds=2), held_receipt_ref=held_ref)
            shop.now += timedelta(seconds=3)
            instruction = shop.authority.issue(offer, b.decode(approved), now=shop.now)
            cls.copies = readmit(shop, "A", approved, instruction, selected=b.reference(approved),
                                 held=prior, held_ref=held_ref)

    def check(self, **changes):
        return review(**{**self.copies, **changes})

    def reject(self, reason, **changes):
        with self.assertRaisesRegex(b.Invalid, "^" + reason + "$"):
            self.check(**changes)

    def test_unchanged_order_within_hold_and_independently_after_expiry(self):
        self.assertEqual(example(independent=False)["after"], "hold_resolved")
        self.assertEqual(example(independent=True)["after"], "independent_admission")

    def test_cap_reduction_and_the_separately_approved_revision(self):
        old = self.copies["held"]
        original, narrowed = map(b.decode, (old.original, old.effective))
        self.assertEqual(original["constraints"]["max_amount"]["value"], "6000")
        self.assertEqual(narrowed["constraints"]["max_amount"]["value"], "5000")
        self.assertEqual(original["payload"], narrowed["payload"])
        self.assertEqual(narrowed["payload"]["amount"]["value"], "3300")
        self.assertEqual(b.decode(self.copies["later"].original)["payload"]["amount"]["value"], "4000")
        self.assertEqual(self.check(later=None, later_receipt_ref=None), "admission_required")
        for seconds in (4, 12, 120):
            self.assertEqual(self.check(later=None, at=at(seconds)), "admission_missing")
        self.assertEqual(self.check(), "hold_resolved_with_revision")

    def test_successful_admission_does_not_supply_buyer_approval(self):
        self.assertEqual(self.check(permit=None), "approval_unconfirmed")
        self.assertEqual(self.check(authorized_permit_ref=None), "approval_unconfirmed")
        self.reject("UNSELECTED_PERMIT", permit=edit(self.copies["permit"], held_receipt_ref=None))
        self.reject("OTHER_HOLD", held=None)
        self.reject("OTHER_HOLD", held_receipt_ref=self.copies["later_receipt_ref"])
        self.reject("OTHER_BUYER", principal="another-buyer")

    def test_missing_admission_does_not_mask_conflicting_selections(self):
        held_ref = self.copies["held_receipt_ref"]
        self.reject("SCHEMA_INVALID", later=None, later_receipt_ref="not-a-reference")
        malformed = {**self.copies["later_receipt_ref"], "uri": "urn:other"}
        self.reject("SCHEMA_INVALID", later=None, later_receipt_ref=malformed)
        permit = edit(self.copies["permit"], held_receipt_ref=malformed)
        self.reject("SCHEMA_INVALID", later=None, permit=permit, authorized_permit_ref=b.reference(permit))
        self.reject("OTHER_HOLD", later=None, held_receipt_ref=self.copies["later_receipt_ref"])
        self.reject("OTHER_HOLD", later=None, held=None)
        self.reject("OTHER_ADMISSION", later=None, later_receipt_ref=held_ref)
        self.reject("UNSELECTED_RECEIPT", later=None, held=replace(self.copies["held"], receipt=b"{}"))

    def test_missing_admission_still_requires_a_possible_approval_window(self):
        self.reject("OUTSIDE_APPROVAL_WINDOW", later=None, at=at(1))
        for fields, reason in [
            ({"expires_at": at(1)}, "OUTSIDE_APPROVAL_WINDOW"),
            ({"issued_at": at(-1)}, "PERMIT_BEFORE_HOLD"),
            ({"issued_at": at(10)}, "HOLD_EXPIRED"),
        ]:
            with self.subTest(fields=fields):
                permit = edit(self.copies["permit"], **fields)
                self.reject(reason, later=None, at=at(120), permit=permit,
                            authorized_permit_ref=b.reference(permit))
        end = b.decode(self.copies["held"].receipt)["expires_at"]
        permit = edit(self.copies["permit"], issued_at=end, expires_at=end)
        result = self.check(later=None, at=at(120), permit=permit, authorized_permit_ref=b.reference(permit))
        self.assertEqual(result, "admission_missing")

    def test_another_selected_permit_or_another_order(self):
        for fields, reason in [
            ({"held_receipt_ref": self.copies["later_receipt_ref"]}, "OTHER_HOLD"),
            ({"held_receipt_ref": None}, "OTHER_SUBMISSION"),
            ({"offer_ref": b.reference(self.copies["held"].offer)}, "OFFER_CHANGED"),
            ({"issued_at": at(-1)}, "PERMIT_BEFORE_HOLD"),
        ]:
            with self.subTest(fields=fields):
                permit = edit(self.copies["permit"], **fields)
                self.reject(reason, at=at(4), permit=permit, authorized_permit_ref=b.reference(permit))

    def test_an_executable_receipt_cannot_be_the_hold(self):
        ref = self.copies["later_receipt_ref"]
        permit = edit(self.copies["permit"], held_receipt_ref=ref)
        self.reject("NOT_A_HOLD", held=self.copies["later"], held_receipt_ref=ref,
                    permit=permit, authorized_permit_ref=b.reference(permit),
                    later=None, later_receipt_ref=None)

    def test_same_price_substitution_and_other_changes_after_approval(self):
        offer = b.decode(self.copies["current_offer"])
        for field, value in (("sku", "ink"), ("amount", {"value": "3999", "currency": "JPY"}),
                             ("order_id", "B")):
            with self.subTest(field=field):
                changed = b.encode({**offer, "terms": {**offer["terms"], field: value}})
                self.reject("OFFER_CHANGED", current_offer=changed)
        self.reject("OFFER_CHANGED", current_offer=b.encode({**offer, "revision": "3"}))

    def test_new_approval_cannot_rewrite_the_held_scope(self):
        for amount, reason in [("6000", "OUTSIDE_PROPOSAL"), ("3999", "OUTSIDE_CAP")]:
            operation = b.decode(self.copies["permit"])["operation"]
            operation["constraints"]["max_amount"]["value"] = amount
            permit = edit(self.copies["permit"], operation=operation)
            self.reject(reason, permit=permit, authorized_permit_ref=b.reference(permit))
        offer = edit(self.copies["current_offer"], revision="1")
        permit = edit(self.copies["permit"], offer_ref=b.reference(offer))
        self.reject("STALE_REVISION", current_offer=offer, permit=permit, authorized_permit_ref=b.reference(permit))

    def test_independent_approval_must_match_its_own_offer(self):
        for change in ("amount", "order_id", "operation_id"):
            with self.subTest(change=change):
                operation = b.decode(self.copies["permit"])["operation"]
                if change == "amount":
                    operation["payload"]["amount"]["value"] = "3300"
                elif change == "order_id":
                    operation["payload"]["order_id"] = "B"
                else:
                    operation["operation_id"] = "purchase-B"
                permit = edit(self.copies["permit"], operation=operation, held_receipt_ref=None)
                self.reject("OTHER_OFFER", permit=permit, authorized_permit_ref=b.reference(permit),
                            held=None, held_receipt_ref=None, later=None, later_receipt_ref=None)

    def test_permit_can_still_be_current_when_the_offer_has_expired(self):
        offer = edit(self.copies["current_offer"], expires_at=at(5))
        permit = edit(self.copies["permit"], offer_ref=b.reference(offer), held_receipt_ref=None)
        inputs = dict(current_offer=offer, permit=permit, authorized_permit_ref=b.reference(permit),
                      held=None, held_receipt_ref=None, later=None, later_receipt_ref=None)
        self.assertEqual(self.check(**inputs, at=at(5)), "admission_required")
        self.reject("OUTSIDE_APPROVAL_WINDOW", **inputs, at=at(6))
        late = edit(permit, issued_at=at(6))
        self.reject("OUTSIDE_APPROVAL_WINDOW", current_offer=offer, permit=late,
                    authorized_permit_ref=b.reference(late), later=None, at=at(120))

    def test_even_a_selected_hold_must_agree_with_the_bound_request(self):
        held = self.copies["held"]
        subject = b.decode(held.receipt)["subject"]
        receipt = edit(held.receipt, subject={**subject, "principal": "did:web:other.example"})
        ref = b.reference(receipt)
        permit = edit(self.copies["permit"], held_receipt_ref=ref)
        self.reject("UNBOUND_ADMISSION", held=replace(held, receipt=receipt), held_receipt_ref=ref,
                    permit=permit, authorized_permit_ref=b.reference(permit), later=None, later_receipt_ref=None)

    def test_receipt_selection_and_each_input_role(self):
        for side in ("held", "later"):
            item = self.copies[side]
            self.reject("UNSELECTED_RECEIPT", **{side: replace(item, receipt=item.receipt + b" ")})
            for field in ("original", "request", "effective"):
                with self.subTest(side=side, field=field):
                    revised = replace(item, **{field: getattr(item, field) + b" "})
                    with self.assertRaises(b.Invalid):
                        self.check(**{side: revised})
        self.reject("OTHER_SUBMISSION", later=replace(self.copies["later"], offer=self.copies["held"].offer))
        self.reject("OTHER_PURCHASE", held=replace(self.copies["held"],
                    offer=edit(self.copies["held"].offer, revision="3")))

    def test_trusted_receipt_can_name_a_new_key_for_the_same_verifier(self):
        later = self.copies["later"]
        verifier = b.decode(later.receipt)["verifier"]
        for issuer, matches in ((verifier["id"], True), ("did:web:other.example", False)):
            receipt = edit(later.receipt, verifier={"id": issuer, "key_id": "key-2"})
            selected = dict(later=replace(later, receipt=receipt), later_receipt_ref=b.reference(receipt))
            if matches:
                self.assertEqual(self.check(**selected), "hold_resolved_with_revision")
            else:
                self.reject("OTHER_ADMISSION", **selected)

    def test_hold_deadline_applies_to_resolution_even_when_permit_lasts_longer(self):
        end = b.decode(self.copies["held"].receipt)["expires_at"]
        self.assertLess(b.core.parse_time(end), b.core.parse_time(b.decode(self.copies["permit"])["expires_at"]))
        before = dict(later=None, later_receipt_ref=None)
        self.assertEqual(self.check(at=end, **before), "admission_required")
        self.reject("HOLD_EXPIRED", at=at(10), **before)
        self.reject("OUTSIDE_APPROVAL_WINDOW", at=at(1), **before)
        self.reject("ADMISSION_OUT_OF_ORDER", at=at(2))
        self.assertEqual(self.check(at=at(120)), "hold_resolved_with_revision")


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.shop = setup_shop(self)
        self.prior = start(self.shop)
        self.shop.now += timedelta(seconds=2)
        self.offer = self.shop.offer("A")
        self.permit = approve(self.offer, self.shop.now, held_receipt_ref=b.reference(self.prior.receipt))
        self.shop.now += timedelta(seconds=1)
        self.context = dict(principal=PRINCIPAL, current_offer=b.encode(self.offer), request_id=request_id,
                            at=at(3), permit=self.permit, authorized_permit_ref=b.reference(self.permit),
                            held=self.prior, held_receipt_ref=b.reference(self.prior.receipt))

    def issue(self):
        return self.shop.authority.issue(self.offer, b.decode(self.permit), now=self.shop.now)

    def reject_bare_admission(self, signed, reason, *, checked_at=None):
        # Direct admission checks authority but cannot establish the selected buyer's approval.
        later = submit(self.shop, self.offer, signed)
        self.assertEqual(b.decode(later.receipt)["decision"]["outcome"], "allow")
        self.context.update(permit=self.permit, authorized_permit_ref=b.reference(self.permit),
                            at=checked_at or b.core.iso(self.shop.now))
        with self.assertRaisesRegex(b.Invalid, reason):
            review(**self.context, later=later, later_receipt_ref=b.reference(later.receipt))

    def test_admission_that_predates_the_selected_approval(self):
        self.permit = edit(self.permit, issued_at=at(4))
        self.reject_bare_admission(self.issue(), "OUTSIDE_APPROVAL_WINDOW", checked_at=at(4))

    def readmit(self, instruction):
        return readmit(self.shop, "A", self.permit, instruction, selected=b.reference(self.permit),
                       held=self.prior, held_ref=b.reference(self.prior.receipt))

    def test_independent_order_does_not_need_to_wait_for_the_hold_to_expire(self):
        self.permit = edit(self.permit, held_receipt_ref=None)
        records = readmit(self.shop, "A", self.permit, self.issue(), selected=b.reference(self.permit))
        self.assertEqual(review(**records), "independent_admission")

    def test_attached_expired_hold_does_not_change_an_independent_purchase(self):
        self.shop.now += timedelta(seconds=9)
        self.permit = approve(self.offer, self.shop.now, held_receipt_ref=None)
        records = self.readmit(self.issue())
        self.assertEqual(review(**{**records, "later": None, "at": at(120)}), "admission_missing")
        self.assertEqual(review(**records), "independent_admission")
        self.assertEqual(self.shop.verifier.dispatch_status(key(self.prior)).state, "not_executable")
        self.assertEqual(self.shop.order_ids(), [])

    def test_clock_advance_before_submission(self):
        def delayed(*args, **kwargs):
            self.shop.now += timedelta(milliseconds=5)
            return submit(*args, **kwargs)

        with patch("run_reauthorization.submit", delayed):
            records = self.readmit(self.issue())
        self.assertEqual(b.decode(records["later"].receipt)["issued_at"], b.core.iso(self.shop.now))
        self.assertEqual(review(**records), "hold_resolved")

    def test_clock_crossing_hold_deadline_leaves_no_new_admission(self):
        def delayed(*args, **kwargs):
            self.shop.now += timedelta(seconds=7)
            return submit(*args, **kwargs)

        signed = self.issue()
        with patch("run_reauthorization.submit", delayed), self.assertRaisesRegex(b.Invalid, "HOLD_EXPIRED"):
            self.readmit(signed)
        with self.assertRaisesRegex(b.Invalid, "STATE_ADMISSION_NOT_FOUND"):
            self.shop.verifier.dispatch_status(b.decode(signed.request)["request_id"])

    def test_offer_can_expire_before_the_buyers_permit(self):
        offer = {**self.offer, "expires_at": at(20)}
        permit = edit(self.permit, offer_ref=b.reference(b.encode(offer)))
        approval = b.decode(permit)
        signed = self.shop.authority.issue(offer, approval, now=self.shop.now)
        # Check the local time rule on request bytes, independently of proof verification.
        def check(request):
            check_submission(request, signed.original, offer=offer, approval=approval,
                             request_id=request_id, at=self.shop.now)
        check(signed.request)
        with self.assertRaisesRegex(b.Invalid, "SUBMISSION_OUTLASTS_APPROVAL"):
            check(edit(signed.request, expires_at=at(21)))

    def test_request_must_fit_the_buyers_shorter_window(self):
        self.permit = edit(self.permit, expires_at=at(5))
        signed = self.issue()
        with self.assertRaisesRegex(b.Invalid, "SUBMISSION_OUTLASTS_APPROVAL"):
            self.readmit(signed)
        self.reject_bare_admission(signed, "SUBMISSION_OUTLASTS_APPROVAL")

    def test_short_permit_can_be_used_but_cannot_leave_a_longer_lived_ticket(self):
        self.permit = edit(self.permit, expires_at=at(5))
        approval = b.decode(self.permit)
        signed = instruction_for_cap(self.shop, self.offer, approval,
                                     approval["operation"]["constraints"]["max_amount"], until=SECOND + 80)
        records = self.readmit(signed)
        self.assertEqual(review(**records), "hold_resolved")
        later = records["later"]
        self.assertEqual(b.decode(later.receipt)["expires_at"], at(5))
        self.shop.now += timedelta(seconds=3)
        with self.assertRaisesRegex(b.Invalid, "DISPATCH_OUTSIDE_WINDOW"):
            pending = self.shop.verifier.restore_admission(key(later))
            self.shop.verifier.dispatch(pending, caller_proof=signed.actor_proof)
        self.assertEqual(self.shop.order_ids(), [])

    def test_bare_admission_after_approval_expires(self):
        self.permit = edit(self.permit, expires_at=at(2))
        self.reject_bare_admission(self.issue(), "OUTSIDE_APPROVAL_WINDOW")

    def test_request_signed_before_approval_but_admitted_after_it(self):
        self.permit = edit(self.permit, issued_at=at(4))
        signed = self.issue()
        self.shop.now += timedelta(seconds=2)
        self.reject_bare_admission(signed, "ADMISSION_OUT_OF_ORDER")

    def test_another_buyer_can_neither_supply_the_hold_nor_take_over_the_approval(self):
        other = "did:web:another.example"
        signed = self.shop.authority.issue(self.offer, b.decode(self.permit), principal=other, now=self.shop.now)
        self.reject_bare_admission(signed, "OTHER_SUBMISSION")
        # Use a fresh store so the initial request ID is available to a different buyer.
        shop = setup_shop(self)
        shop.add_cart("A", owner=other, price_minor=3300)
        initial = instruction_for_cap(shop, self.offer, {}, {"currency": "JPY", "value": "6000"},
                                      until=SECOND + 10, principal=other)
        prior = submit(shop, self.offer, initial, hold=True)
        ref = b.reference(prior.receipt)
        permit = edit(self.permit, held_receipt_ref=ref)
        self.context.update(held=prior, held_receipt_ref=ref, permit=permit, authorized_permit_ref=b.reference(permit))
        with self.assertRaisesRegex(b.Invalid, "OTHER_PURCHASE"):
            review(**self.context)

    def test_signed_cap_differs_from_approved_instruction(self):
        signed = instruction_for_cap(self.shop, self.offer, b.decode(self.permit),
                                     {"currency": "JPY", "value": "4500"}, until=SECOND + 80)
        with self.assertRaisesRegex(b.Invalid, "OTHER_SUBMISSION"):
            self.readmit(signed)
        self.reject_bare_admission(signed, "OTHER_SUBMISSION")

    def test_late_admission_cannot_resolve_a_time_limited_hold(self):
        self.shop.now += timedelta(seconds=9)
        instruction = self.issue()
        with self.assertRaisesRegex(b.Invalid, "HOLD_EXPIRED"):
            self.readmit(instruction)
        self.reject_bare_admission(instruction, "HOLD_EXPIRED")

    def test_a_real_hold_on_a_different_cart(self):
        other = start(self.shop, "B")
        ref = b.reference(other.receipt)
        self.permit = edit(self.permit, held_receipt_ref=ref, issued_at=at(3))
        instruction = self.issue()
        with self.assertRaisesRegex(b.Invalid, "OUTSIDE_PROPOSAL"):
            readmit(self.shop, "A", self.permit, instruction, selected=b.reference(self.permit),
                    held=other, held_ref=ref)

    def test_no_approval_by_assertion_or_by_reusing_a_signed_submission(self):
        instruction = self.issue()
        with self.assertRaisesRegex(b.Invalid, "APPROVAL_NOT_MATCHED"):
            readmit(self.shop, "A", self.permit, instruction, selected=None)
        other = self.shop.authority.issue(self.offer, {"approver": "agent"}, now=self.shop.now)
        with self.assertRaisesRegex(b.Invalid, "OTHER_SUBMISSION"):
            self.readmit(other)
        self.shop.revise("A", yen=3300, sku="ink")
        with self.assertRaisesRegex(b.Invalid, "OFFER_CHANGED"):
            self.readmit(instruction)
        for item in (instruction, other):
            with self.assertRaisesRegex(b.Invalid, "STATE_ADMISSION_NOT_FOUND"):
                self.shop.verifier.dispatch_status(b.decode(item.request)["request_id"])

    def test_buyer_can_choose_a_lower_cap_that_still_covers_the_purchase(self):
        approval = b.decode(self.permit)
        approval["operation"]["constraints"]["max_amount"]["value"] = "3300"
        self.permit = b.encode(approval)
        cap = approval["operation"]["constraints"]["max_amount"]
        records = self.readmit(instruction_for_cap(self.shop, self.offer, approval, cap, until=SECOND + 80))
        self.assertEqual(review(**records), "hold_resolved")
        self.assertEqual(b.decode(records["later"].effective)["payload"]["amount"]["value"], "3300")

    def test_new_policy_can_reduce_the_cap_with_or_without_another_hold(self):
        shop = self.shop
        new_cap = {"currency": "JPY", "value": "4000"}
        shop.verifier.policy = {**shop.purchase_policy, "max_amount": new_cap}
        for hold in (True, False):
            with self.subTest(hold=hold):
                permit = edit(self.permit, issued_at=at(2 if hold else 3))
                cap = b.decode(permit)["operation"]["constraints"]["max_amount"]
                instruction = instruction_for_cap(shop, self.offer, b.decode(permit), cap, until=SECOND + 80)
                records = readmit(shop, "A", permit, instruction, selected=b.reference(permit),
                                  held=self.prior, held_ref=b.reference(self.prior.receipt), require_new_permit=hold)
                self.assertEqual(b.decode(records["later"].receipt)["decision"]["outcome"], "attenuate")
                self.assertEqual(review(**records), "not_accepted_as_approved" if hold else "hold_resolved")
                if hold:
                    second = records["later"]
        # For a further review the buyer names the second hold. Only its own statement is needed.
        shop.now += timedelta(seconds=1)
        ref = b.reference(second.receipt)
        approval = b.decode(approve(self.offer, shop.now, held_receipt_ref=ref))
        approval["operation"]["constraints"]["max_amount"] = new_cap
        current = b.encode(approval)
        signed = instruction_for_cap(shop, self.offer, approval, new_cap, until=SECOND + 80)
        context = dict(selected=b.reference(current), held=second, held_ref=ref)
        with self.assertRaisesRegex(b.Invalid, "OTHER_PURCHASE"):
            readmit(shop, "A", current, signed, **context)
        records = readmit(shop, "A", current, signed, held_statement=self.permit, **context)
        self.assertEqual(review(**records), "hold_resolved")
        self.assertEqual(shop.verifier.dispatch_status(key(second)).state, "not_executable")

    def test_current_policy_denies_even_with_the_expected_permit(self):
        shop = self.shop
        shop.verifier.policy = shop.authority.policy = {**shop.purchase_policy, "allowed_actions": ["other"]}
        self.assertEqual(review(**self.context), "admission_required")
        records = self.readmit(self.issue())
        later = records["later"]
        self.assertEqual(b.decode(later.receipt)["decision"]["outcome"], "deny")
        self.assertEqual(review(**records), "not_accepted_as_approved")
        self.assertEqual(shop.verifier.dispatch_status(key(later)).state, "not_executable")
        ref = b.reference(later.receipt)
        permit = edit(self.permit, issued_at=at(3), held_receipt_ref=ref)
        self.context.update(held=later, held_receipt_ref=ref, permit=permit, authorized_permit_ref=b.reference(permit))
        with self.assertRaisesRegex(b.Invalid, "NOT_A_HOLD"):
            review(**self.context)

    def test_disabling_caller_verification_cannot_admit_an_unsigned_request(self):
        instruction = replace(self.issue(), actor_proof=None)
        with self.shop.boundary.update():
            self.shop.authority.actor_grants.clear()
            self.shop.verifier.caller_authorizer = None
        with self.assertRaisesRegex(b.Invalid, "CALLER_AUTHORIZER_NOT_CONFIGURED"):
            self.readmit(instruction)
        with self.assertRaisesRegex(b.Invalid, "STATE_ADMISSION_NOT_FOUND"):
            self.shop.verifier.dispatch_status(b.decode(instruction.request)["request_id"])

    def test_current_grant_is_required_at_admission_and_again_at_dispatch(self):
        shop = self.shop
        instruction = self.issue()
        grants = shop.authority.actor_grants
        grant = grants.pop()
        with self.assertRaisesRegex(b.Invalid, "CALLER_AUTHORIZATION_FAILED"):
            self.readmit(instruction)
        grants.append(grant)
        records = self.readmit(instruction)
        later = records["later"]
        self.assertEqual(review(**records), "hold_resolved")
        with shop.boundary.update():
            grants.pop()
        with self.assertRaisesRegex(b.Invalid, "DISPATCH_NOT_EXECUTABLE"):
            shop.verifier.restore_admission(key(self.prior))
        pending = shop.verifier.restore_admission(key(later))
        with self.assertRaisesRegex(b.Invalid, "CALLER_AUTHORIZATION_FAILED"):
            shop.verifier.dispatch(pending, caller_proof=instruction.actor_proof)
        self.assertEqual(shop.verifier.dispatch_status(key(later)).state, "ready")
        self.assertEqual(shop.order_ids(), [])


class OtherAttemptTests(unittest.TestCase):
    def test_another_ready_instruction_can_still_consume_the_operation(self):
        for cart, status, code in (("A", "callback_returned", 201), ("claim-no-row", "outcome_unknown", 202)):
            with self.subTest(cart=cart), TemporaryDirectory() as tmp:
                shop = FaultTrialStore(Path(tmp) / "shop")
                prior = start(shop, cart)
                offer = shop.offer(cart)
                shop.now += timedelta(seconds=1)
                shop.provision_approval(cart, {"approver": "agent", "operation_id": offer["operation_id"],
                                               "revision": offer["revision"]})
                older = b.decode(shop.approval(cart)["selected_request"])["request_id"]
                shop.now += timedelta(seconds=1)
                held_ref = b.reference(prior.receipt)
                permit = approve(offer, shop.now, held_receipt_ref=held_ref)
                shop.now += timedelta(seconds=1)
                instruction = shop.authority.issue(offer, b.decode(permit), now=shop.now)
                later = submit(shop, offer, instruction)
                self.assertEqual(review(principal=PRINCIPAL, current_offer=b.encode(offer), request_id=request_id,
                                        at=at(3), permit=permit, authorized_permit_ref=b.reference(permit),
                                        held=prior, held_receipt_ref=held_ref, later=later,
                                        later_receipt_ref=b.reference(later.receipt)), "hold_resolved")
                verifier = shop.verifier
                for name in (older, key(later)):
                    self.assertEqual(verifier.dispatch_status(name).state, "ready")
                # The store still holds its earlier approval. Only this control calls checkout.
                self.assertEqual(shop.confirm(cart)[0], code)
                self.assertEqual(verifier.dispatch_status(older).state, status)
                self.assertEqual(verifier.dispatch_status(key(later)).state, "operation_already_attempted")
                with self.assertRaisesRegex(b.Invalid, "DURABLE_OPERATION_ALREADY_ATTEMPTED"):
                    verifier.restore_admission(key(later))
                shop.now += timedelta(seconds=1)
                fresh = approve(offer, shop.now, held_receipt_ref=None)
                retry = shop.authority.issue(offer, b.decode(fresh), now=shop.now)
                with self.assertRaisesRegex(b.Invalid, "DURABLE_OPERATION_ALREADY_ATTEMPTED"):
                    submit(shop, offer, retry)
                self.assertEqual(shop.callback_entries, {cart: 1})

"""Check the local buyer's decisions independently of the lost checkout response."""

from dataclasses import replace
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import order_handoff as h
from run_handoff import EARLY, JOB, LATE, PRINCIPAL, SUPPLIER, at, b, desk_for, sample


def change(data, **fields):
    return b.encode({**b.decode(data), **fields})


def revise(records, key, **fields):
    item = records[key]
    records[key] = replace(item, raw=change(item.raw, **fields))


def post_at(records, seconds):
    row = b.decode(b.decode(records["posting"].raw)["readback"].encode())["order"]
    row["recorded_at"] = at(seconds)
    revise(records, "posting", readback=b.encode({"status": "recorded", "order": row}).decode(),
           observed_at=at(seconds))
    records["posting"] = replace(records["posting"], received_at=at(seconds))


def empty(records, checked):
    records.pop("reservation", None)
    revise(records, "posting", checked=checked, readback='{"status":"no_record_at_read"}')


def close_intake(records, routes, state="sealed", ledger=None):
    reply = records["posting"]
    data = b.decode(reply.raw)
    del data["readback"]
    if ledger is None:
        ledger = "unknown" if state == "open" else "final_empty"
    records["disposition"] = replace(reply, raw=b.encode({**data, "state": state, "ledger": ledger,
                                                         "checked": routes}))


def assess(records, *, compare=True, inquire=True, covers_prior=True, cutoff=7):
    desk = desk_for(records)
    desk.advance(at(cutoff))
    worker = desk.assign(until=at(90), compare=compare, inquire=inquire, covers_prior=covers_prior)
    return desk.review(worker)


class HandoffTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archive = sample()

    def setUp(self):
        self.rows = self.archive.copy()

    def check(self, expected, **options):
        result = assess(self.rows, **options)
        self.assertIs(result["new_order"], False)
        order = result["order"]
        self.assertEqual(order["status"], expected, order)
        self.assertEqual("recovered" in order, expected == "recovered")
        return order

    def test_recover_without_order_or_payment_authority(self):
        with patch("store.Store.confirm", side_effect=AssertionError("another purchase")):
            outcome = assess(self.rows, compare=False)
        self.assertIsNone(outcome["comparison"])
        self.assertEqual(outcome["allowed"], ["read_prior"])
        self.assertFalse(outcome["new_order"])
        order = outcome["order"]
        self.assertEqual(order["status"], "recovered")
        self.assertEqual(order["recovered"], {"order_id": JOB, "revision": "1", "ticket": "T-41",
                                              "delivery_at": EARLY, "posted_at": at(2)})
        self.assertEqual(order["checked"], ["api"])
        self.assertEqual(order["unchecked"], ["web"])
        self.assertEqual(order["acceptance"], {"basis": "reservation", "at": at(2)})
        self.assertEqual(order["authority"], "confirmed")
        self.assertEqual(outcome["evidence"]["posting"]["ref"], b.reference(self.rows["posting"].raw))
        order["recovered"].clear()
        outcome["evidence"].clear()
        self.assertEqual(self.check("recovered")["recovered"]["order_id"], JOB)

    def test_rights_gate_loads_before_any_assessment(self):
        for compare in (True, False):
            for inquire, prior in ((False, False), (True, False), (False, True)):
                with self.subTest(compare=compare, inquire=inquire, prior=prior):
                    calls = []

                    def read(job, name):
                        calls.append((job, name))
                        self.assertEqual(name, "comparison")
                        return self.rows[name]

                    desk = h.ReviewDesk(job=JOB, principal=PRINCIPAL, at=at(7), read=read)
                    worker = desk.assign(until=at(9), compare=compare, inquire=inquire, covers_prior=prior)
                    with patch.object(h, "_assess", side_effect=AssertionError("unauthorized access")):
                        result = desk.review(worker)
                    self.assertIsNone(result["order"])
                    self.assertNotIn("evidence", result)
                    self.assertNotIn("T-41", str(result))
                    self.assertFalse(result["new_order"])
                    self.assertEqual(calls, [(JOB, "comparison")] if compare else [])
                    self.assertEqual(result["hold"], "PRIOR_ACCESS_REQUIRED" if inquire else "NO_READ_AUTHORITY")
                    if compare:
                        self.assertEqual(result["comparison"]["earlier"]["delivery_at"], EARLY)
                        self.assertEqual(result["comparison"]["alternative"]["delivery_at"], LATE)
                        self.assertTrue(result["comparison"]["same_price"])
                    else:
                        self.assertIsNone(result["comparison"])

    def test_reassignment_expiry_and_withdrawal_precede_reads(self):
        calls = []

        def load(job, slot):
            calls.append(slot)
            return self.rows.get(slot)

        desk = h.ReviewDesk(job=JOB, principal=PRINCIPAL, at=at(7), read=load)
        first = desk.assign(until=at(30), inquire=True, covers_prior=True)
        self.assertEqual(desk.review(first)["order"]["status"], "recovered")
        self.assertNotIn("comparison", calls)
        calls.clear()
        second = desk.assign(until=at(9), compare=True, inquire=True)
        with self.assertRaisesRegex(b.Invalid, "RETIRED_WORKER"):
            desk.review(first)
        self.assertIsNone(desk.review(second)["order"])
        desk.advance(at(9))
        with self.assertRaisesRegex(b.Invalid, "CLOCK_ROLLBACK"):
            desk.advance(at(8))
        with self.assertRaisesRegex(b.Invalid, "RETIRED_WORKER"):
            desk.review(second)
        third = desk.assign(until=at(20), inquire=True, covers_prior=True)
        desk.retire()
        for who in (third, None, object()):
            with self.assertRaisesRegex(b.Invalid, "RETIRED_WORKER"):
                desk.review(who)
        self.assertEqual(calls, ["comparison"])
        with self.assertRaisesRegex(b.Invalid, "INVALID_RIGHTS"):
            desk.assign(until=at(11), inquire=True, covers_prior=1)

    def test_comparison_is_independent_of_prior_evidence(self):
        revise(self.rows, "comparison", job="other")
        result = assess(self.rows)
        self.assertIsNone(result["comparison"])
        self.assertEqual(result["order"]["status"], "recovered")
        self.rows.pop("comparison")
        self.assertIsNone(assess(self.rows)["comparison"])
        self.check("recovered")

    def test_late_reservation_and_incomplete_search(self):
        self.rows["reservation"] = replace(self.rows["reservation"], received_at=at(10))
        pending = self.check("posted_unconfirmed")
        self.assertEqual((pending["posting"], pending["acceptance"]), ("matched", None))
        self.assertEqual(pending["needs"], ["reservation"])
        early = assess(self.rows)
        self.assertNotIn("reservation", early["evidence"])
        self.assertEqual(early, assess({**self.rows, "reservation": None}))
        self.assertEqual(self.check("recovered", cutoff=10)["needs"], [])
        # The current reader can still confirm what happened during a past approval.
        self.assertEqual(self.check("recovered", cutoff=70)["acceptance"]["at"], at(2))

    def test_acceptance_is_not_a_posting(self):
        for checked in (None, ["api"], ["api", "web"]):
            self.rows = self.archive.copy()
            if checked:
                empty(self.rows, checked)
                self.rows["reservation"] = self.archive["reservation"]
            else:
                del self.rows["posting"]
            order = self.check("accepted_awaiting_posting")
            self.assertEqual(order["needs"], ["posting"])
            self.assertEqual(order["authority"], "confirmed")
            self.assertEqual(order["acceptance"]["basis"], "reservation")
        self.rows["posting"] = self.archive["posting"]
        self.check("recovered")

    def test_an_empty_read_cannot_close_intake(self):
        for checked in (["api"], ["web"], ["api", "web"]):
            empty(self.rows, checked)
            order = self.check("unresolved")
            self.assertEqual(order["checked"], sorted(checked))
            self.assertEqual(order["posting"], "empty_at_read" if "api" in checked else "other_routes_empty")
            self.assertEqual(order["needs"], ["order_or_final_disposition"])
        for state, routes, expected in (
            ("open", ["api", "web"], "unresolved"),
            ("sealed", ["api"], "unresolved"),
            ("sealed", ["web"], "unresolved"),
            ("sealed", ["api", "web"], "closed_without_order"),
            ("refused", ["api", "web"], "refused"),
        ):
            close_intake(self.rows, routes, state)
            order = self.check(expected)
            self.assertEqual(order["disposition"]["checked"], routes)
        close_intake(self.rows, ["api", "web"])
        self.rows["selection"] = change(self.rows["selection"], final_empty=False)
        self.check("unresolved")

    def test_terminal_conflicts_survive_a_later_positive(self):
        for state in ("sealed", "refused"):
            close_intake(self.rows, ["api", "web"], state)
            self.assertEqual(self.check("conflict")["reason"], "CONTRADICTORY_DISPOSITION")
            del self.rows["posting"]
            self.check("conflict")
            self.rows = self.archive.copy()
        close_intake(self.rows, ["web"])
        self.check("recovered")

    def test_buyer_selection_and_raw_role_pins(self):
        for field in ("selection", "dispatch"):
            records = self.archive.copy()
            records.pop(field)
            outcome = assess(records)
            self.assertEqual(outcome["order"]["needs"], [field])
            self.assertTrue(outcome["comparison"]["same_price"])
        self.rows["dispatch"] += b" "
        self.assertEqual(self.check("conflict")["reason"], "OTHER_SUBMISSION")
        for key in ("request", "original", "effective", "admission"):
            raw = change(self.archive["dispatch"], **{key: "{}"})
            self.rows["dispatch"] = raw
            self.rows["selection"] = change(self.archive["selection"], dispatch_ref=b.reference(raw))
            self.assertIn(self.check("conflict")["reason"], ("INVALID_PURCHASE", "NOT_ADMITTED"))

    def test_incompatible_supplier_evidence_does_not_cover_a_gap(self):
        for role in ("posting", "reservation"):
            for key, value in (("ticket", "T-42"), ("route", "web"), ("principal", "another buyer"),
                               ("receipt_ref", b.reference(b"other"))):
                self.rows = self.archive.copy()
                revise(self.rows, role, **{key: value})
                with self.subTest(role=role, key=key):
                    order = self.check("conflict")
                    self.assertEqual(order["reason"], "OTHER_" + role.upper())
                    if role == "reservation":
                        self.assertEqual(order["posting"], "matched")
                    self.assertTrue(assess(self.rows)["comparison"]["same_price"])
            self.rows[role] = replace(self.archive[role], source="another source")
            self.assertEqual(self.check("conflict")["reason"], "OTHER_SOURCE")

        self.rows = self.archive.copy()
        revise(self.rows, "history", dispatch_ref=b.reference(b"other"))
        self.assertEqual(self.check("conflict")["reason"], "OTHER_HISTORY")

    def test_wrong_posting_and_route_scope(self):
        original = b.decode(b.decode(self.rows["posting"].raw)["readback"].encode())["order"]
        for change_row in ({"sku": "other"}, {"revision": "2"}, {"order_id": "other"},
                           {"operation_id": "another"}, {"amount": {"currency": "JPY", "value": "3999"}}):
            row = {**original, **change_row}
            revise(self.rows, "posting", readback=b.encode({"status": "recorded", "order": row}).decode())
            order = self.check("conflict")
            self.assertEqual((order["reason"], order["posting"]), ("OTHER_POSTING", "mismatch"))
            self.assertEqual(order["acceptance"]["at"], at(2))
        self.rows = self.archive.copy()
        revise(self.rows, "posting", checked=["web"])
        via_web = self.check("recovered")
        self.assertEqual((via_web["route"], via_web["checked"], via_web["unchecked"]), ("api", ["web"], ["api"]))
        for scope in (["other"], ["api", "api"], [], "api"):
            self.rows = self.archive.copy()
            revise(self.rows, "posting", checked=scope)
            self.check("conflict")

    def test_approval_requires_the_offer_shown_beforehand(self):
        del self.rows["display"]
        order = self.check("posted_unconfirmed")
        self.assertEqual(order["posting"], "matched")
        self.assertEqual(order["needs"], ["display"])
        self.rows = sample(omit_delivery=True)
        mismatch = self.check("conflict")
        self.assertEqual(mismatch["reason"], "OTHER_DISPLAY")
        self.assertEqual((mismatch["posting"], mismatch["display"]), ("matched", "conflict"))
        self.assertEqual(mismatch["acceptance"]["basis"], "reservation")
        self.rows = sample(shown_at=at(1))
        self.assertEqual(self.check("conflict")["reason"], "DISPLAY_AFTER_APPROVAL")
        self.assertTrue(assess(self.rows)["comparison"]["same_price"])

    def test_withdrawal_is_evaluated_at_acceptance(self):
        for when, expected in ((1, "withdrawn"), (2, "withdrawn"), (3, "recovered")):
            revise(self.rows, "history", withdrawn_at=at(when))
            self.check(expected)
        for change_history in ({"checked_from": at(1)}, {"observed_at": at(3)}):
            self.rows = self.archive.copy()
            revise(self.rows, "history", **change_history)
            if "observed_at" in change_history:
                post_at(self.rows, 5)
                revise(self.rows, "reservation", accepted_at=at(4))
            self.assertEqual(self.check("posted_unconfirmed")["needs"], ["history"])
        del self.rows["history"]
        self.assertEqual(self.check("posted_unconfirmed")["needs"], ["history"])

    def test_acceptance_window_is_not_the_recording_time(self):
        self.rows["selection"] = change(self.rows["selection"], posting_proves_acceptance=True)
        del self.rows["reservation"]
        post_at(self.rows, 5)
        order = self.check("recovered")
        self.assertEqual(order["acceptance"], {"basis": "posting_bounds", "from": at(2), "to": at(5)})
        revise(self.rows, "history", withdrawn_at=at(4))
        self.assertEqual(self.check("posted_unconfirmed")["needs"], ["reservation"])
        self.rows["reservation"] = self.archive["reservation"]
        self.check("recovered")
        post_at(self.rows, 8)
        self.rows["history"] = self.archive["history"]
        self.check("recovered", cutoff=9)
        del self.rows["reservation"]
        self.assertEqual(self.check("posted_unconfirmed", cutoff=9)["needs"], ["reservation"])
        self.rows["reservation"] = self.archive["reservation"]
        revise(self.rows, "reservation", accepted_at=at(8), observed_at=at(8))
        self.rows["reservation"] = replace(self.rows["reservation"], received_at=at(9))
        self.check("outside_authority", cutoff=9)

    def test_withdrawal_known_before_the_reservation_arrives(self):
        del self.rows["reservation"]
        revise(self.rows, "history", withdrawn_at=at(1))
        order = self.check("withdrawn")
        self.assertEqual(order["authority"], "withdrawn")
        self.assertEqual(order["withdrawn_at"], at(1))
        self.assertEqual(order["posting"], "matched")
        self.assertEqual(order["needs"], ["reconcile"])
        empty(self.rows, ["web"])
        order = self.check("unresolved")
        self.assertEqual(order["authority"], "withdrawn")
        self.assertEqual(order["needs"], ["order_or_final_disposition"])
        self.rows.pop("history")
        self.assertEqual(self.check("unresolved")["authority"], "unconfirmed")

    def test_a_row_alone_needs_the_buyers_guarantee(self):
        post_at(self.rows, 4)
        del self.rows["reservation"]
        self.assertEqual(self.check("posted_unconfirmed")["needs"], ["reservation"])
        selection = self.rows["selection"]
        self.rows["selection"] = change(selection, posting_proves_acceptance=True)
        self.assertEqual(self.check("recovered")["acceptance"]["to"], at(4))
        self.rows["selection"] = change(selection, posting_proves_acceptance=1)
        self.assertEqual(self.check("conflict")["reason"], "INVALID_GUARANTEE")
        for guarantee in (False, True):
            self.rows["selection"] = change(selection, posting_proves_acceptance=guarantee)
            self.rows["reservation"] = self.archive["reservation"]
            revise(self.rows, "reservation", accepted_at=at(5))
            self.assertEqual(self.check("conflict")["reason"], "RESERVATION_CLOCK_CONFLICT")

    def test_approval_delegation_and_receipt_each_limit_acceptance(self):
        for approval, delegated in ((8, 12), (12, 8), (80, 80), (48, 80), (80, 48)):
            with self.subTest(approval=approval, delegated=delegated):
                self.rows = sample(approval_for=approval, authority_for=delegated)
                receipt = b.decode(b.decode(self.rows["dispatch"])["admission"].encode())
                self.assertEqual(receipt["expires_at"], at(48))
                end = min(approval, delegated, 48)
                inclusive = approval > 48 and delegated > 48
                post_at(self.rows, end + 1)
                for role in ("history", "reservation"):
                    revise(self.rows, role, observed_at=at(end + 1))
                    self.rows[role] = replace(self.rows[role], received_at=at(end + 1))
                for offset in (-0.000001, 0, 0.000001):
                    revise(self.rows, "reservation", accepted_at=at(end + offset))
                    inside = offset < 0 or (offset == 0 and inclusive)
                    order = self.check("recovered" if inside else "outside_authority", cutoff=70)
                    self.assertEqual(order["valid_until"], at(end))
                    self.assertIs(order["valid_until_inclusive"], inclusive)
                    self.assertEqual(order["authority"], "confirmed" if inside else "outside_authority")
        self.rows = sample(authority_for=2)
        order = self.check("outside_authority")
        self.assertIs(order["dispatch_in_window"], False)
        self.assertEqual(order["posting"], "matched")
        self.assertEqual(order["acceptance"]["at"], at(2))

    def test_checkout_at_offer_and_receipt_expiry_preserves_stricter_buyer_limits(self):
        # The shop actually accepts this checkout at both expiry instants.
        for until, expected in ((8, "recovered"), (2, "outside_authority")):
            with self.subTest(until=until), patch("store.EXPIRES", at(2)):
                self.rows = sample(approval_for=until)
                sent = b.decode(self.rows["dispatch"])
                offer = b.decode(sent["selection"].encode())["offer"]
                self.assertEqual(offer["expires_at"], at(2))
                self.assertEqual(b.decode(sent["admission"].encode())["expires_at"], at(2))
                order = self.check(expected)
                self.assertEqual(order["valid_until"], at(2))
                self.assertIs(order["dispatch_in_window"], until > 2)
                self.assertIs(order["valid_until_inclusive"], until > 2)
                self.assertEqual(order["acceptance"]["at"], at(2))

    def test_latest_possible_acceptance_at_or_after_receipt_expiry(self):
        self.rows = sample(approval_for=80, authority_for=80)
        self.rows["selection"] = change(self.rows["selection"], posting_proves_acceptance=True)
        del self.rows["reservation"]
        revise(self.rows, "history", observed_at=at(49))
        self.rows["history"] = replace(self.rows["history"], received_at=at(49))
        post_at(self.rows, 48)
        self.check("recovered", cutoff=50)
        post_at(self.rows, 48.000001)
        self.assertEqual(self.check("posted_unconfirmed", cutoff=50)["needs"], ["reservation"])
        post_at(self.rows, 48)
        revise(self.rows, "history", withdrawn_at=at(48))
        self.assertEqual(self.check("posted_unconfirmed", cutoff=50)["needs"], ["reservation"])

    def test_only_the_selected_attempt_can_be_closed(self):
        empty(self.rows, ["api"])
        close_intake(self.rows, ["api", "web"])
        self.check("closed_without_order")
        revise(self.rows, "disposition", ticket="T-42")
        self.assertEqual(self.check("conflict")["reason"], "OTHER_DISPOSITION")
        self.rows["disposition"] = replace(self.rows["disposition"], received_at=at(8))
        self.check("unresolved")
        self.check("conflict", cutoff=8)
        revise(self.rows, "disposition", ticket="T-41", checked=["api", "unknown"])
        self.check("conflict", cutoff=8)

    def test_the_comparison_card_cannot_approve_either_offer(self):
        card = b.decode(self.rows["comparison"].raw)
        del self.rows["display"]
        for value, currency, same in (("4000.00", "JPY", True), ("4000", "USD", False),
                                      ("4100", "JPY", False)):
            alternative = {**card["alternative"], "amount": {"value": value, "currency": currency}}
            revise(self.rows, "comparison", alternative=alternative)
            result = assess(self.rows)
            self.assertIs(result["comparison"]["same_price"], same)
            self.assertEqual(result["order"]["needs"], ["display"])
        revise(self.rows, "comparison", observed_at=at(8))
        self.assertEqual(assess(self.rows)["comparison_error"], "OBSERVATION_AFTER_RECEIPT")

    def test_an_intake_stop_and_a_separate_empty_read_do_not_settle_the_order(self):
        empty(self.rows, ["api", "web"])
        for state in ("sealed", "refused"):
            for ledger in ("unknown", "empty_at_read"):
                close_intake(self.rows, ["api", "web"], state, ledger)
                self.assertEqual(self.check("unresolved")["disposition"]["ledger"], ledger)
            self.rows["selection"] = change(self.archive["selection"], final_empty=False)
            close_intake(self.rows, ["api", "web"], state)
            self.check("unresolved")
            self.rows["selection"] = self.archive["selection"]
        # One authoritative snapshot covers the order and the late intake even
        # when the separate search is unavailable.
        close_intake(self.rows, ["api", "web"])
        del self.rows["posting"]
        self.assertEqual(self.check("closed_without_order")["posting"], "missing")
        self.rows["reservation"] = self.archive["reservation"]
        conflict = self.check("conflict")
        self.assertEqual(conflict["reason"], "CONTRADICTORY_DISPOSITION")
        self.assertEqual(conflict["acceptance"]["at"], at(2))
        self.assertEqual(conflict["disposition"]["ledger"], "final_empty")

    def test_a_preexisting_withdrawal_is_effective_before_and_during_the_search(self):
        del self.rows["reservation"]
        revise(self.rows, "history", withdrawn_at=at(1), observed_at=at(1))
        self.assertEqual(self.check("withdrawn")["authority"], "withdrawn")
        revise(self.rows, "history", checked_from=at(2), observed_at=at(4))
        self.assertEqual(self.check("withdrawn")["authority"], "withdrawn")
        revise(self.rows, "history", withdrawn_at=at(-3))
        self.assertEqual(self.check("conflict")["reason"], "INVALID_WITHDRAWAL")

    def test_the_card_has_its_own_source_cutoff_and_terms(self):
        card = self.rows["comparison"]
        self.rows["comparison"] = replace(card, received_at=at(10))
        self.assertIsNone(assess(self.rows)["comparison"])
        self.check("recovered")
        pair = assess(self.rows, cutoff=10)["comparison"]
        self.assertTrue(pair["earlier_matches_submission"])
        self.assertEqual(pair["evidence"]["ref"], b.reference(card.raw))
        self.rows["comparison"] = replace(card, source=SUPPLIER)
        self.assertEqual(assess(self.rows)["comparison_error"], "OTHER_SOURCE")
        self.check("recovered")
        for change_to in ({"delivery_at": LATE}, {"amount": {"currency": "JPY", "value": "1000"}},
                          {"sku": "other"}):
            old = {**b.decode(card.raw)["earlier"], **change_to}
            alt = {**old, "delivery_at": LATE}
            self.rows["comparison"] = replace(card, raw=change(card.raw, earlier=old, alternative=alt))
            outcome = assess(self.rows)
            self.assertFalse(outcome["comparison"]["earlier_matches_submission"])
            self.assertTrue(outcome["comparison"]["same_price"])
            self.assertEqual(outcome["order"]["recovered"]["delivery_at"], EARLY)
            self.assertNotIn("earlier_matches_submission", assess(self.rows, covers_prior=False)["comparison"])

    def test_a_missing_display_and_history_are_visible_alongside_a_missing_reservation(self):
        for role in ("reservation", "display", "history"):
            del self.rows[role]
        self.assertEqual(self.check("posted_unconfirmed")["needs"], ["reservation", "display", "history"])

    def test_display_time_is_checked_at_the_supplied_precision(self):
        self.rows = sample(shown_at=at(0))
        self.check("recovered")
        self.rows = sample(shown_at=at(0.000001))
        self.assertEqual(self.check("conflict")["reason"], "DISPLAY_AFTER_APPROVAL")
        self.rows = self.archive.copy()
        post_at(self.rows, 3)
        revise(self.rows, "reservation", accepted_at=at(2.5))
        self.assertEqual(self.check("recovered")["acceptance"]["at"], at(2.5))

    def test_impossible_time_is_a_conflict_even_with_matching_identifiers(self):
        for key, change_to in (("posting", {"observed_at": at(1)}), ("reservation", {"accepted_at": at(1)}),
                               ("reservation", {"accepted_at": at(3)}), ("history", {"withdrawn_at": at(6)}),
                               ("posting", {"observed_at": at(7)})):
            self.rows = self.archive.copy()
            revise(self.rows, key, **change_to)
            self.check("conflict")


if __name__ == "__main__":
    unittest.main()

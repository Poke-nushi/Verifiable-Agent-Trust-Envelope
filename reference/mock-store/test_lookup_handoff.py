"""What the buyer lets a successor read, propose and spend after a lost reply."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import sys
from threading import Barrier
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lookup_desk import LookupDesk, Window, assess, b
from run_handoff import JOB, PRINCIPAL, at, sample


class LookupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archive = sample()
        cls.window = Window(b.reference(cls.archive["selection"])["uri"], "T-41", "api", "api", 30, at(30))

    def setUp(self):
        self.rows = self.archive.copy()
        self.copy = self.rows.pop("reservation")
        self.reads = []
        self.start()

    def start(self, original=None):
        def read(job, slot):
            self.assertEqual(job, JOB)
            self.reads.append(slot)
            return self.rows.get(slot)

        self.desk = LookupDesk(job=JOB, principal=PRINCIPAL, at=at(7), read=read,
                               original=original or self.window)
        self.desk.quote(self.window)
        self.desk.coverage(clear=["api", "web"], exclusive=True)
        self.assign()

    def assign(self, **overrides):
        rights = dict(until=at(60), compare=True, inquire=True, covers_prior=True, max_yen=30)
        self.worker = self.desk.assign(**{**rights, **overrides})

    def check(self, reason, status="posted_unconfirmed"):
        view = self.desk.snapshot(self.worker)
        self.assertIs(view["new_order"], False)
        self.assertEqual(view["order"]["status"] if view["order"] else None, status)
        decision = assess(view)
        self.assertEqual(decision["reason"], reason)
        self.assertEqual(decision["request"] is not None, reason == "PROPOSE_LOOKUP")
        return view

    def proposal(self):
        return assess(self.check("PROPOSE_LOOKUP"))["request"]

    def sent(self):
        self.assertEqual(self.desk.send(self.worker, self.proposal()), "sent")

    def blocked(self, request, reason="RECHECK_REQUIRED"):
        before = self.desk.audit()
        with self.assertRaisesRegex(b.Invalid, reason):
            self.desk.send(self.worker, request)
        self.assertEqual(self.desk.audit(), before)

    def test_read_only_recovery_survives_expired_lookup_and_incomplete_usage(self):
        self.rows["reservation"] = self.copy
        self.desk.advance(at(31))
        self.assign(compare=False, max_yen=None)
        self.desk.coverage(clear=[], exclusive=False)
        view = self.check("NO_RESERVATION_LOOKUP", "recovered")
        self.assertEqual(view["lookup"]["usage"], "unknown")
        self.assertEqual(view["order"]["acceptance"]["at"], at(2))
        self.assertNotIn("comparison", self.reads)
        self.assertEqual(self.desk.audit(), [])

    def test_prior_protected_before_any_read_even_after_delivery(self):
        request = self.proposal()
        self.desk.send(self.worker, request)
        self.desk.process(self.copy)
        self.desk.deliver(copy=True, bill=True)
        for inquire, prior in ((False, False), (False, True), (True, False)):
            self.assign(inquire=inquire, covers_prior=prior)
            self.reads.clear()
            view = self.check("PRIOR_ACCESS_REQUIRED" if inquire else "NO_READ_AUTHORITY", None)
            self.assertEqual(view["allowed"], ["compare_terms"])
            self.assertTrue(view["comparison"]["same_price"])
            self.assertNotIn("lookup", view)
            self.assertNotIn("evidence", view)
            self.blocked(request)
            self.assertEqual(self.reads, ["comparison", "comparison"])
        self.assign(compare=False, inquire=False)
        self.reads.clear()
        self.assertEqual(self.check("NO_READ_AUTHORITY", None)["allowed"], [])
        self.assertEqual(self.reads, [])
        self.assign(max_yen=None)
        self.check("NO_RESERVATION_LOOKUP", "recovered")

    def test_other_needs_are_not_an_invitation_to_spend(self):
        for key in ("display", "history"):
            item = self.rows.pop(key)
            view = self.check("CHECK_BUYER_RECORDS")
            self.assertEqual(view["order"]["needs"], ["reservation", key])
            self.rows[key] = item
        posting = self.rows.pop("posting")
        self.check("CHECK_ORDER_STATUS", "unresolved")
        self.rows["reservation"] = self.copy
        self.check("CHECK_ORDER_STATUS", "accepted_awaiting_posting")
        self.rows["posting"] = posting
        self.rows["reservation"] = replace(self.copy, source="other")
        self.check("NO_RESERVATION_LOOKUP", "conflict")
        self.assertEqual(self.desk.audit(), [])

    def test_incomplete_channel_history_and_no_exclusion(self):
        request = self.proposal()
        for clear in ([], ["web"], ["api"]):
            self.desk.coverage(clear=clear, exclusive=True)
            view = self.check("HISTORY_UNKNOWN")
            self.assertEqual(view["lookup"]["usage"], "unknown")
            self.assertIsNotNone(view["comparison"])
            self.blocked(request)
        self.desk.coverage(clear=["api", "web"], exclusive=False)
        self.check("NO_EXCLUSION")
        self.blocked(request)
        self.desk.coverage(clear=("web", "api"), exclusive=True)
        self.sent()

    def test_free_failed_attempt_is_still_used(self):
        self.desk.quote(replace(self.window, yen=0))
        self.assign(max_yen=None)
        self.check("NO_LOOKUP_AUTHORITY")
        self.assign(max_yen=0)
        self.sent()
        self.assertTrue(self.desk.process(None))
        self.desk.deliver(bill=True, outcome=True)
        self.assign()
        attempt = self.check("ALREADY_CLAIMED")["lookup"]["attempt"]
        self.assertEqual((attempt["spent_yen"], attempt["outcome"]), (0, "failed"))
        self.assertEqual(len(self.desk.audit()), 4)

    def test_paid_failure_and_over_budget_are_different(self):
        self.desk.quote(replace(self.window, yen=31))
        self.assign(max_yen=50)
        self.assertEqual(self.check("OVER_LIMIT")["lookup"]["usage"], "unused")
        self.desk.quote(self.window)
        self.assign(max_yen=29)
        self.check("OVER_LIMIT")
        self.assign()
        self.sent()
        self.assertTrue(self.desk.process(None))
        self.desk.deliver(bill=True, outcome=True, copy=True)
        self.assign()
        self.desk.quote(replace(self.window, yen=0))
        attempt = self.check("ALREADY_CLAIMED")["lookup"]["attempt"]
        self.assertEqual((attempt["spent_yen"], attempt["outcome"]), (30, "failed"))
        self.assertFalse(self.desk.process(self.copy))

    def test_no_reset_after_claim_interrupted_before_send(self):
        request = self.proposal()
        with patch.object(self.desk, "_enqueue", side_effect=InterruptedError):
            with self.assertRaises(InterruptedError):
                self.desk.send(self.worker, request)
        self.assign()
        attempt = self.check("ALREADY_CLAIMED")["lookup"]["attempt"]
        self.assertEqual(attempt["claimed_at"], at(7))
        self.assertIsNone(attempt["sent_at"])
        self.assertIsNone(attempt["spent_yen"])
        self.blocked(request)
        self.assertFalse(self.desk.process(self.copy))
        self.assertFalse(self.desk.deliver(copy=True))
        self.assertEqual(len(self.desk.audit()), 1)

    def test_late_processing_uses_only_the_sent_message_and_price(self):
        self.sent()
        self.assign(max_yen=None)
        self.desk.quote(replace(self.window, yen=31))
        self.desk.advance(at(35))
        before = self.check("ALREADY_CLAIMED")
        self.assertTrue(self.desk.process(self.copy))
        self.assertFalse(self.desk.process(self.copy))
        self.assertEqual(before, self.desk.snapshot(self.worker))
        self.desk.deliver(bill=True, outcome=True)
        attempt = self.check("ALREADY_CLAIMED")["lookup"]["attempt"]
        self.assertEqual((attempt["spent_yen"], attempt["outcome"]), (30, "succeeded"))
        self.desk.deliver(copy=True)
        view = self.check("NO_RESERVATION_LOOKUP", "recovered")
        self.assertEqual(view["evidence"]["reservation"]["received_at"], at(35))
        self.assertEqual([e["event"] for e in self.desk.audit()],
                         ["claim", "send", "process", "receive", "receive"])

    def test_copy_without_bill_later_bill_and_duplicate_delivery(self):
        self.sent()
        self.desk.process(self.copy)
        self.assign(max_yen=None)
        self.check("ALREADY_CLAIMED")
        self.desk.deliver(copy=True)
        first = self.check("NO_RESERVATION_LOOKUP", "recovered")
        self.assertIsNone(first["lookup"]["attempt"]["spent_yen"])
        self.assertIsNone(first["lookup"]["attempt"]["outcome"])
        self.desk.advance(at(11))
        self.desk.deliver(copy=True, bill=True)
        later = self.check("NO_RESERVATION_LOOKUP", "recovered")
        self.assertEqual(first["evidence"], later["evidence"])
        self.assertEqual(later["lookup"]["attempt"]["spent_yen"], 30)
        self.assertIsNone(later["lookup"]["attempt"]["outcome"])

    def test_delivery_does_not_override_conflicting_evidence(self):
        self.sent()
        self.desk.process(self.copy)
        self.desk.deliver(copy=True)
        self.rows["reservation"] = self.copy
        self.check("NO_RESERVATION_LOOKUP", "recovered")
        other = b.encode({**b.decode(self.copy.raw), "ticket": "T-42"})
        self.rows["reservation"] = replace(self.copy, raw=other)
        self.assertEqual(self.check("NO_RESERVATION_LOOKUP", "conflict")["order"]["reason"],
                         "CONFLICTING_RESERVATIONS")

    def test_same_acceptance_observed_twice_preserves_earliest_arrival(self):
        later = replace(self.copy, received_at=at(10),
                        raw=b.encode({**b.decode(self.copy.raw), "observed_at": at(9)}))
        for paid_first in (True, False):
            self.start()
            self.rows.pop("reservation", None)
            self.sent()
            self.desk.process(self.copy if paid_first else later)
            if paid_first:
                self.desk.deliver(copy=True)
                self.rows["reservation"] = later
            else:
                self.rows["reservation"] = self.copy
            view = self.check("NO_RESERVATION_LOOKUP", "recovered")
            self.desk.advance(at(10))
            if not paid_first:
                self.desk.deliver(copy=True)
            final = self.check("NO_RESERVATION_LOOKUP", "recovered")
            self.assertEqual(view["evidence"], final["evidence"])
            self.assertEqual(len([e for e in self.desk.audit() if e["event"] == "send"]), 1)

    def test_both_copies_must_be_consistent_and_individually_timely(self):
        self.sent()
        self.desk.process(self.copy)
        self.desk.deliver(copy=True)
        for fields in ({"accepted_at": at(1)}, {"observed_at": at(8)},
                       {"observed_at": at(1)}, {"receipt_ref": None}):
            self.rows["reservation"] = replace(self.copy, raw=b.encode({**b.decode(self.copy.raw), **fields}))
            self.check("NO_RESERVATION_LOOKUP", "conflict")
        self.rows["reservation"] = replace(self.copy, source="another", received_at=at(8))
        self.check("NO_RESERVATION_LOOKUP", "recovered")
        self.desk.advance(at(8))
        self.check("NO_RESERVATION_LOOKUP", "conflict")

    def test_paid_web_lookup_for_an_api_intake(self):
        web = replace(self.window, channel="web")
        self.start(original=web)
        self.check("NO_MATCHING_QUOTE")
        self.desk.quote(web)
        request = self.proposal()
        self.assertEqual((request["intake"], request["channel"]), ("api", "web"))
        self.desk.send(self.worker, request)
        self.desk.process(self.copy)
        self.desk.deliver(copy=True)
        self.check("NO_RESERVATION_LOOKUP", "recovered")

    def test_paid_history_survives_unavailable_submission_but_is_still_protected(self):
        self.sent()
        self.desk.process(None)
        self.desk.deliver(bill=True)
        del self.rows["dispatch"]
        view = self.check("TARGET_UNCONFIRMED", "incomplete")
        self.assertEqual(view["lookup"]["attempt"]["spent_yen"], 30)
        self.assertNotIn("quote", view["lookup"])
        self.assign(covers_prior=False)
        self.assertNotIn("lookup", self.check("PRIOR_ACCESS_REQUIRED", None))

    def test_copy_for_another_ticket_cannot_confirm_or_reopen(self):
        self.sent()
        wrong = b.encode({**b.decode(self.copy.raw), "ticket": "T-42"})
        self.desk.process(replace(self.copy, raw=wrong))
        self.desk.deliver(copy=True, bill=True)
        view = self.check("NO_RESERVATION_LOOKUP", "conflict")
        self.assertEqual(view["order"]["reason"], "OTHER_RESERVATION")
        self.assertEqual(view["lookup"]["attempt"]["spent_yen"], 30)

    def test_copy_arrives_after_proposal(self):
        request = self.proposal()
        self.rows["reservation"] = replace(self.copy, received_at=at(10))
        self.desk.advance(at(10))
        self.blocked(request)
        self.check("NO_RESERVATION_LOOKUP", "recovered")
        self.assertEqual(self.desk.audit(), [])

    def test_exact_quote_and_request_must_survive_recheck(self):
        request = self.proposal()
        for fields in (dict(ticket="T-42"), dict(selection_uri="other"), dict(intake="web"),
                       dict(channel="web")):
            self.desk.quote(replace(self.window, **fields))
            view = self.check("NO_MATCHING_QUOTE")
            self.assertIsNone(view["lookup"]["quote"])
            self.blocked(request)
        self.desk.quote(None)
        self.blocked(request)
        self.desk.quote(replace(self.window, yen=31))
        self.blocked(request)
        self.desk.quote(replace(self.window, yen=20))
        self.blocked(request)
        updated = self.proposal()
        for k, v in dict(generation=True, selection_uri="other", ticket="T-42", intake="web",
                         channel="web",
                         yen=19, until=at(40)).items():
            self.blocked({**updated, k: v})
        self.sent()
        self.desk.process(self.copy)
        self.assertEqual(self.desk.audit()[-1]["yen"], 20)

    def test_original_permit_must_match_even_when_quote_agrees_with_it(self):
        for fields in (dict(ticket="T-42"), dict(selection_uri="other"), dict(intake="web")):
            other = replace(self.window, **fields)
            self.start(original=other)
            self.desk.quote(other)
            self.assertNotIn("lookup", self.check("TARGET_UNCONFIRMED"))

    def test_reassignment_never_reuses_a_previous_proposal(self):
        request, old = self.proposal(), self.worker
        self.assign(max_yen=50)
        self.reads.clear()
        with self.assertRaisesRegex(b.Invalid, "RETIRED_WORKER"):
            self.desk.send(old, request)
        self.assertEqual(self.reads, [])
        self.blocked(request)
        self.assign(max_yen=None)
        self.check("NO_LOOKUP_AUTHORITY")
        self.blocked(request)
        self.desk.retire()
        self.blocked(request, "RETIRED_WORKER")

    def test_assignment_and_both_lookup_deadlines_are_exclusive(self):
        self.assign(until=at(9))
        request = self.proposal()
        self.desk.advance(at(9))
        self.blocked(request, "RETIRED_WORKER")
        self.assign()
        self.desk.quote(replace(self.window, until=at(9)))
        self.check("LOOKUP_CLOSED")
        self.desk.quote(replace(self.window, until=at(40)))
        self.desk.advance(at(29))
        request = self.proposal()
        self.desk.advance(at(30))
        self.check("LOOKUP_CLOSED")
        self.blocked(request)
        with self.assertRaisesRegex(b.Invalid, "CLOCK_ROLLBACK"):
            self.desk.advance(at(29))

    def test_changed_order_evidence_rechecked_at_send(self):
        request = self.proposal()
        self.rows.pop("display")
        self.blocked(request)
        self.assertIsNotNone(self.check("CHECK_BUYER_RECORDS")["comparison"])

    def test_snapshot_and_log_cannot_change_live_facts(self):
        view = self.check("PROPOSE_LOOKUP")
        view["lookup"]["quote"]["yen"] = 0
        self.blocked(assess(view)["request"])
        self.sent()
        self.desk.audit()[0]["request"]["yen"] = 5
        self.desk.snapshot(self.worker)["lookup"]["attempt"]["request"]["yen"] = 6
        self.desk.process(self.copy)
        self.assertEqual(self.desk.audit()[-1]["yen"], 30)

    def test_competing_requests_consume_one_slot(self):
        barrier = Barrier(2)

        def submit():
            request = self.proposal()
            barrier.wait(timeout=10)
            try:
                return self.desk.send(self.worker, request)
            except b.Invalid as exc:
                return exc.cause

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(lambda _: submit(), range(2)), ["sent", "RECHECK_REQUIRED"])
        self.assertTrue(self.desk.process(self.copy))
        self.assertFalse(self.desk.process(self.copy))
        self.assertEqual([e["event"] for e in self.desk.audit()], ["claim", "send", "process"])

    def test_operator_can_trace_authority_and_delivery_across_generations(self):
        self.assign(until=at(16), max_yen=30)
        self.desk.advance(at(12))
        self.sent()
        self.assign(max_yen=None)
        self.desk.process(self.copy)
        self.desk.advance(at(18))
        self.assertTrue(self.desk.deliver(copy=True))
        self.assertFalse(self.desk.deliver(copy=True))
        self.desk.advance(at(21))
        self.desk.deliver(bill=True)
        claim, send, processed, copy, bill = self.desk.audit()
        self.assertEqual(claim["assignment"], {"from": at(7), "until": at(16),
                                              "inquire": True, "covers_prior": True})
        self.assertEqual(claim["needs"], ["reservation"])
        self.assertEqual(claim["lookup"]["generation"], 2)
        self.assertEqual(claim["lookup"]["max_yen"], 30)
        self.assertEqual(claim["evidence"]["dispatch"], b.reference(self.rows["dispatch"]))
        self.assertEqual((send["at"], processed["yen"]), (at(12), 30))
        self.assertEqual(copy["reservation"]["ref"], b.reference(self.copy.raw))
        self.assertEqual((copy["at"], bill["at"]), (at(18), at(21)))
        self.assertNotIn("spent_yen", copy)
        self.assertNotIn("outcome", bill)
        self.assertIsNone(self.desk.snapshot(self.worker)["lookup"]["attempt"]["outcome"])

    def test_malformed_updates_do_not_replace_valid_authority(self):
        for bad in (False, -1, 1.0, "30", 2**53):
            with self.assertRaises(b.Invalid):
                self.assign(max_yen=bad)
            with self.assertRaises(b.Invalid):
                replace(self.window, yen=bad)
        for bad in ("api", ["api", "api"], {"api": False, "web": False}, [[]]):
            with self.assertRaises(b.Invalid):
                self.desk.coverage(clear=bad, exclusive=True)
        with self.assertRaises(b.Invalid):
            self.desk.coverage(clear=["api", "web"], exclusive=1)
        self.assertEqual(self.proposal()["generation"], 1)


if __name__ == "__main__":
    unittest.main()

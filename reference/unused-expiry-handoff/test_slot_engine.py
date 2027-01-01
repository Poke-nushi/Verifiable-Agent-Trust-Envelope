"""Exercise the actual local serialization boundary, including separate connections."""

from concurrent.futures import ThreadPoolExecutor
from importlib.util import module_from_spec, spec_from_file_location
from itertools import count
from pathlib import Path
import sys
import tempfile
from threading import Barrier
import unittest

HERE = Path(__file__).resolve().parent
# Mount the reader as a private package. Python caches its siblings under qualified names.
if "_vate_unused_expiry_handoff" not in sys.modules:
    _spec = spec_from_file_location("_vate_unused_expiry_handoff", HERE / "unused_expiry_handoff.py",
                                    submodule_search_locations=[str(HERE)])
    _reader = module_from_spec(_spec)
    _spec.loader.exec_module(_reader)
    sys.modules.setdefault(_spec.name, _reader)

from _vate_unused_expiry_handoff.run_examples import AFTER, BEFORE, END, LATER, LIMIT, START, bundle, register
from _vate_unused_expiry_handoff.slot_engine import OperatorSlotStore, SlotEngineError
from _vate_unused_expiry_handoff import assess_unused_expiry_handoff


class SlotTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "operator.db"
        self.store = OperatorSlotStore(self.path)
        self.addCleanup(self.store.close)
        self.store.observe_clock(START)
        register(self.store)

    def attempt(self):
        return self.store.export_attempt_snapshot("A1")

    def test_peek_does_not_fence_an_earlier_claim(self):
        def clock():
            self.assertTrue(self.store.db.in_transaction)
            return LATER

        peek = self.store.read_only_peek(clock)
        self.assertFalse(peek["clock_write_committed"])
        self.assertEqual(peek["persisted_clock_high"], START)
        evidence = self.store.export_attempt_snapshot("A1", wall_now=clock)
        self.assertEqual(evidence["slot_snapshot"], {"slot_state": "unclaimed", **peek})
        self.assertEqual(peek["peeked_at"], LATER)
        self.assertEqual(assess_unused_expiry_handoff(bundle(evidence))["reason_codes"],
                         ["CLOCK_OBSERVATION_NOT_FENCED"])
        with OperatorSlotStore(self.path) as worker:
            worker.claim_slot("A1", "api", BEFORE)
        self.assertEqual(self.attempt()["slot_snapshot"]["claimed_at"], BEFORE)

    def test_observe_commits_without_claim_and_fault_survives_reopen(self):
        self.store.observe_clock(AFTER)
        slot = self.attempt()["slot_snapshot"]
        self.assertEqual((slot["slot_state"], slot["persisted_clock_high"]), ("unclaimed", AFTER))
        with OperatorSlotStore(self.path) as worker:
            with self.assertRaisesRegex(SlotEngineError, "CLOCK_ROLLBACK"):
                worker.claim_slot("A1", "api", END)
        with OperatorSlotStore(self.path) as worker:
            with self.assertRaisesRegex(SlotEngineError, "CLOCK_ROLLBACK"):
                worker.observe_clock(LATER)
        self.assertFalse(self.attempt()["slot_snapshot"]["clock_monotonic_ok"])

    def test_expired_claim_commits_clock(self):
        with self.assertRaisesRegex(SlotEngineError, "AUTHORITY_EXPIRED"):
            self.store.claim_slot("A1", "api", AFTER)
        with OperatorSlotStore(self.path) as worker:
            slot = worker.export_attempt_snapshot("A1")["slot_snapshot"]
            self.assertEqual((slot["slot_state"], slot["persisted_clock_high"]), ("unclaimed", AFTER))
            with self.assertRaisesRegex(SlotEngineError, "CLOCK_ROLLBACK"):
                worker.claim_slot("A1", "api", BEFORE)

    def test_inclusive_claim_is_durable_before_completion(self):
        self.store.claim_slot("A1", "api", END)
        with OperatorSlotStore(self.path) as worker:
            worker.observe_clock(LATER)
            with self.assertRaisesRegex(SlotEngineError, "ALREADY_ACCEPTED"):
                worker.claim_slot("A1", "api", LATER)
        self.assertEqual(self.attempt()["slot_snapshot"]["slot_state"], "claimed_in_progress")
        self.store.finish_slot("A1", returned=True)
        self.assertEqual(self.attempt()["slot_snapshot"]["slot_state"], "completed_executed")
        with self.assertRaisesRegex(SlotEngineError, "SLOT_NOT_IN_PROGRESS"):
            self.store.finish_slot("A1", returned=False)

    def test_queued_intake_is_not_acceptance(self):
        self.store.enqueue_ticket("A1", "api", "T", 3)
        self.assertFalse(self.attempt()["queue_entries"][0]["accepted"])
        self.store.close_intake("A1", "api")
        with self.assertRaisesRegex(SlotEngineError, "INTAKE_CLOSED"):
            self.store.enqueue_ticket("A1", "api", "new", 3)
        with self.assertRaisesRegex(SlotEngineError, "INTAKE_CLOSED"):
            self.store.claim_slot("A1", "api", BEFORE)
        with self.assertRaisesRegex(SlotEngineError, "TICKET_MISMATCH"):
            self.store.claim_slot("A1", "api", BEFORE, ticket_id="T", worker_generation=2)
        self.store.claim_slot("A1", "api", BEFORE, ticket_id="T", worker_generation=3)
        self.store.finish_slot("A1", returned=False)
        self.assertTrue(self.attempt()["queue_entries"][0]["accepted"])
        self.assertEqual(self.attempt()["slot_snapshot"]["slot_state"], "outcome_unknown")

    def test_shortest_ticket_limit_and_generation(self):
        register(self.store, "A2", ticket_expires_at=BEFORE)
        self.store.enqueue_ticket("A2", "api", "T", 3)
        self.store.exclude_generation("A2", "api", 3)
        with self.assertRaisesRegex(SlotEngineError, "GENERATION_EXCLUDED"):
            self.store.claim_slot("A2", "api", BEFORE, ticket_id="T", worker_generation=3)
        with self.assertRaisesRegex(SlotEngineError, "AUTHORITY_EXPIRED"):
            self.store.claim_slot("A2", "api", END, worker_generation=4)
        self.assertEqual(self.attempt()["slot_snapshot"]["persisted_clock_high"], END)

    def test_delayed_worker_uses_live_clock_without_faulting_other_attempts(self):
        register(self.store, "A2", ("queue_worker",), admission_expires_at=LIMIT, ticket_expires_at=END)
        register(self.store, "OTHER", admission_expires_at=LIMIT)
        self.store.observe_clock(BEFORE)
        self.store.enqueue_ticket("A2", "queue_worker", "ticket-A2", 7)
        self.store.observe_clock(AFTER)

        def live_clock():
            return LATER

        with OperatorSlotStore(self.path) as worker:
            with self.assertRaisesRegex(SlotEngineError, "AUTHORITY_EXPIRED"):
                worker.claim_slot("A2", "queue_worker", live_clock, worker_generation=7, ticket_id="ticket-A2")
        delayed = self.store.export_attempt_snapshot("A2")
        self.assertTrue(delayed["slot_snapshot"]["clock_monotonic_ok"])
        self.assertEqual(delayed["slot_snapshot"]["persisted_clock_high"], LATER)
        self.assertFalse(delayed["queue_entries"][0]["accepted"])
        report = assess_unused_expiry_handoff(bundle(delayed))
        self.assertEqual(report["attempt_assessments"][0]["authority_state"], "expired_unused_fenced")
        self.assertEqual(report["decision"], "proceed_transfer")
        self.store.claim_slot("OTHER", "api", live_clock)
        self.store.finish_slot("OTHER", returned=True)
        other = self.store.export_attempt_snapshot("OTHER")["slot_snapshot"]
        self.assertEqual(other["slot_state"], "completed_executed")
        self.assertTrue(other["clock_monotonic_ok"])

    def test_non_executable_and_lost_admission(self):
        for name, fields in (("deny", {"admission_outcome": "deny"}),
                             ("held", {"require_new_permit": True, "should_execute": False}),
                             ("missing", {"admission_status": "pending_reply_lost", "admission_outcome": "unknown"})):
            register(self.store, name, **fields)
            with self.assertRaisesRegex(SlotEngineError, "ADMISSION_NOT_EXECUTABLE"):
                self.store.claim_slot(name, "api", BEFORE)
        self.store.seal_route("missing", "api")
        self.assertTrue(assess_unused_expiry_handoff(bundle(
            self.store.export_attempt_snapshot("missing")))["should_dispatch"])

    def test_registration_cannot_replace_a_claim_or_rebind_operator(self):
        self.store.claim_slot("A1", "api", BEFORE)
        with self.assertRaisesRegex(SlotEngineError, "ATTEMPT_ALREADY_REGISTERED"):
            register(self.store, admission_expires_at=LIMIT)
        with self.assertRaisesRegex(SlotEngineError, "WRONG_OPERATOR"):
            OperatorSlotStore(self.path, operator_id="B")
        with self.assertRaisesRegex(SlotEngineError, "ALREADY_ACCEPTED"):
            self.store.seal_route("A1", "api")
        with self.assertRaisesRegex(SlotEngineError, "ALREADY_ACCEPTED"):
            self.store.exclude_generation("A1", "api", 0)

    def test_invalid_inputs_leave_store_unchanged(self):
        initial = self.attempt()
        for call in (lambda: self.store.observe_clock("bad"),
                     lambda: self.store.read_only_peek(None),
                     lambda: self.store.enqueue_ticket("A1", "api", "T", True),
                     lambda: self.store.finish_slot("A1", returned=1),
                     lambda: self.store.claim_slot("A1", "other", BEFORE)):
            with self.assertRaises(ValueError):
                call()
        self.assertEqual(self.attempt(), initial)

    def test_seal_prevents_future_claims_on_that_route_only(self):
        register(self.store, "A2", ("api", "web"))
        self.store.seal_route("A2", "api")
        with self.assertRaisesRegex(SlotEngineError, "ROUTE_SEALED"):
            self.store.claim_slot("A2", "api", BEFORE)
        self.store.claim_slot("A2", "web", BEFORE)

    def race(self, left, right):
        barrier = Barrier(2, timeout=10)

        def run(action):
            with OperatorSlotStore(self.path) as worker:
                barrier.wait()
                try:
                    action(worker)
                except SlotEngineError as exc:
                    return str(exc)
                return "ok"

        with ThreadPoolExecutor(2) as pool:
            return list(pool.map(run, (left, right)))

    def test_seal_and_claim_are_serialized(self):
        results = self.race(lambda db: db.seal_route("A1", "api"),
                            lambda db: db.claim_slot("A1", "api", BEFORE))
        self.assertIn(results, (["ok", "ROUTE_SEALED"], ["ALREADY_ACCEPTED", "ok"]))
        self.assertEqual(self.attempt()["routes"][0]["route_sealed"], results[0] == "ok")

    def test_generation_and_claim_are_serialized(self):
        results = self.race(lambda db: db.exclude_generation("A1", "api", 7),
                            lambda db: db.claim_slot("A1", "api", BEFORE, worker_generation=7))
        self.assertIn(results, (["ok", "GENERATION_EXCLUDED"], ["ALREADY_ACCEPTED", "ok"]))

    def test_only_one_worker_can_claim(self):
        def claim(db):
            db.claim_slot("A1", "api", END)
        self.assertCountEqual(self.race(claim, claim), ["ok", "ALREADY_ACCEPTED"])

    def test_concurrent_workers_sample_clock_under_write_lock(self):
        barrier = Barrier(4, timeout=10)
        ticks = count(1)

        def run():
            with OperatorSlotStore(self.path) as worker:
                def monotonic_clock():
                    self.assertTrue(worker.db.in_transaction)
                    return f"2027-01-01T10:00:00.{next(ticks):06d}Z"

                outcomes = []
                for _ in range(25):
                    barrier.wait()
                    worker.observe_clock(monotonic_clock)
                    try:
                        worker.claim_slot("A1", "api", monotonic_clock)
                    except SlotEngineError as exc:
                        outcomes.append(str(exc))
                    else:
                        outcomes.append("claimed")
                return outcomes

        with ThreadPoolExecutor(4) as pool:
            futures = [pool.submit(run) for _ in range(4)]
            outcomes = [result for future in futures for result in future.result()]
        self.assertCountEqual(outcomes, ["claimed"] + ["ALREADY_ACCEPTED"] * 99)
        slot = self.attempt()["slot_snapshot"]
        self.assertTrue(slot["clock_monotonic_ok"])
        self.assertEqual(slot["slot_state"], "claimed_in_progress")
        self.assertEqual(slot["persisted_clock_high"], "2027-01-01T10:00:00.000101Z")

    def test_clock_write_and_claim_are_serialized(self):
        results = self.race(lambda db: db.observe_clock(AFTER), lambda db: db.claim_slot("A1", "api", END))
        slot = self.attempt()["slot_snapshot"]
        self.assertEqual(slot["persisted_clock_high"], AFTER)
        self.assertIn((results, slot["slot_state"]), ((["ok", "ok"], "claimed_in_progress"),
                                                     (["ok", "CLOCK_ROLLBACK"], "unclaimed")))

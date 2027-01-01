"""Independent expectations for the fixed cases, semantic mutations and external interface."""

from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
# Mount the reader as a private package. Python caches its siblings under qualified names.
if "_vate_unused_expiry_handoff" not in sys.modules:
    _spec = spec_from_file_location("_vate_unused_expiry_handoff", HERE / "unused_expiry_handoff.py",
                                    submodule_search_locations=[str(HERE)])
    _reader = module_from_spec(_spec)
    _spec.loader.exec_module(_reader)
    sys.modules.setdefault(_spec.name, _reader)

from _vate_unused_expiry_handoff import handoff_comparison as hc
from _vate_unused_expiry_handoff.parity_vectors import A, D, R, S, T, edit, vectors
from _vate_unused_expiry_handoff.plain_ledger import ledger_inputs, plain_ledger_conventional, plain_ledger_full
from _vate_unused_expiry_handoff.run_examples import AFTER, BEFORE, END, examples
from _vate_unused_expiry_handoff import assess_unused_expiry_handoff as assess, decode, serialize

EXPECTED = (
    "proceed_retry", "PRIOR_ATTEMPT_AT_INCLUSIVE_BOUNDARY", "PRIOR_ATTEMPT_STILL_EXECUTABLE",
    "CLOCK_OBSERVATION_NOT_FENCED", "CLOCK_ROLLBACK_DETECTED", "PRIOR_SLOT_CLAIMED_IN_PROGRESS",
    "PRIOR_SLOT_OUTCOME_UNKNOWN", "proceed_recover", "INTAKE_CLOSED_BLOCKS_RECOVERY", "proceed_transfer",
    "proceed_transfer", "UNFENCED_ROUTE_REMAINS_OPEN", "proceed_transfer", "PRIOR_ATTEMPT_STILL_EXECUTABLE",
    "TARGET_KEY_REVOKED", "TARGET_INTENT_MISMATCH",
)


class ReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = hc.scenarios()["cases"]
        cls.vectors = vectors()

    def test_fixed_examples(self):
        for name, record in examples():
            raw = (HERE / "examples" / (name + ".json")).read_bytes()
            self.assertEqual(serialize(record), raw)
            self.assertEqual(assess(decode(raw)["input"]), record["assessment"])

    def test_semantic_vectors(self):
        for case in self.vectors["valid"]:
            with self.subTest(case=case["name"]):
                original = deepcopy(case["input"])
                self.assertEqual(assess(serialize(original)), case["expected"])
                self.assertEqual(assess(case["input"]), case["expected"])
                self.assertEqual(case["input"], original)
                full, _ = ledger_inputs(original)
                self.assertEqual(plain_ledger_full(full), case["expected"]["decision"])

    def test_route_matrix(self):
        self.assertEqual(len(self.vectors["matrix"]), 768)
        for case in self.vectors["matrix"]:
            full, _ = ledger_inputs(case["input"])
            self.assertEqual(plain_ledger_full(full), case["expected"]["decision"], case)

    def test_invalid_inputs(self):
        for case in self.vectors["invalid"]:
            with self.subTest(case=case["name"]), self.assertRaisesRegex(ValueError, "SCHEMA_INVALID"):
                assess(serialize(case["input"]))
        for raw in (b"\xff", b" " * (2**21) + b"{}", b"[" * 2000):
            with self.assertRaises(ValueError):
                assess(raw)

    def test_history_order_cannot_hide_live_authority(self):
        shadow = deepcopy(self.cases["U14"])
        for _ in range(2):
            shadow["prior_attempts"].reverse()
            report = assess(shadow)
            self.assertEqual(report["reason_codes"], ["PRIOR_ATTEMPT_STILL_EXECUTABLE"])
            self.assertEqual({r["attempt_id"]: r["cleared_for_successor"] for r in report["attempt_assessments"]},
                             {"A1": False, "A2": True})

    def test_later_fault_beats_prior_activity(self):
        case = edit(self.cases["U14"], **{"prior_attempts.1.slot_snapshot.clock_monotonic_ok": False})
        self.assertEqual(assess(case)["reason_codes"], ["CLOCK_ROLLBACK_DETECTED"])

    def test_taken_slot_never_clears(self):
        for state in ("claimed_in_progress", "completed_executed", "outcome_unknown"):
            case = edit(self.cases["U08"], **{S+"slot_state": state, S+"claimed_at": BEFORE,
                                            R+"route_sealed": True, S+"persisted_clock_high": AFTER})
            result = assess(case)
            self.assertFalse(result["should_dispatch"])
            self.assertEqual(result["recommended_next_step"], "review_existing_execution")

    def test_partial_ticket_and_route_coverage(self):
        case = edit(self.cases["U12"], **{A+"known_issued_ticket_ids": ["unobserved"]})
        self.assertEqual(assess(case)["reason_codes"], ["UNACCOUNTED_ISSUED_TICKET"])
        case["prior_attempts"][0]["routes"][1]["route_sealed"] = True
        self.assertTrue(assess(case)["should_dispatch"])

    def test_equal_timestamp_offsets_preserve_first_limit(self):
        case = edit(self.cases["U01"], **{A+"permit_expires_at": "2027-01-01T19:05:00+09:00",
                                         S+"persisted_clock_high": END})
        reading = assess(case)["attempt_assessments"][0]
        self.assertEqual(reading["effective_expires_at"], "2027-01-01T19:05:00+09:00")
        self.assertEqual(reading["authority_state"], "active_at_inclusive_boundary")

    def test_strict_local_types(self):
        for field, bad in ((T+"worker_generation", float("inf")), (T+"worker_generation", 7.0),
                           (S+"persisted_clock_high", None), (A+"routes", "api")):
            with self.assertRaises(ValueError):
                assess(edit(self.cases["U08"], **{field: bad}))

    def test_private_imports_from_file(self):
        original_path = sys.path.copy()
        names = ("unused_expiry_handoff", "slot_engine", "plain_ledger", "run_examples",
                 "handoff_comparison", "parity_vectors")
        occupied = {name: object() for name in names}

        def load(name):
            spec = spec_from_file_location("external_" + name, HERE / (name + ".py"))
            module = module_from_spec(spec)
            spec.loader.exec_module(module)
            return module

        with patch.dict(sys.modules, occupied):
            for key in list(sys.modules):
                if key == "_vate_unused_expiry_handoff" or key.startswith("_vate_unused_expiry_handoff."):
                    del sys.modules[key]
            engine = load("slot_engine")
            with engine.OperatorSlotStore() as store:
                self.assertEqual(store.observe_clock(BEFORE)["persisted_clock_high"], BEFORE)
            comparison = load("handoff_comparison")
            vectors_module = load("parity_vectors")
            self.assertIs(engine.instant, sys.modules["_vate_unused_expiry_handoff"].instant)
            self.assertIs(comparison.bundle, vectors_module.bundle)
            for name, original in occupied.items():
                self.assertIs(sys.modules[name], original)
            self.assertEqual(sys.path, original_path)

    def test_safe_path_scripts(self):
        # Python 3.10 release jobs can isolate the script directory only via -I.
        path_flag = "-P" if hasattr(sys.flags, "safe_path") else "-I"
        with tempfile.TemporaryDirectory() as cwd:
            for script, expected in (("run_examples.py", b"6 examples matched"),
                                     ("handoff_comparison.py", b"16 scenarios matched")):
                command = [sys.executable, path_flag, "-B", str(HERE / script), "--check"]
                output = subprocess.check_output(command, cwd=cwd)
                self.assertIn(expected, output)


class ComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.table = hc.scenarios()
        cls.report = hc.comparison(cls.table)

    def test_fixed_decisions(self):
        self.assertEqual(list(self.table["cases"]), [f"U{i:02}" for i in range(1, 17)])
        for name, expected in zip(self.table["cases"], EXPECTED, strict=True):
            with self.subTest(name=name):
                row = self.report["cases"][name]
                result = row["VATE"]
                decision = expected if expected.startswith("proceed_") else "block"
                self.assertEqual(result["decision"], decision)
                self.assertEqual(result["reason_codes"], [expected] if decision == "block" else [])
                self.assertEqual(result["should_dispatch"], decision != "block")
                self.assertEqual(row["L-Full"], decision)
        hc.fixed_files(HERE / "comparisons", {"scenarios.json": self.table, "expected-comparison.json": self.report})

    def test_conventional_observation_boundary(self):
        rows = self.report["cases"]
        self.assertEqual([k for k, v in rows.items() if v["L-Conventional"] != "block" and
                          not v["VATE"]["should_dispatch"]], ["U02", "U03", "U04", "U05", "U06", "U07", "U12"])
        self.assertEqual([k for k, v in rows.items() if v["L-Conventional"] == "block" and
                          v["VATE"]["should_dispatch"]], ["U10"])
        self.assertEqual(self.report["summary"]["L-Conventional"],
                         dict(match_count=8, proceed_count=11, block_count=5,
                              unsafe_proceed_count=7, unnecessary_stall_count=1))

    def test_event_projection_does_not_leak_slot_outcome(self):
        earlier, later = self.table["cases"]["U01"], self.table["cases"]["U06"]
        full1, limited1 = ledger_inputs(earlier)
        full2, limited2 = ledger_inputs(later)
        self.assertEqual(limited1, limited2)
        self.assertEqual(plain_ledger_conventional(limited1), plain_ledger_conventional(limited2))
        self.assertNotEqual(plain_ledger_full(full1), plain_ledger_full(full2))
        completed = edit(later, **{S+"slot_state": "completed_executed"})
        self.assertEqual(plain_ledger_conventional(ledger_inputs(completed)[1]), "block")

    def test_ledger_authenticates_the_projected_records(self):
        full, limited = ledger_inputs(deepcopy(self.table["cases"]["U10"]))
        with self.assertRaisesRegex(ValueError, "LEDGER_TAG_MISMATCH"):
            plain_ledger_conventional(full)
        full["events"]["history"][0]["observation"]["clock_monotonic_ok"] = False
        limited["events"]["candidate"]["intent"] = "0" * 64
        for reader, batch in ((plain_ledger_full, full), (plain_ledger_conventional, limited)):
            with self.assertRaisesRegex(ValueError, "LEDGER_TAG_MISMATCH"):
                reader(batch)

    def test_ledger_uses_key_intent_and_expiry_without_case_labels(self):
        for field, value in ((D+"runtime_key_status", "revoked"), (D+"offer_expires_at", END),
                             (D+"intent_digest", "0"*64)):
            full, limited = ledger_inputs(edit(self.table["cases"]["U11"], **{field: value}))
            self.assertEqual(plain_ledger_full(full), "block")
            self.assertEqual(plain_ledger_conventional(limited), "block")

    def test_unmanaged_route_blocks_recovery_in_both_ledgers(self):
        case = edit(self.table["cases"]["U08"], **{"job.unmanaged_external_route_possible": True})
        full, limited = ledger_inputs(case)
        self.assertEqual(plain_ledger_full(full), "block")
        self.assertEqual(plain_ledger_conventional(limited), "block")
        self.assertEqual(assess(case)["reason_codes"], ["UNMANAGED_EXTERNAL_ROUTE_OPEN"])
        accepted = edit(case, **{S+"slot_state": "claimed_in_progress", S+"claimed_at": BEFORE})
        self.assertEqual(assess(accepted)["recommended_next_step"], "review_existing_execution")

    def test_strict_comparison(self):
        results = hc.reader_results(self.report)
        for path, value in (("schema_version", "other"), ("cases.U02", ...), ("cases.U17", {}),
                            ("cases.U01.decision", True), ("cases.U01.extra", None),
                            ("cases.U02.reason_codes", ["A", "A"]), ("cases.U01.reason_codes", ["X\n"])):
            with self.subTest(path=path), self.assertRaises(ValueError):
                hc.compare(serialize(edit(results, **{path: value})), self.report)
        for raw in (serialize(results)+b"null", b'{"cases":0,'+serialize(results)[1:]):
            with self.assertRaises(ValueError):
                hc.compare(raw, self.report)

    def test_score_wrong_action_and_reason_separately(self):
        results = hc.reader_results(self.report)
        cases = results["cases"]
        cases["U01"]["decision"] = "block"
        cases["U02"]["decision"] = "proceed_retry"
        cases["U03"]["reason_codes"] = ["OTHER"]
        cases["U08"]["decision"] = "proceed_transfer"
        result = hc.compare(serialize(results), self.report)
        self.assertEqual(result["summary"], dict(match_count=13, proceed_count=5, block_count=11,
                         unsafe_proceed_count=2, unnecessary_stall_count=1, reason_difference_count=1))
        self.assertEqual(result["decisions"]["U08"], "unsafe_proceed")
        self.assertEqual(result["decisions"]["U01"], "unnecessary_stall")
        self.assertEqual(result["decisions"]["U03"], "match")
        self.assertEqual(list(result["differences"]), ["U01", "U02", "U03", "U08"])

    def test_external_cli(self):
        command = [sys.executable, "-I", "-B", "-S", str(HERE / "handoff_comparison.py")]
        with tempfile.TemporaryDirectory() as directory:
            inputs, results = (Path(directory) / name for name in ("input.json", "results.json"))
            subprocess.run([*command, "--inputs", inputs], check=True)
            self.assertEqual(inputs.read_bytes(), serialize(self.table))
            self.assertNotIn(b'"decision"', inputs.read_bytes())
            self.assertNotIn(b'"reason_codes"', inputs.read_bytes())
            self.assertNotEqual(subprocess.run([*command, "--inputs", inputs], capture_output=True).returncode, 0)
            results.write_bytes(subprocess.check_output(command))
            compare = [*command, "--compare", results]
            self.assertEqual(json.loads(subprocess.check_output(compare))["summary"]["match_count"], 16)
            changed = edit(decode(results.read_bytes()), **{"cases.U01.decision": "block"})
            results.write_bytes(serialize(changed))
            completed = subprocess.run(compare, capture_output=True)
            self.assertEqual(completed.returncode, 1)
            self.assertEqual(json.loads(completed.stdout)["summary"]["unnecessary_stall_count"], 1)
            self.assertEqual(results.read_bytes(), serialize(changed))

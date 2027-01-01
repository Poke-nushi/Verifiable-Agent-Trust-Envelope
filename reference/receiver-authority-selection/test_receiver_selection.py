"""Independent expectations for the portable reader, historical replay and ledger views."""

from copy import deepcopy
from hashlib import sha256
from importlib import import_module
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import ModuleType

HERE = Path(__file__).resolve().parent
# Resolve siblings from this directory even with isolated imports and safe paths.
_PACKAGE = "_vate_receiver_authority_selection_" + sha256(str(HERE).encode()).hexdigest()[:16]
if _PACKAGE not in sys.modules:
    sys.modules[_PACKAGE] = ModuleType(_PACKAGE)
    sys.modules[_PACKAGE].__path__ = [str(HERE)]

comparison = import_module(".selection_comparison", _PACKAGE)
parity = import_module(".parity_vectors", _PACKAGE)
ledgers = import_module(".plain_ledger", _PACKAGE)
reader = import_module(".receiver_selection", _PACKAGE)
fixtures = import_module(".run_examples", _PACKAGE)
assess = reader.assess_receiver_authority_selection
bundle = fixtures.bundle
replace_receipt = fixtures.replace_receipt
revise = fixtures.revise

CLI = str(HERE / "selection_comparison.py")
ISOLATED = [sys.executable, "-I", "-B", "-S"]
EXPECTED = (reader.SATISFIED, reader.SATISFIED, reader.MISSING, reader.MISSING, reader.WAIT,
            reader.AUTHORITY, reader.AUTHORITY, reader.AUTHORITY, reader.LINKAGE, reader.MISSING,
            reader.SATISFIED, reader.SATISFIED, reader.AUTHORITY, reader.LINKAGE, reader.HISTORY, reader.HISTORY)


class ReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = parity.vectors()

    def test_fixed_examples(self):
        for name, case in fixtures.examples().items():
            raw = (HERE / "examples" / name).read_bytes()
            self.assertEqual(fixtures.serialize(dict(input=case, assessment=assess(case))), raw)
            self.assertEqual(assess(fixtures.serialize(json.loads(raw)["input"])), json.loads(raw)["assessment"])

    def test_semantic_vectors(self):
        self.assertGreaterEqual(len(self.vectors["valid"]), 106)
        for row in self.vectors["valid"]:
            with self.subTest(row["name"]):
                original = deepcopy(row["input"])
                report = assess(row["input"])
                self.assertEqual(row["input"], original)
                self.assertEqual(report, row["expected"])
                self.assertEqual(assess(fixtures.serialize(original)), report)
                full, _ = ledgers.ledger_inputs(original)
                self.assertEqual(ledgers.plain_ledger_full(full), report["review_disposition"])
                if report["archive_integrity"]["ok"]:
                    ledger = full["records"]
                    _, receipts = reader.validate(original)
                    prior = ledger["history"][-1] if ledger["history"] else None
                    snapshot = ledgers._full_snapshot(ledger, receipts, ledger["rules"], prior, len(ledger["history"]) + 1)
                    self.assertEqual(snapshot, report)

    def test_conventional_receipt_windows(self):
        cases = {row["name"]: row["input"] for row in self.vectors["valid"]}
        for name, decision in (("inverted-admission", reader.LINKAGE), ("execution-after-issue", reader.LINKAGE),
                               ("window-equality", reader.SATISFIED), ("issued-after-arrival-1", reader.SATISFIED)):
            with self.subTest(name):
                _, conventional = ledgers.ledger_inputs(cases[name])
                self.assertEqual(ledgers.plain_ledger_conventional(conventional), decision)

    def test_invalid_inputs(self):
        self.assertGreaterEqual(len(self.vectors["invalid"]), 58)
        for row in self.vectors["invalid"]:
            for value in (row["input"], fixtures.serialize(row["input"])):
                with self.subTest(row["name"]), self.assertRaisesRegex(ValueError, "^SCHEMA_INVALID$"):
                    assess(value)
                with self.subTest(row["name"]), self.assertRaisesRegex(ValueError, "^SCHEMA_INVALID$"):
                    ledgers.ledger_inputs(value)

    def test_strict_wire(self):
        raw = reader.canonical_json_bytes(bundle())
        for value in (b"\xff", b" " * 2**21 + raw, b"\xef\xbb\xbf" + raw, b"[" * 2000,
                      b'{"receiver_id":"x",' + raw[1:], raw.replace(b'"revision":1', b'"revision":1.0'),
                      raw.replace(b'"revision":1', b'"revision":1e0'), raw.replace(b'"revision":1', b'"revision":NaN')):
            with self.assertRaisesRegex(ValueError, "^SCHEMA_INVALID$"):
                assess(value)

    def test_detached_signatures(self):
        self.assertGreaterEqual(len(self.vectors["crypto"]), 27)
        cases = {v["name"]: v["expected"] for v in self.vectors["crypto"]}
        self.assertEqual(cases["verified"]["status"], "verified")
        self.assertEqual(cases["verified"]["canonical_sha256"], cases["whitespace"]["canonical_sha256"])
        self.assertNotEqual(cases["verified"]["source_sha256"], cases["whitespace"]["source_sha256"])
        self.assertEqual(cases["tampered"]["status"], "invalid")
        self.assertEqual(cases["unknown"]["status"], "not_assessed")

    def test_no_report_aliases_and_history_replay(self):
        case = fixtures.late_arrival()
        original = deepcopy(case)
        report = assess(case)
        self.assertEqual(report["history_summary"]["previous_disposition"], reader.WAIT)
        self.assertEqual(report["history_summary"]["preserved_report_count"], 1)
        self.assertEqual(report["requirements"][-1]["timeliness"], "on_time")
        report["selection_snapshot"]["requirements"].clear()
        self.assertEqual(case, original)
        revise(case, 16)
        self.assertEqual(assess(case)["history_summary"]["preserved_report_count"], 2)
        case["prior_saved_reports"][0]["review_disposition"] = reader.SATISFIED
        self.assertEqual(assess(case)["archive_integrity"]["reason"], "HISTORICAL_REPORT_TAMPERED")

    def test_rehashing_does_not_replace_replay(self):
        case = fixtures.upgrade()
        old = case["prior_saved_reports"][0]
        old["selection_snapshot"]["evaluator_profile"] = "vate-receiver-eval-v2"
        old["selection_sha256"] = reader.sha(reader.canonical_json_bytes(old["selection_snapshot"]))
        case["current_revision"]["previous_report_sha256"] = reader.report_sha256(old)
        self.assertEqual(assess(case)["archive_integrity"]["reason"], "HISTORICAL_REPORT_TAMPERED")

    def test_cutoff_and_inventory_bind_prior(self):
        case = fixtures.late_arrival()
        case["deliveries"].reverse()
        self.assertEqual(assess(case)["review_disposition"], reader.HISTORY)
        case = fixtures.late_arrival()
        del case["deliveries"][1]
        with self.assertRaisesRegex(ValueError, "^SCHEMA_INVALID$"):
            assess(case)
        case["current_revision"]["included_delivery_count"] = len(case["deliveries"])
        self.assertEqual(assess(case)["archive_integrity"]["reason"], "HISTORICAL_REPORT_TAMPERED")

    def test_orthogonal_columns_and_precedence(self):
        case = bundle()
        grants = case["current_revision"]["authority_policy"]["grants"]
        del grants[1]
        replace_receipt(case, 1, 2, effective_request_hash=reader.sha(b"other"))
        result = assess(case)
        self.assertEqual(result["review_disposition"], reader.LINKAGE)
        row = result["requirements"][1]
        self.assertEqual(row["signature"]["status"], "verified")
        self.assertEqual(row["issuer_authority"]["status"], "denied")
        self.assertEqual(row["receipt_linkage"], "mismatch")
        case["deliveries"][1]["proof_jws"] = None
        self.assertEqual(assess(case)["review_disposition"], reader.LINKAGE)
        grants.clear()
        result = assess(case)
        self.assertEqual(result["requirements"][1]["linkage_reason"], "UNVERIFIED_ADMISSION_FOR_LINKAGE")
        self.assertEqual(result["review_disposition"], reader.AUTHORITY)

    def test_sender_hint_cannot_select(self):
        case = bundle()
        before = assess(case)
        case["deliveries"][0]["sender_hint"] = dict(claimed_issuer_id="other", candidate_requirement_id="B",
                                                   claimed_spki_der_base64="untrusted")
        self.assertEqual(assess(case), before)

    def test_private_imports_from_file(self):
        for name in ("receiver_selection", "plain_ledger", "run_examples", "selection_comparison", "parity_vectors"):
            spec = spec_from_file_location("unrelated_" + name, HERE / (name + ".py"))
            module = module_from_spec(spec)
            spec.loader.exec_module(module)
            self.assertEqual(module.HERE, HERE)
            self.assertIn(_PACKAGE + "." + name, sys.modules)

    def test_checkouts_have_separate_modules(self):
        with tempfile.TemporaryDirectory() as folder:
            other = Path(folder).resolve()
            for name in ("jcs_p256_stdlib", "receiver_selection", "plain_ledger", "run_examples",
                         "selection_comparison", "parity_vectors"):
                shutil.copyfile(HERE / (name + ".py"), other / (name + ".py"))
            spec = spec_from_file_location("another_checkout", other / "selection_comparison.py")
            module = module_from_spec(spec)
            spec.loader.exec_module(module)
            self.assertNotEqual(module._PACKAGE, _PACKAGE)
            try:
                self.assertIsNot(module.reader, reader)
                self.assertIs(module.ledgers.reader, module.reader)
                self.assertIs(module.fixtures.reader, module.reader)
                other_parity = import_module(".parity_vectors", module._PACKAGE)
                self.assertIs(other_parity.fixtures, module.fixtures)
                self.assertEqual(Path(module.reader.jcs.__file__).parent, other)
                self.assertEqual(module.reader.HERE, other)
            finally:
                for key in list(sys.modules):
                    if key == module._PACKAGE or key.startswith(module._PACKAGE + "."):
                        del sys.modules[key]

    def test_safe_path_scripts(self):
        for name in ("run_examples.py", "selection_comparison.py"):
            for flags in (["-I", "-B", "-S"], ["-B"]):
                subprocess.run([sys.executable, *flags, str(HERE / name), "--check"], check=True,
                               capture_output=True, env=dict(os.environ, PYTHONSAFEPATH="1"))


class ComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = comparison.scenarios()
        cls.results = comparison.comparison(cls.cases)

    def test_fixed_decisions(self):
        for i, decision in enumerate(EXPECTED, 1):
            row = self.results["cases"][f"R{i:02}"]
            self.assertEqual(row["VATE"]["review_disposition"], decision)
            self.assertEqual(row["L-Full"], decision)
            conventional = decision if i in (8, 9, 14) else reader.SATISFIED
            self.assertEqual(row["L-Conventional"], conventional)
        self.assertEqual(self.results["summary"]["L-Conventional"],
                         dict(match_count=7, false_satisfaction_count=9, unnecessary_hold_count=0))
        for file, obj in (("scenarios", self.cases), ("expected-comparison", self.results)):
            self.assertEqual((HERE / "comparisons" / (file + ".json")).read_bytes(), fixtures.serialize(obj))

    def test_baseline_projections_and_tags(self):
        full, limited = ledgers.ledger_inputs(self.cases["cases"]["R15"])
        self.assertEqual(set(limited["records"]), {"keys", "evaluator", "submissions"})
        for submission in limited["records"]["submissions"]:
            self.assertEqual(set(submission), {"text", "proof"})
        self.assertIn("history", full["records"])
        full["records"]["history"].clear()
        limited["records"]["submissions"].clear()
        for reader, batch in ((ledgers.plain_ledger_full, full), (ledgers.plain_ledger_conventional, limited)):
            with self.assertRaisesRegex(ValueError, "LEDGER_TAG_MISMATCH"):
                reader(batch)

    def test_strict_comparison(self):
        expected = comparison.reader_results(self.results)
        for field, value in (("extra", True), ("report_sha256", "a"*64+"\n"), ("review_disposition", False)):
            altered = deepcopy(expected)
            altered["cases"]["R01"][field] = value
            with self.assertRaises(ValueError):
                comparison.compare(fixtures.serialize(altered), self.results)
        for value in (b'{"cases":{},' + fixtures.serialize(expected)[1:], b'{}', b'[]', b'\xff'):
            with self.assertRaises(ValueError):
                comparison.compare(value, self.results)
        altered = deepcopy(expected)
        altered["cases"]["R15"]["report_sha256"] = "a" * 64
        diff = comparison.compare(fixtures.serialize(altered), self.results)
        self.assertEqual(diff["match_count"], 15)
        self.assertEqual(list(diff["differences"]), ["R15"])

    def test_external_cli(self):
        with tempfile.TemporaryDirectory() as folder:
            inputs, output = Path(folder) / "inputs.json", Path(folder) / "results.json"
            subprocess.run([*ISOLATED, CLI, "--inputs", str(inputs)], check=True)
            self.assertEqual(inputs.read_bytes(), fixtures.serialize(self.cases))
            output.write_bytes(subprocess.check_output([*ISOLATED, CLI]))
            self.assertEqual(json.loads(subprocess.check_output([*ISOLATED, CLI, "--compare", str(output)])),
                             dict(match_count=16, differences={}))
            output.write_bytes(inputs.read_bytes())
            failed = subprocess.run([*ISOLATED, CLI, "--compare", str(output)], capture_output=True)
            self.assertNotEqual(failed.returncode, 0)


if __name__ == "__main__":
    unittest.main()

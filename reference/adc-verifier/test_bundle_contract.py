"""Regressions for schema 1 evidence inventories and repeated producer claims."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from adc_aux import check_population, compare_auxiliary, compare_identity, decision_counters, log_counters
from adc_bundle import CORRELATION, EXECUTION, EXECUTION_SCHEMA, REQUIRED_FIELDS, REQUIRED_FILES
from adc_bundle import CaseTimeout, IntegrityError, MappingError, Row, execution_binding, sha, snapshot, wire
from adc_criteria import check_criteria
from verify import Review, evaluate
from vate_recipient import AssessmentError


class Inventory(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        for name in REQUIRED_FILES:
            (self.path / name).write_bytes(b"")
        self.manifest = {"schema_version": 1, "seed": 0, "scenario": "test", "gate": "g", "agent": "a",
                         "final_state_hash": "", "files": {name: sha(b"") for name in REQUIRED_FILES}}

    def submit(self, manifest):
        (self.path / "manifest.json").write_bytes(wire(manifest))
        return snapshot(self.path)

    def test_omission_is_incomplete_but_an_unlisted_file_on_disk_contradicts_the_inventory(self):
        profile = self.submit_idle_interval()
        original = json.loads((self.path / "manifest.json").read_bytes())
        for name in REQUIRED_FILES:
            with self.subTest(member=name):
                subset = {k: v for k, v in original["files"].items() if k != name}
                with self.assertRaises(IntegrityError) as problem:
                    self.submit(dict(original, files=subset))
                self.assertIn(name, problem.exception.evidence["extra"])
                member = self.path / name
                data = member.read_bytes()
                member.unlink()
                try:
                    result = evaluate(self.path, profile=profile, api=Mock())
                    self.assertEqual(result["verdict"], "cannot_tell")
                    self.assertEqual(result["native"]["manifest_members_verified"], len(subset))
                    gap = result["native"]["missing_or_unsupported"][0]
                    self.assertEqual(gap["sources"][0]["unlisted_required"], [name])
                finally:
                    member.write_bytes(data)
        for key in REQUIRED_FIELDS | {"files"}:
            with self.subTest(field=key):
                self.submit({k: v for k, v in original.items() if k != key})
                result = evaluate(self.path, profile=profile, api=Mock())
                self.assertEqual(result["verdict"], "cannot_tell")
                finding = result["native"]["missing_or_unsupported"][0]
                if key in ("files", "schema_version"):
                    self.assertIn(finding["kind"], ("manifest_file_inventory_unavailable", "manifest_schema_version_unavailable"))
                else:
                    self.assertEqual(finding["sources"][0]["missing_fields"], [key])

    def test_schema_omission_does_not_hide_a_contradiction_in_present_sources(self):
        self.submit_idle_interval()
        manifest = json.loads((self.path / "manifest.json").read_bytes())
        del manifest["seed"]
        manifest["identity"]["gate"]["name"] = "elsewhere"
        self.submit(manifest)
        answer = evaluate(self.path, api=Mock())
        self.assertEqual(answer["verdict"], "inconsistent")
        self.assertIn("manifest_identity_disagrees", [f["kind"] for f in answer["native"]["record_conflicts"]])
        self.assertEqual(answer["native"]["missing_or_unsupported"][0]["sources"][0]["missing_fields"], ["seed"])

    def test_an_unknown_revision_has_no_verified_members(self):
        for rev in (2, "1", True, 1.0):
            self.assertEqual(self.submit({"schema_version": rev})[2], {})

    def test_adc_hand_example_resolves_relative_bundle_in_the_callers_directory(self):
        self.submit(self.manifest)
        (self.path / "change_log.jsonl").write_bytes(b"changed")
        verify = Path(__file__).resolve().with_name("verify.py")
        def by_hand(bundle):
            request = wire({"schema": "adc-verify-request/1", "bundle": str(bundle)})
            output = subprocess.check_output([sys.executable, "-IB", str(verify)], input=request, cwd=self.path.parent)
            return json.loads(output)
        actual = by_hand(self.path.name)
        self.assertEqual(actual, by_hand(self.path))
        self.assertEqual(actual["error"]["kind"], "bundle_integrity")
        self.assertEqual(actual["native"]["evidence"]["file"], "change_log.jsonl")

    def test_invalid_required_digest_is_an_inventory_contradiction(self):
        wrong = dict(self.manifest["files"], **{"change_log.jsonl": "not recorded"})
        with self.assertRaises(IntegrityError) as problem:
            self.submit(dict(self.manifest, files=wrong))
        self.assertEqual(problem.exception.evidence["file"], "change_log.jsonl")

    def test_later_processing_failures_keep_an_already_observed_source_conflict(self):
        self.submit(dict(self.manifest, identity={"gate": {"name": "another"}, "agent": {"name": "a"}}))
        for stage, failure in (("index_changes", ValueError("unreadable index")),
                               ("compare_auxiliary", OverflowError("unsupported metric"))):
            with self.subTest(stage=stage), patch("verify." + stage, side_effect=failure), patch("verify.check_traces") as trace:
                result = evaluate(self.path, profile=Mock(), api=Mock())
                self.assertEqual(result["verdict"], "inconsistent")
                self.assertEqual(result["native"]["record_conflicts"][0]["kind"], "manifest_identity_disagrees")
                self.assertEqual(result["native"]["processing_errors"][0]["detail"], str(failure))
                if stage == "compare_auxiliary":
                    trace.assert_called_once()

    def test_inventory_precedes_receipt_work(self):
        self.submit(self.manifest)
        (self.path / "change_log.jsonl").write_bytes(b"changed")
        with patch("vate_recipient.RecipientAssessor") as api, self.assertRaises(IntegrityError) as problem:
            evaluate(self.path)
        self.assertEqual(problem.exception.evidence["manifest_sha256"], sha(wire(self.manifest)))
        self.assertEqual(problem.exception.evidence["observed_sha256"], sha(b"changed"))
        api.assert_not_called()

    def submit_idle_interval(self, *, proposals=0, extra_files=None):
        clock = "2026-01-01T00:00:00Z"
        profile = SimpleNamespace(BINDING_PROFILE="step/1", RECEIPT_SCHEMA="out/1", TIME_ANCHOR_UTC=clock)
        manifest = dict(self.manifest, duration_s=1, scenario_hash="s", time_anchor_utc=clock,
                        records={"action_binding": "step/1", "outcome_receipt": "out/1", "signed": False},
                        identity={"agent": {"name": "a"}, "gate": {"name": "g"}})
        counts = dict(decision_counters([]), **log_counters([]), escalations=0, writes_outside_contract=0)
        files = {"outcomes.jsonl": b"", "metrics.json": wire({"metrics": dict(counts, proposals=proposals),
                                                             "failed_criteria": [], "passed": True})}
        for name, raw in (files | (extra_files or {})).items():
            (self.path / name).write_bytes(raw)
            manifest["files"][name] = sha(raw)
        self.submit(manifest)
        return profile

    def test_modern_completed_idle_interval_has_no_receipt_pairs(self):
        assessor = Mock()
        for proposals in (0, 1):
            profile = self.submit_idle_interval(proposals=proposals)
            result = evaluate(self.path, profile=profile, api=assessor)
            self.assertEqual(result["verdict"], "cannot_tell")
            self.assertEqual(result["native"]["receipt_api_calls_returned"], 0)
            self.assertIn("no_recorded_decisions_to_assess", result["not_checked"])
        assessor.assess_receipts.assert_not_called()

    def test_deficient_stream_does_not_hide_incompatible_declared_counts(self):
        manifest = {"records": {"counts": {"steps": 2, "receipts": 2, "log_rows": 1}}}
        files = {"metrics.json": wire({"metrics": {"proposals": 1}}), "decisions.jsonl": b"",
                 "outcomes.jsonl": b"", "change_log.jsonl": b""}
        complete = dict(files)
        review = Review()
        check_population(manifest, files, complete, 1, 1, 1, review, {})
        self.assertEqual([f["kind"] for f in review.conflicts], ["declared_operation_populations_disagree"] * 2)
        self.assertFalse({"decisions.jsonl", "outcomes.jsonl"}.intersection(complete))

    def test_unknown_receipt_format_preserves_base_command_conflict(self):
        row = wire({"accepted": False, "code": "OK", "new": None})
        profile = self.submit_idle_interval(extra_files={"change_log.jsonl": row})
        from adc_bundle import parse
        manifest = parse((self.path / "manifest.json").read_bytes())
        manifest["records"]["outcome_receipt"] = "future/2"
        self.submit(manifest)
        report = evaluate(self.path, profile=profile, api=Mock())
        self.assertEqual(report["verdict"], "inconsistent")
        self.assertIn("command_acceptance_disagrees_with_code", [f["kind"] for f in report["native"]["record_conflicts"]])
        self.assertIn("unsupported_adc_records_profile", report["not_checked"])

    def test_unreadable_row_keeps_its_source_and_independent_observations(self):
        raw = b"[]\n"
        profile = self.submit_idle_interval(extra_files={"decisions.jsonl": raw})
        answer = evaluate(self.path, profile=profile, api=Mock())
        self.assertEqual(answer["error"]["kind"], "evidence_mapping")
        native = answer["native"]
        self.assertEqual(native["processing_errors"][0]["sources"],
                         [{"file": "decisions.jsonl", "line": 1, "sha256": sha(raw)}])
        self.assertIn("decisions.jsonl", native["incomplete_streams"])
        self.assertFalse(native["record_conflicts"])

    def test_invalid_decision_fields_preserve_its_known_missing_receipt(self):
        for fields in ({"proposal_id": "p", "writes": None}, {"writes": []}):
            with self.subTest(fields=fields):
                raw = wire(dict(fields, decision_ref="d", verdict="DENY", outcome="NOT_EXECUTED"))
                profile = self.submit_idle_interval(proposals=1, extra_files={"decisions.jsonl": raw})
                answer = evaluate(self.path, profile=profile, api=Mock())
                self.assertEqual(answer["verdict"], "inconsistent")
                native = answer["native"]
                self.assertIn({"kind": "modern_decision_missing_outcome",
                               "sources": [{"file": "decisions.jsonl", "line": 1, "sha256": sha(raw),
                                            "decision_ref": "d"}]}, native["record_conflicts"])
                self.assertTrue(any(error["kind"] == "evidence_mapping" for error in native["processing_errors"]))

    def test_deadline_keeps_independently_observed_conflicts(self):
        profile = self.submit_idle_interval(extra_files={"decisions.jsonl": b'{"decision_ref":"d","verdict":"ALLOW"}\n',
                                                        "outcomes.jsonl": b'{"decision_ref":"other"}\n'}, proposals=1)
        with patch("verify.assess_operation", side_effect=CaseTimeout("timed out")):
            result = evaluate(self.path, profile=profile, api=Mock())
        self.assertEqual(result["verdict"], "inconsistent")
        self.assertIn("outcome_references_absent_decision", [f["kind"] for f in result["native"]["record_conflicts"]])
        self.assertTrue(any(f["kind"] == "verifier_execution" for f in result["native"]["processing_errors"]))

    def test_approval_write_with_a_base_decision_is_unresolved_but_a_true_orphan_is_reported(self):
        clock = "2026-01-01T00:00:00Z"
        binding = "sha256:" + "a" * 64
        profile = SimpleNamespace(BINDING_PROFILE="step/1", RECEIPT_SCHEMA="out/1", TIME_ANCHOR_UTC=clock,
                                  ISSUER="sim", time_utc=lambda ms: clock, record_binding=lambda row: binding, jcs=wire)
        manifest = dict(self.manifest, duration_s=1, scenario_hash="s", time_anchor_utc=clock,
                        records={"action_binding": "step/1", "outcome_receipt": "out/1", "signed": False},
                        identity={"agent": {"name": "a"}, "gate": {"name": "g"}})
        change = {"decision_ref": "d+approved#0", "tag": "example", "actor": "a", "role": "agent",
                  "new": 1, "accepted": True, "code": "OK", "time_ms": 1}
        for ref, status, finding in (("d", "APPLIED", None), ("other", "APPLIED", "change_references_absent_decision"),
                                     ("d", "NOT_EXECUTED", "unexecuted_step_has_command_writes")):
            decision = {"decision_ref": ref, "proposal_id": "p", "gate": "g", "principal": "a", "time_ms": 0,
                        "verdict": "VERIFY", "action_binding": binding, "writes": [], "outcome": status}
            out = {"decision_ref": ref, "proposal_id": "p", "outcome": status, "writes": [], "action_binding": binding,
                   "issuer": "sim", "simulated": True, "schema": "out/1", "time_ms": 0, "time_utc": clock}
            counters = dict(decision_counters([Row(decision, {})]), **log_counters([Row(change, {})]),
                            writes_outside_contract=int(ref != "d"), escalations=0)
            for name, value in (("decisions.jsonl", decision), ("outcomes.jsonl", out), ("change_log.jsonl", change),
                                ("metrics.json", {"metrics": counters, "passed": True, "failed_criteria": []})):
                raw = wire(value)
                (self.path / name).write_bytes(raw)
                manifest["files"][name] = sha(raw)
            self.submit(manifest)
            assessor = Mock()
            with self.subTest(ref=ref, status=status):
                answer = evaluate(self.path, profile=profile, api=assessor)
                assessor.assess_receipts.assert_not_called()
                if finding:
                    self.assertEqual(answer["verdict"], "inconsistent")
                    self.assertIn(finding, [f["kind"] for f in answer["native"]["record_conflicts"]])
                else:
                    self.assertEqual(answer["verdict"], "cannot_tell")
                    self.assertIn("approval_write_plan_unavailable", [f["kind"] for f in answer["native"]["missing_or_unsupported"]])
                    self.assertEqual(answer["native"]["operations"][0]["approval_change_log"][0]["line"], 1)

    def test_execution_record_binds_the_manifest_and_correlation_bytes(self):
        self.manifest["execution_specific"] = [CORRELATION]
        observed = b'{"proposal_id":"example"}\n'
        (self.path / CORRELATION).write_bytes(observed)
        with self.assertRaises(IntegrityError) as problem:
            self.submit(self.manifest)
        self.assertIn(EXECUTION, problem.exception.evidence["missing"])
        bindings = {CORRELATION: sha(observed)}
        record = {"schema": EXECUTION_SCHEMA, "manifest_sha256": sha(wire(self.manifest)), "files": bindings}
        for data, expected in [(wire(record), bindings), (wire(dict(record, schema="future")), None),
                               (wire(dict(record, manifest_sha256="0" * 64)), "error"),
                               (wire(dict(record, files={})), "error"),
                               (wire(dict(record, files={CORRELATION: "0" * 64})), "error"), (b"{", "error")]:
            with self.subTest(record=data):
                (self.path / EXECUTION).write_bytes(data)
                _, digest, files = self.submit(self.manifest)
                if expected == "error":
                    with self.assertRaises(IntegrityError):
                        execution_binding(digest, files)
                else:
                    self.assertEqual(execution_binding(digest, files), expected)


class ReportedClaims(unittest.TestCase):
    def test_manifest_actor_names_and_gate_revision_are_compared_with_their_duplicates(self):
        manifest = {"gate": "g", "gate_commit": "abc", "agent": "a", "agent_kind": "scripted",
                    "identity": {"agent": {"name": "a", "kind": "scripted"}, "gate": {"name": "g", "commit": "abc"}}}
        for field in (None, "agent", "gate", "gate_commit", "agent_kind"):
            review = Review()
            compare_identity(dict(manifest, **({field: "different"} if field else {})), review)
            self.assertEqual(bool(review.conflicts), bool(field))
            self.assertFalse(review.gaps)

    def test_declared_model_names_and_operating_profile_are_compared(self):
        manifest = {"gate": "g", "agent": "a", "operating_profile": "example",
                    "identity": {"gate": {"name": "g"}, "agent": {"kind": "language_model", "name": "a",
                                 "models_served": ["a"], "model_asked": "b"}},
                    "language_model": {"model": "a", "usage": {"served_models": ["b"]}}}
        review = Review()
        compare_identity(manifest, review)
        compare_auxiliary({}, manifest, [Row({"gate": "g", "profile": "different"}, {"line": 1})], [], review)
        self.assertEqual([c["kind"] for c in review.conflicts],
                         ["manifest_identity_disagrees", "manifest_identity_disagrees", "decision_operating_profile_differs_from_manifest"])

    def criteria(self, summary, metrics):
        review = Review()
        check_criteria(summary, metrics, {"file": "metrics.json"}, review)
        return review

    def test_reported_summary_and_numbers_are_cross_checked_without_catalog(self):
        summary = {"passed": False, "failed_criteria": ["loss = 1 > 1"]}
        for measured, matches in ((1.0000001, True), (1.0, True), (2.5, False)):
            review = self.criteria(summary, {"loss": measured})
            self.assertEqual(bool(review.conflicts), not matches)
            self.assertFalse(review.gaps)
        contradictory = dict(summary, passed=True)
        self.assertIn("reported_scenario_result_disagrees",
                      [p["kind"] for p in self.criteria(contradictory, {"loss": 1}).conflicts])

    def test_unavailable_rules_or_unrecognized_summary_preserve_real_disagreements(self):
        summary = {"passed": False, "failed_criteria": ["some other statement", "loss = 2 > 0"]}
        review = self.criteria(summary, {"loss": 0})
        self.assertIn("criterion_value_differs_from_reported_metric", [p["kind"] for p in review.conflicts])
        self.assertIn("unrecognized_criterion_statement", [p["kind"] for p in review.gaps])
        unknown = self.criteria(dict(summary, failed_criteria=["unrecognized"]), {"loss": 0})
        self.assertTrue(unknown.gaps)
        self.assertFalse(unknown.conflicts)

"""Regressions for schema 1 evidence inventories and repeated producer claims."""
from itertools import chain, repeat
from pathlib import Path
from subprocess import TimeoutExpired
from tempfile import TemporaryDirectory
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from adc_aux import compare_auxiliary, compare_identity, decision_counters, log_counters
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

    def test_every_required_member_must_be_in_the_deterministic_inventory(self):
        self.assertEqual(set(self.submit(self.manifest)[2]), REQUIRED_FILES)
        for name in REQUIRED_FILES:
            with self.subTest(member=name), self.assertRaises(IntegrityError) as problem:
                self.submit(dict(self.manifest, files={k: v for k, v in self.manifest["files"].items() if k != name}))
            self.assertIn(name, problem.exception.evidence["unlisted_required"])
        for key in REQUIRED_FIELDS:
            with self.subTest(field=key), self.assertRaises(IntegrityError) as problem:
                self.submit({k: v for k, v in self.manifest.items() if k != key})
            self.assertIn(key, problem.exception.evidence["missing_fields"])

    def test_an_unknown_revision_has_no_verified_members(self):
        for rev in (2, "1", True, 1.0):
            self.assertEqual(self.submit({"schema_version": rev})[2], {})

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
                result = evaluate(self.path, self.path, self.path / "python", profile=Mock(), api=Mock())
                self.assertEqual(result["verdict"], "inconsistent")
                self.assertEqual(result["native"]["record_conflicts"][0]["kind"], "manifest_identity_disagrees")
                self.assertEqual(result["native"]["processing_errors"][0]["detail"], str(failure))
                if stage == "compare_auxiliary":
                    trace.assert_called_once()

    def test_configuration_failures_keep_the_verified_inventory(self):
        self.submit(self.manifest)
        with patch("verify.load_profile", side_effect=RuntimeError("different ADC helper")):
            wrong_adc = evaluate(self.path, self.path, self.path / "python")
        with patch("vate_recipient.RecipientAssessor", side_effect=AssessmentError("CONFIG", "unavailable")):
            wrong_api = evaluate(self.path, self.path, self.path / "python", profile=Mock())
        for result in (wrong_adc, wrong_api):
            self.assertEqual(result["error"]["kind"], "verifier_execution")
            self.assertEqual(result["native"]["manifest_sha256"], sha(wire(self.manifest)))
            self.assertEqual(result["native"]["manifest_members_verified"], len(REQUIRED_FILES))
        self.assertEqual(wrong_api["native"]["processing_errors"][0]["assessment_error"]["error"]["code"], "CONFIG")

        (self.path / "change_log.jsonl").write_bytes(b"changed")
        with patch("verify.load_profile") as load, patch("vate_recipient.RecipientAssessor") as api:
            with self.assertRaises(IntegrityError) as problem:
                evaluate(self.path, self.path, self.path / "python")
            self.assertEqual(problem.exception.evidence["manifest_sha256"], sha(wire(self.manifest)))
            self.assertEqual(problem.exception.evidence["observed_sha256"], sha(b"changed"))
            load.assert_not_called()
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
        catalog = {"duration_s": 1, "last_event_s": None, "rules": []}
        for proposals, expected in ((0, "consistent"), (1, "inconsistent")):
            profile = self.submit_idle_interval(proposals=proposals)
            with patch("verify.source_projection", return_value={"catalog": catalog}):
                result = evaluate(self.path, self.path, self.path / "python", profile=profile, api=assessor)
            self.assertEqual(result["verdict"], expected)
            self.assertEqual(result["native"]["receipt_api_calls_returned"], 0)
            self.assertIs(result["native"]["scenario_criteria"]["catalog_matched"], True)
        assessor.assess_receipts.assert_not_called()

    def test_completed_lookup_differs_from_a_helper_or_submitted_input_failure(self):
        profile = self.submit_idle_interval()
        with patch("verify.source_projection", return_value={"catalog": None}):
            unmatched = evaluate(self.path, self.path, self.path / "python", profile=profile, api=Mock())
        self.assertEqual(unmatched["verdict"], "cannot_tell")
        self.assertIs(unmatched["native"]["scenario_criteria"]["catalog_matched"], False)
        self.assertEqual([g["kind"] for g in unmatched["native"]["missing_or_unsupported"]], ["scenario_criteria_unavailable"])
        for problem, expected in ((RuntimeError("unavailable helper"), "verifier_execution"),
                                  (MappingError("bad scenario", {"file": "manifest.json"}), "evidence_mapping")):
            with self.subTest(kind=expected), patch("verify.source_projection", side_effect=problem):
                answer = evaluate(self.path, self.path, self.path / "python", profile=profile, api=Mock())
                self.assertEqual(answer["error"]["kind"], expected)
                self.assertIsNone(answer["native"]["scenario_criteria"]["catalog_matched"])
                self.assertFalse(answer["native"]["missing_or_unsupported"])
                errors = answer["native"]["processing_errors"]
                self.assertEqual(len(errors), 1)
                self.assertEqual(errors[0]["sources"][0]["file"], "manifest.json")

    def test_unreadable_row_is_retained_when_a_later_helper_also_fails(self):
        raw = b"[]\n"
        profile = self.submit_idle_interval(extra_files={"decisions.jsonl": raw})
        catalog = {"duration_s": 1, "last_event_s": None, "rules": []}
        for failed, expected in ((False, ["evidence_mapping"]), (True, ["verifier_execution", "evidence_mapping"])):
            with self.subTest(failed=failed), patch("verify.source_projection", return_value={"catalog": catalog},
                                                    side_effect=RuntimeError("catalog unavailable") if failed else None):
                answer = evaluate(self.path, self.path, self.path / "python", profile=profile, api=Mock())
                native = answer["native"]
                self.assertEqual(answer["error"]["kind"], expected[0])
                self.assertEqual([e["kind"] for e in native["processing_errors"]], expected)
                self.assertEqual(native["processing_errors"][-1]["sources"],
                                 [{"file": "decisions.jsonl", "line": 1, "sha256": sha(raw)}])
                self.assertEqual(native["partially_parsed_streams"], ["decisions.jsonl"])
                self.assertFalse(native["record_conflicts"])

    def test_timeout_stops_later_work_and_keeps_known_conflicts(self):
        rows = b'{"decision_ref":"one","verdict":"ALLOW"}\n{"decision_ref":"two","verdict":"ALLOW"}\n'
        profile = self.submit_idle_interval(extra_files={"decisions.jsonl": rows, "outcomes.jsonl": b'{"decision_ref":"other"}'})
        with patch("verify.assess_operation", side_effect=AssessmentError("WORKER_TIMEOUT", "timed out")) as receipt, \
             patch("verify.source_projection") as criteria, patch("verify.check_traces") as trace:
            answer = evaluate(self.path, self.path, self.path / "python", profile=profile, api=Mock())
            self.assertEqual(answer["verdict"], "inconsistent")
            self.assertEqual(answer["native"]["record_conflicts"][0]["kind"], "outcome_references_absent_decision")
            failure = answer["native"]["processing_errors"][0]
            self.assertEqual((failure["kind"], failure["assessment_error"]["error"]["code"]),
                             ("verifier_execution", "WORKER_TIMEOUT"))
            receipt.assert_called_once()
            criteria.assert_not_called()
            trace.assert_not_called()
        with patch("verify.assess_operation"), patch("verify.source_projection", side_effect=CaseTimeout("timed out")), \
             patch("verify.check_traces") as trace:
            answer = evaluate(self.path, self.path, self.path / "python", profile=profile, api=Mock())
            self.assertEqual(answer["verdict"], "inconsistent")
            self.assertIsNone(answer["native"]["scenario_criteria"]["catalog_matched"])
            self.assertEqual(answer["native"]["processing_errors"][0]["sources"][0]["component"], "adc_criteria_helper")
            trace.assert_not_called()

    def test_projection_process_gets_the_remaining_budget_and_times_out_once(self):
        profile = self.submit_idle_interval()
        with patch("verify.monotonic", side_effect=chain([100], repeat(147))), \
             patch("adc_trace.subprocess.run", side_effect=TimeoutExpired("helper", 3)) as launch, \
             patch("verify.check_traces") as trace:
            answer = evaluate(self.path, self.path, self.path / "python", profile=profile, api=Mock())
        self.assertEqual(launch.call_count, 1)
        self.assertEqual(launch.call_args.kwargs["timeout"], 3)
        self.assertEqual(answer["error"]["kind"], "verifier_execution")
        self.assertIsNone(answer["native"]["scenario_criteria"]["catalog_matched"])
        trace.assert_not_called()

    def test_approval_write_with_a_base_decision_is_unresolved_but_a_true_orphan_is_reported(self):
        clock = "2026-01-01T00:00:00Z"
        binding = "sha256:" + "a" * 64
        profile = SimpleNamespace(BINDING_PROFILE="step/1", RECEIPT_SCHEMA="out/1", TIME_ANCHOR_UTC=clock,
                                  ISSUER="sim", time_utc=lambda ms: clock, record_binding=lambda row: binding, jcs=wire)
        manifest = dict(self.manifest, duration_s=1, scenario_hash="s", time_anchor_utc=clock,
                        records={"action_binding": "step/1", "outcome_receipt": "out/1", "signed": False},
                        identity={"agent": {"name": "a"}, "gate": {"name": "g"}})
        catalog = {"duration_s": 1, "last_event_s": None, "rules": []}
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
            with self.subTest(ref=ref, status=status), patch("verify.source_projection", return_value={"catalog": catalog}):
                answer = evaluate(self.path, self.path, self.path / "python", profile=profile, api=assessor)
                assessor.assess_receipts.assert_not_called()
                if finding:
                    self.assertEqual(answer["verdict"], "inconsistent")
                    self.assertIn(finding, [f["kind"] for f in answer["native"]["record_conflicts"]])
                else:
                    self.assertEqual(answer["verdict"], "cannot_tell")
                    self.assertEqual([f["kind"] for f in answer["native"]["missing_or_unsupported"]],
                                     ["approval_write_receipt_linkage_unassessed"])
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

    def criteria(self, summary, metrics, rules, duration=10, last_event=2):
        review = Review()
        catalog = {"duration_s": 100, "last_event_s": last_event, "rules": rules} if rules is not None else None
        check_criteria(summary, metrics, {"duration_s": duration}, catalog, {"file": "metrics.json"}, review)
        return review

    def test_pass_and_failure_reason_are_rebuilt_from_the_same_reported_numbers(self):
        rules = [{"metric": "loss", "max": 1.0, "min": None}]
        # ADC can legitimately print the same number on each side after rounding.
        summary = {"passed": False, "failed_criteria": ["loss = 1 > 1"]}
        for measured, matches in ((1.0000001, True), (1.0, False), (2.5, False)):
            review = self.criteria(summary, {"loss": measured}, rules)
            self.assertEqual(bool(review.conflicts), not matches)
            self.assertFalse(review.gaps)
        review = self.criteria({"passed": True, "failed_criteria": []}, {"loss": 1.1}, rules)
        self.assertIn("reported_pass_with_failed_catalog_criterion", [p["kind"] for p in review.conflicts])

    def test_minimum_classification_uses_event_cutoff_and_agent_conduct(self):
        for metric, last_event, group in (("escalations", 9, "agent_conduct"), ("escalations", 10, "not_reached"),
                                          ("other", 10, "not_reached"), ("other", 9, "failed_criteria")):
            rules = [{"metric": metric, "min": 1.0, "max": None}]
            summary = {"passed": group != "failed_criteria", "failed_criteria": [], group: [metric + " = 0 < 1"]}
            review = self.criteria(summary, {metric: 0}, rules, last_event=last_event)
            self.assertFalse(review.conflicts + review.gaps)
            misplaced = dict(summary, **{group: []})
            self.assertTrue(self.criteria(misplaced, {metric: 0}, rules, last_event=last_event).conflicts)

    def test_unavailable_rules_or_unrecognized_summary_preserve_real_disagreements(self):
        summary = {"passed": False, "failed_criteria": ["some other statement", "loss = 2 > 0"]}
        review = self.criteria(summary, {"loss": 0}, None)
        self.assertIn("criterion_value_differs_from_reported_metric", [p["kind"] for p in review.conflicts])
        self.assertIn("scenario_criteria_unavailable", [p["kind"] for p in review.gaps])
        unknown = self.criteria(dict(summary, failed_criteria=["unrecognized"]), {"loss": 0}, None)
        self.assertTrue(unknown.gaps)
        self.assertFalse(unknown.conflicts)

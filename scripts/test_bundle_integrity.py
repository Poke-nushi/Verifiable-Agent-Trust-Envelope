"""Report identity, failed comparisons, and typed corpus-index integrity."""
import argparse
from contextlib import redirect_stderr
import copy
from io import StringIO
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import vate_conformance as runner

try:
    import jsonschema
except ImportError:
    jsonschema = None

ROOT = Path(__file__).resolve().parents[1]
BINDING = ROOT / "conformance/request-binding-v1"


def read(path):
    return json.loads(path.read_bytes())


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


class BundleIntegrityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="vate-bundle-integrity-")
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.corpus = self.folder / "corpus"
        (self.corpus / "cases").mkdir(parents=True)
        shutil.copyfile(BINDING / "cases/allow.json", self.corpus / "cases/allow.json")
        shutil.copyfile(BINDING / "conformance-case.schema.json", self.corpus / "conformance-case.schema.json")
        shutil.copytree(BINDING / "fixtures/allow", self.folder / "allow")
        self.index = runner.make_corpus_index(self.corpus)
        write(self.corpus / "corpus.json", self.index)
        self.sut_path = self.folder / "sut.json"
        self.conf_path = self.folder / "conformance.json"
        self.impl_path = self.folder / "implementation.json"
        self.args = argparse.Namespace(corpus_root=str(self.corpus), report=str(self.conf_path),
                                       conformance_report_uri=str(self.conf_path))
        self.sut = self.load_sut()

    def load_sut(self, mode="fixtures"):
        sut = read(ROOT / f"examples/conformance/request-binding/sut-results-{mode}.json")
        sut["results"] = [sut["results"][0]]
        sut["corpus"]["digest"] = self.index["digest"]
        return sut

    def compare(self):
        write(self.sut_path, self.sut)
        report = runner.compare_sut_results(self.corpus, self.sut_path)
        return report, runner.make_implementation_report(self.args, report)

    def bundle(self, report, implementation, *, reference=False):
        write(self.conf_path, report)
        write(self.impl_path, implementation)
        return runner.verify_report_bundle(self.corpus, self.conf_path, self.impl_path,
                                           None if reference else self.sut_path)

    def assert_bundle(self, report, implementation, *, passed=True, check=None, reference=False):
        result = self.bundle(report, implementation, reference=reference)
        failures = [row["name"] for row in result["checks"] if not row["pass"]]
        self.assertEqual(result["status"], "pass" if passed else "fail", failures)
        if check:
            self.assertIn(check, failures)
        return result

    def test_identity_fields_cannot_be_changed_or_dropped(self):
        self.sut["implementation"].update(source="urn:example:source", commit="a" * 40, environment="local fixture")
        report, original = self.compare()
        self.assert_bundle(report, original)
        for field in ("name", "type", "version", "language", "source", "commit", "environment"):
            for replacement in ("changed", None, True, 1, 1.0, []):
                with self.subTest(field=field, replacement=replacement):
                    implementation = copy.deepcopy(original)
                    implementation["implementation"][field] = replacement
                    self.assert_bundle(report, implementation, passed=False, check="implementation_report.implementation")
            with self.subTest(field=field, removed=True):
                implementation = copy.deepcopy(original)
                del implementation["implementation"][field]
                self.assert_bundle(report, implementation, passed=False, check="implementation_report.implementation")

    def test_optional_identity_absence_is_preserved(self):
        report, original = self.compare()
        self.assert_bundle(report, original)
        for field in ("source", "commit", "environment"):
            with self.subTest(field=field):
                implementation = copy.deepcopy(original)
                implementation["implementation"][field] = "not submitted"
                self.assert_bundle(report, implementation, passed=False, check="implementation_report.implementation")

    def test_identity_extensions_remain_report_local(self):
        self.sut["implementation"]["annotations"] = {"reviewed": False, "revision": 1}
        report, implementation = self.compare()
        implementation["implementation"]["annotations"] = {"reviewed": True, "revision": 2}
        self.assert_bundle(report, implementation)

    def test_summary_extensions_compare_json_booleans_and_decimal_values(self):
        report, implementation = self.compare()
        for saved, projected, matches in (
            (True, 1, False),
            (10**18 + 100, 1.0000000000000001e18, True),
            (10**18 + 128, 1.0000000000000001e18, False),
        ):
            with self.subTest(saved=saved, projected=projected):
                report["summary"]["x-audit"] = saved
                implementation["conformance_report"]["digest"] = runner.digest_descriptor(report)
                implementation["summary"] = {**report["summary"], "x-audit": projected}
                result = self.bundle(report, implementation)
                failed = [c["name"] for c in result["checks"] if not c["pass"]]
                self.assertEqual(failed, [] if matches else ["implementation_report.summary"])

    def test_replaceable_verification_summary_accepts_numeric_zero_but_not_false(self):
        verification = self.assert_bundle(*self.compare())
        path = self.folder / "verification.json"
        for failed, replaceable in ((False, False), (0.0, True)):
            with self.subTest(failed=failed):
                verification["summary"]["failed"] = failed
                write(path, verification)
                self.assertEqual(runner.replaceable_output(path, runner.BUNDLE_VERIFICATION_VERSION), replaceable)

    def test_case_projections_distinguish_booleans_from_numbers(self):
        report, implementation = self.compare()
        implementation["case_results"][0]["pass"] = 1
        self.assert_bundle(report, implementation, passed=False, check="implementation_report.case_results")
        report["cases"][0]["actual_should_execute"] = 1
        implementation = runner.make_implementation_report(self.args, report)
        result = self.assert_bundle(report, implementation, passed=False,
                                    check="conformance_report.cases.sut_actual_projection")
        self.assertIn("conformance_report.cases.internal_consistency",
                      [c["name"] for c in result["checks"] if not c["pass"]])

    def test_report_counts_still_require_integers(self):
        self.corpus = BINDING
        self.args.corpus_root = str(self.corpus)
        report = runner.run_corpus(self.corpus)
        implementation = runner.make_implementation_report(self.args, report)
        self.assertEqual(implementation["corpus"]["case_count"], 4)
        implementation["corpus"]["case_count"] = 4.0
        implementation["summary"] = dict(report["summary"], total=4.0)
        result = self.assert_bundle(report, implementation, reference=True, passed=False,
                                    check="implementation_report.envelope")
        failures = next(c["actual"] for c in result["checks"] if c["name"] == "implementation_report.envelope")
        for field in ("corpus.case_count", "summary.total"):
            self.assertIn(f"{field}: expected non-negative integer", failures)

    def test_generation_defaults_do_not_make_invalid_sut_identity_valid(self):
        for field in ("name", "type", "version", "language"):
            with self.subTest(field=field):
                self.sut = self.load_sut()
                del self.sut["implementation"][field]
                report, implementation = self.compare()
                self.assertIsInstance(implementation["implementation"][field], str)
                self.assert_bundle(report, implementation, passed=False, check="sut_results.envelope")

    def test_optional_sut_identity_fields_follow_their_schema(self):
        for field in ("source", "commit"):
            for value in ("", None, True, 1, []):
                with self.subTest(field=field, value=value):
                    self.sut = self.load_sut()
                    self.sut["implementation"][field] = value
                    report, implementation = self.compare()
                    self.assertTrue(report.get("fatal_errors"), report)
                    self.assert_bundle(report, implementation, passed=False, check="sut_results.envelope")

    def test_untyped_sut_environment_extension_retains_its_existing_projection(self):
        # SUT source/commit are schema-defined strings; environment is an open
        # extension, copied into the implementation report only when a string.
        self.sut["implementation"]["environment"] = {"os": "synthetic"}
        report, implementation = self.compare()
        self.assertNotIn("environment", implementation["implementation"])
        self.assert_bundle(report, implementation)

    def test_corpus_profile_stops_scoring_and_fails_even_a_resealed_bundle(self):
        saved, original = self.compare()
        healthy = self.assert_bundle(saved, original)
        for corpus in (None, {}, dict(self.sut["corpus"], profile="other")):
            with self.subTest(corpus=corpus):
                self.sut["corpus"] = corpus
                write(self.sut_path, self.sut)
                stopped = runner.compare_sut_results(self.corpus, self.sut_path)
                self.assertEqual(stopped["cases"], [])
                self.assertNotIn("sut_results", stopped)
                errors = stopped["fatal_errors"]
                self.assertEqual(len(errors), len(set(errors)))
                field = "sut_results.corpus.profile" if isinstance(corpus, dict) else "sut_results.corpus:"
                self.assertIn(field, str(errors))
                self.assertIn(field, str(runner.sut_result_envelope_failures(dict(self.sut, implementation=None))))
                saved["sut_results"]["digest"] = runner.digest_descriptor(self.sut)
                implementation = runner.make_implementation_report(self.args, saved)
                result = self.assert_bundle(saved, implementation, passed=False, check="sut_results.envelope")
                self.assertEqual(len(result["checks"]), len(healthy["checks"]))
                if corpus and "digest" in corpus:
                    self.assertEqual([c["name"] for c in result["checks"] if not c["pass"]], ["sut_results.envelope"])

    def test_required_row_fields_fail_on_the_case_and_in_the_saved_envelope(self):
        missing = object()
        for field, values, diagnostic in (
            ("status", (missing, "pending", []), "sut result status: expected completed"),
            ("outcome", (missing, "", 1), "outcome: expected non-empty string"),
            ("should_execute", (missing, 1, "true"), "should_execute: expected boolean"),
            ("reason_codes", (missing, None, "POLICY_MATCH"), "reason_codes: expected array"),
            ("reason_codes", ([""], ["EVIDENCE_VERIFIED", 1]), "reason_codes: expected non-empty string entries"),
        ):
            for value in values:
                with self.subTest(field=field, value=value):
                    self.sut = self.load_sut()
                    row = self.sut["results"][0]
                    if value is missing:
                        del row[field]
                    else:
                        row[field] = value
                    report, implementation = self.compare()
                    self.assertNotIn("fatal_errors", report)
                    case = report["cases"][0]
                    self.assertFalse(case["pass"])
                    errors = case["failures"]
                    self.assertEqual(sum(e.startswith(diagnostic) for e in errors), 1, errors)
                    if field == "status":
                        self.assertEqual(len(errors), 1, errors)
                    verified = self.assert_bundle(report, implementation, passed=False, check="sut_results.envelope")
                    envelope = next(c for c in verified["checks"] if c["name"] == "sut_results.envelope")
                    self.assertEqual(len(envelope["actual"]), 1)
                    self.assertTrue(envelope["actual"][0].startswith(f"sut_results.results[0].{field}:"))

    def test_stopped_comparison_reports_missing_fields_even_on_unassigned_rows(self):
        self.sut["results"].append({"case_id": "unknown"})
        write(self.sut_path, self.sut)
        report = runner.compare_sut_results(self.corpus, self.sut_path)
        self.assertEqual(report["cases"], [])
        for field in ("status", "outcome", "should_execute", "reason_codes"):
            prefix = f"sut_results.results[1].{field}:"
            self.assertEqual(sum(e.startswith(prefix) for e in report["fatal_errors"]), 1)

    def test_optional_sut_fields_obey_the_same_contract_in_compare_and_verify(self):
        extra = {"name": "supplementary", "pass": False, "details": "informational"}
        for value in (None, "text", [""], [True]):
            for top in (True, False):
                with self.subTest(limitations=value, top=top):
                    self.sut = self.load_sut()
                    target = self.sut if top else self.sut["results"][0]
                    target["limitations"] = value
                    report, implementation = self.compare()
                    errors = report.get("fatal_errors") if top else report["cases"][0]["failures"]
                    self.assertIn("limitations", str(errors))
                    self.assert_bundle(report, implementation, passed=False, check="sut_results.envelope")
        for invalid, field in (
            (None, "checks:"), ({}, "checks:"), ([None], "expected object"),
            ([dict(extra, name="")], ".name"), ([{"name": "extra"}], ".pass"),
            ([dict(extra, **{"pass": 1})], ".pass"), ([dict(extra, details=None)], ".details"),
            ([dict(extra, details="")], ".details"),
        ):
            with self.subTest(checks=invalid):
                self.sut = self.load_sut()
                row = self.sut["results"][0]
                if isinstance(invalid, list):
                    row["checks"].extend(invalid)
                else:
                    row["checks"] = invalid
                report, implementation = self.compare()
                self.assertIn(field, str(report["cases"][0]["failures"]))
                self.assert_bundle(report, implementation, passed=False, check="sut_results.envelope")
        self.sut = self.load_sut()
        self.sut["implementation"]["name"] = " "
        self.sut["limitations"] = ["\t"]
        row = self.sut["results"][0]
        row["limitations"] = []
        row["checks"].append(extra)
        report, implementation = self.compare()
        self.assertEqual(implementation["implementation"]["name"], " ")
        self.assertEqual(implementation["status"], "pass")
        self.assert_bundle(report, implementation)
        del row["checks"]
        self.assert_bundle(*self.compare())

    def test_duplicate_check_name_fails_the_case_regardless_of_order(self):
        for first in (True, False):
            with self.subTest(first=first):
                self.sut["results"][0]["checks"] = [
                    {"name": "decision.outcome", "pass": first},
                    {"name": "decision.outcome", "pass": not first},
                ]
                report, implementation = self.compare()
                case = report["cases"][0]
                self.assertFalse(case["pass"])
                self.assertEqual(case["failures"], ["checks[1].name: duplicate check name decision.outcome"])
                self.assert_bundle(report, implementation)

    def test_failed_required_check_is_a_valid_recorded_comparison(self):
        path = self.corpus / "cases/allow.json"
        case = read(path)
        case["expected"]["checks"] = [{"name": "decision.outcome", "expected": "pass"}]
        write(path, case)
        index = runner.make_corpus_index(self.corpus)
        write(self.corpus / "corpus.json", index)
        self.sut["corpus"]["digest"] = index["digest"]
        self.sut["results"][0]["checks"] = [{"name": "decision.outcome", "pass": False}]
        report, implementation = self.compare()
        self.assertEqual(implementation["status"], "fail")
        self.assertIn("expected pass", str(report["cases"][0]["failures"]))
        self.assert_bundle(report, implementation)
        for value in (None, 0, 1, "false"):
            with self.subTest(value=value):
                self.sut["results"][0]["checks"][0]["pass"] = value
                report, implementation = self.compare()
                self.assertEqual(report["cases"][0]["failures"], ["checks[0].pass: expected boolean"])
                self.assert_bundle(report, implementation, passed=False, check="sut_results.envelope")

    def test_explicit_inputs_exclude_siblings_but_legacy_only_failure_is_replayable(self):
        self.corpus = ROOT / "conformance/al2-vate-v0.3"
        self.args.corpus_root = str(self.corpus)
        self.sut = read(ROOT / "examples/conformance/sut-results-pass.example.json")
        row = next(r for r in self.sut["results"] if "input_artifacts" in r.get("artifacts", {}))
        inputs = row["artifacts"]
        receipt = {"uri": "urn:receipt", "media_type": "application/json", "digest": runner.digest_descriptor({})}
        saved, original = self.compare()
        self.assertEqual(original["status"], "pass")
        for name, value in (("verification_context", []), ("admission_receipt", receipt), ("extension", None)):
            with self.subTest(name=name):
                row["artifacts"] = {**inputs, name: value}
                report, _ = self.compare()
                case = next(c for c in report["cases"] if c["case_id"] == row["case_id"])
                self.assertEqual(case["failures"], [
                    f"artifacts.{name}: not allowed when the case declares authoritative sut_inputs"])
                # Keep the passing grades and refresh both digests around the changed submission.
                saved["sut_results"]["digest"] = runner.digest_descriptor(self.sut)
                implementation = runner.make_implementation_report(self.args, saved)
                verified = self.assert_bundle(saved, implementation, passed=False, check="sut_results.envelope")
                self.assertEqual([c["name"] for c in verified["checks"] if not c["pass"]], ["sut_results.envelope"])
        row["artifacts"] = {"input_artifacts": []}
        report, implementation = self.compare()
        verified = self.assert_bundle(report, implementation, passed=False, check="sut_results.envelope")
        envelope = next(c for c in verified["checks"] if c["name"] == "sut_results.envelope")
        path = f"sut_results.results[{self.sut['results'].index(row)}].artifacts.input_artifacts"
        self.assertEqual(envelope["actual"], [f"{path}: required non-empty array"])
        row["artifacts"] = {"admission_receipt": receipt}
        report, implementation = self.compare()
        self.assertEqual(implementation["status"], "fail")
        case = next(c for c in report["cases"] if c["case_id"] == row["case_id"])
        self.assertIn("artifacts.admission_receipt: not allowed when the case declares authoritative sut_inputs",
                      case["failures"])
        self.assertIn("artifacts.input_artifacts: required non-empty array for this case", case["failures"])
        self.assert_bundle(report, implementation)

    def test_binding_blocked_by_an_input_error_keeps_distinct_case_diagnostics(self):
        path = self.corpus / "cases/allow.json"
        case = read(path)
        case["sut_inputs"] = [dict(artifact="admission_request", role="order", media_type="application/json")]
        write(path, case)
        index = runner.make_corpus_index(self.corpus)
        write(self.corpus / "corpus.json", index)
        self.sut["corpus"]["digest"] = index["digest"]
        row = self.sut["results"][0]
        uri = case["artifacts"]["admission_request"]
        ref = dict(case_artifact="admission_request", role="order", media_type="application/json",
                   uri=uri, digest=dict(alg="sha-256", value=runner.sha256_file(ROOT / uri)))
        row["artifacts"] = {"input_artifacts": [ref]}
        self.assertEqual(self.compare()[1]["status"], "pass")
        row["artifacts"]["verification_context"] = []
        expected = "artifacts.verification_context: not allowed when the case declares authoritative sut_inputs"
        result = self.compare()[0]["cases"][0]
        self.assertEqual(result["failures"], [expected])
        self.assertEqual(result["request_binding"]["failures"], [expected])
        row["request_binding_artifacts"] = None
        result = self.compare()[0]["cases"][0]
        self.assertEqual(result["failures"], [expected, "request_binding_artifacts: expected artifact reference object"])
        del row["artifacts"]["verification_context"]
        report, implementation = self.compare()
        self.assertEqual(len(report["cases"][0]["failures"]), 1)
        self.assert_bundle(report, implementation, passed=False, check="sut_results.envelope")

    def test_invalid_fixture_admission_path_blocks_binding_coverage(self):
        self.sut["results"][0]["artifacts"]["admission_receipt"]["local_path"] = ""
        report, implementation = self.compare()
        case = report["cases"][0]
        self.assertFalse(case["pass"])
        self.assertEqual(case["failures"], ["artifacts.admission_receipt.local_path: expected non-empty string"])
        self.assertEqual(case["request_binding"]["failures"], case["failures"])
        self.assertEqual(report["request_binding_coverage"]["satisfied_cases"], 0)
        self.assert_bundle(report, implementation, passed=False, check="sut_results.envelope")

    def test_required_artifact_arrays_report_one_shape_error(self):
        for name in ("verification_context", "proof_artifacts"):
            required = {name: [{"case_artifact": "input", "kind": "test"}]}
            for value in (None, {}, False, ""):
                with self.subTest(name=name, value=value):
                    errors = runner.sut_result_artifact_failures({"artifacts": {name: value}}, required)
                    self.assertEqual(errors, [f"artifacts.{name}: expected array when present"])
            for artifacts in ({}, {name: []}):
                with self.subTest(name=name, artifacts=artifacts):
                    errors = runner.sut_result_artifact_failures({"artifacts": artifacts}, required)
                    self.assertEqual(errors, [f"artifacts.{name}: required non-empty array for this case"])

    def test_optional_artifact_references_are_checked_even_without_requirements(self):
        ref = {"uri": "urn:fixture", "digest": runner.digest_descriptor({}), "media_type": "application/json"}
        context = dict(ref, kind="binding", case_artifact="runtime_context", context_bindings=[
            {"role": "runtime", "source_artifact": "admission_receipt", "path": "subject.runtime", "value": "rt"},
        ])
        del context["media_type"]
        self.assertEqual(runner.sut_result_artifact_failures({}, {}), [])
        for artifacts in ({}, {"extension": None}, {"admission_receipt": ref, "post_execution_receipt": ref},
                          {"verification_context": [context], "proof_artifacts": []}):
            self.assertEqual(runner.sut_result_artifact_failures({"artifacts": artifacts}, {}), [])
        invalid = [None, [], {"admission_receipt": None}, {"post_execution_receipt": {}},
                   {"admission_receipt": dict(ref, local_path=None)}]
        for field in ("verification_context", "proof_artifacts"):
            invalid.extend({field: value} for value in (None, {}, [None], [{}]))
        invalid.extend({"verification_context": [dict(context, media_type=value)]} for value in (None, "", 1))
        for artifacts in invalid:
            with self.subTest(artifacts=artifacts):
                row = dict(self.sut["results"][0], artifacts=artifacts)
                errors = runner.sut_result_artifact_failures(row, {})
                self.assertTrue(errors)
                envelope = runner.sut_result_envelope_failures(dict(self.sut, results=[row]))
                self.assertIn("sut_results.results[0].artifacts", str(envelope))

    def test_implementation_optional_integrity_fields_and_conditional_modes(self):
        report, implementation = self.compare()
        self.assert_bundle(report, dict(implementation, publication={}, proofs=[]))
        schema = read(ROOT / "schemas/implementation-report.schema.json")["properties"]
        formats = schema["proofs"]["items"]["properties"]
        proof = dict(format="other", uri="urn:proof", key_ref="key", payload_digest=runner.digest_descriptor({}))
        publication = dict(uri="urn:report", controlled_origin=" ", published_at=implementation["generated_at"])
        for value in schema["publication"]["properties"]["immutability"]["enum"]:
            proofs = [dict(proof, format=fmt, covered_artifact=target)
                      for fmt in formats["format"]["enum"] for target in formats["covered_artifact"]["enum"]]
            valid = dict(implementation, publication=dict(publication, immutability=value), proofs=proofs)
            self.assertEqual(runner.implementation_report_contract_failures(valid), [])
        self.assert_bundle(report, valid)
        invalid = [("publication", value) for value in (None, [], {"uri": ""}, {"controlled_origin": None},
                   {"published_at": "bad"}, {"immutability": []}, {"immutability": "unknown"})]
        invalid.extend(("proofs", value) for value in (None, {}, [None], [{"format": "other"}],
                       [{"uri": "urn:p"}], [proof, dict(proof, format={})], [dict(proof, uri="")],
                       [dict(proof, key_ref="")], [dict(proof, covered_artifact="unknown")],
                       [dict(proof, payload_digest=None)], [dict(proof, payload_digest={"alg": "sha-256"})]))
        for field, value in invalid:
            with self.subTest(field=field, value=value):
                changed = dict(implementation, **{field: value})
                self.assertIn(field, str(runner.implementation_report_contract_failures(changed)))
                self.assert_bundle(report, changed, passed=False, check="implementation_report.envelope")
        for value in (None, "unknown", []):
            changed = copy.deepcopy(implementation)
            if value is None:
                del changed["case_results"][0]["artifact_mode"]
            else:
                changed["case_results"][0]["artifact_mode"] = value
            self.assertIn("case_results[0].artifact_mode", str(runner.implementation_report_contract_failures(changed)))
            self.assert_bundle(report, changed, passed=False, check="implementation_report.envelope")

    def test_comparison_requires_a_mode_on_every_conformance_case(self):
        report, implementation = self.compare()
        del report["cases"][0]["artifact_mode"]
        implementation["conformance_report"]["digest"] = runner.digest_descriptor(report)
        self.assertIn("cases[0].artifact_mode", str(runner.conformance_report_contract_failures(report)))
        self.assert_bundle(report, implementation, passed=False, check="conformance_report.envelope")

    def test_generated_comparison_cannot_be_resealed_as_a_reference_run(self):
        self.sut = self.load_sut("generated")
        saved, original = self.compare()
        self.assertEqual(original["status"], "pass")
        self.assert_bundle(saved, original)
        del saved["sut_results"]
        # Keep the original counts, change them, or leave only one mode marker.
        for conformance_mode, implementation_mode, count in (
            (True, True, 1), (True, True, 99), (False, True, 1), (False, True, 99),
            (False, False, 99), (True, False, None), (False, True, None),
        ):
            with self.subTest(conformance=conformance_mode, implementation=implementation_mode, count=count):
                report, implementation = copy.deepcopy(saved), copy.deepcopy(original)
                if not conformance_mode:
                    del report["cases"][0]["artifact_mode"]
                if not implementation_mode:
                    del implementation["case_results"][0]["artifact_mode"]
                if count is None:
                    del implementation["artifact_mode_counts"]
                else:
                    implementation["artifact_mode_counts"]["generated-receipts"] = count
                implementation["conformance_report"]["digest"] = runner.digest_descriptor(report)
                result = self.assert_bundle(report, implementation, reference=True, passed=False,
                                            check="sut_results.provided")
                checks = {c["name"]: c for c in result["checks"]}
                self.assertTrue(checks["implementation_report.conformance_report.digest"]["pass"])
                self.assertEqual(checks["sut_results.provided"]["actual"], "SUT result file missing")
                self.assertFalse(checks["request_binding.request-binding-allow.recomputed"]["pass"])
                if conformance_mode:
                    self.assertIn("cases[0].artifact_mode", str(checks["conformance_report.envelope"]["actual"]))
                if implementation_mode and count is None:
                    self.assertIn("case_results[0].artifact_mode",
                                  str(checks["implementation_report.envelope"]["actual"]))

    def test_missing_submission_keeps_comparison_fixture_diagnostic(self):
        report, implementation = self.compare()
        path = self.corpus / "cases/allow.json"
        case = read(path)
        case["expected"]["reason_codes"] = ["POLICY_MATCH"]
        write(path, case)
        result = self.assert_bundle(report, implementation, reference=True, passed=False,
                                    check="sut_results.provided")
        failures = {c["name"]: c.get("actual") for c in result["checks"] if not c["pass"]}
        fixture = f"corpus.fixture.{case['case_id']}"
        self.assertIn(fixture, failures)
        self.assertIn("admission_receipt.decision.reason_codes", str(failures[fixture]))

    def test_reference_run_retains_cli_identity_without_sut(self):
        self.args.implementation_name = "Local reference checker"
        self.args.implementation_version = "fixture build"
        self.args.implementation_repo = "urn:example:reference"
        report = runner.run_corpus(self.corpus)
        implementation = runner.make_implementation_report(self.args, report)
        self.assertEqual(implementation["implementation"]["name"], "Local reference checker")
        self.assert_bundle(report, implementation, reference=True)

    def test_blank_cli_values_leave_existing_pair_and_output_directory_untouched(self):
        output = self.folder / "output"
        output.mkdir()
        command = [sys.executable, "-B", str(ROOT / "scripts/vate_conformance.py")]
        report, implementation = output / "report.json", output / "implementation.json"
        run = ["run", "--corpus-root", str(self.corpus), "--report", str(report)]
        pair = [*run, "--implementation-report", str(implementation)]
        subprocess.run(command + pair, cwd=output, check=True, capture_output=True)
        before = {p.name: p.read_bytes() for p in output.iterdir()}
        self.assertEqual(set(before), {report.name, implementation.name})
        self.assertEqual(read(implementation)["status"], "pass")
        verify = ["verify-bundle", "--corpus-root", str(self.corpus), "--report", "verification.json",
                  "--conformance-report", str(report), "--implementation-report", str(implementation)]
        options = [(run, "--implementation-name"), (verify, "--sut-results"), (verify, "--conformance-report"),
                   (["index", "--corpus-root", str(self.corpus)], "--out")]
        options.extend((pair, flag) for flag in self.cli_text_options(output)["run"])
        for args, flag in options:
            for blank in ("", " ", "\t", "\u3000"):
                with self.subTest(flag=flag, blank=blank, command=args[0]):
                    proc = subprocess.run([*command, *args, flag, blank], cwd=output,
                                          capture_output=True, text=True, timeout=30)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(f"{flag} must be a non-blank string", proc.stderr)
                    self.assertEqual({p.name: p.read_bytes() for p in output.iterdir()}, before)

    def cli_text_options(self, output):
        common = {"--corpus-root": str(self.corpus), "--report": str(output / "report.json"),
                  "--implementation-report": str(output / "implementation.json")}
        pair = {
            **common, "--implementation-report-uri": "urn:implementation", "--conformance-report-uri": "urn:report",
            "--publication-controlled-origin": "example.org", "--publication-published-at": "2026-09-01T00:00:00Z",
            "--publication-immutability": "release_asset", "--proof-format": "other", "--proof-uri": "urn:proof",
            "--proof-key-ref": "key", "--proof-covered-artifact": "conformance_report",
        }
        return {
            "run": {**pair, "--implementation-name": "Local checker", "--implementation-type": "checker",
                    "--implementation-version": "1", "--implementation-language": "Python",
                    "--implementation-repo": "urn:source", "--implementation-commit": "abc", "--environment": "test"},
            "index": {"--corpus-root": str(self.corpus), "--out": str(output / "index.json")},
            "compare": {**pair, "--sut-results": str(self.sut_path)},
            "verify-bundle": {**common, "--sut-results": str(self.sut_path), "--conformance-report": str(self.conf_path)},
        }

    def test_repeated_cli_options_validate_every_occurrence_before_writing(self):
        output = self.folder / "output"
        # Exercise both registrations of shared flags without starting a process per permutation.
        for command, values in self.cli_text_options(output).items():
            for flag, valid in values.items():
                others = [arg for key, value in values.items() if key != flag for arg in (key, value)]
                for first, last in (("", valid), (valid, ""), ("\t\u3000", valid), (valid, "\t\u3000")):
                    argv = ["runner", command, *others, flag, first, flag, last]
                    with self.subTest(command=command, flag=flag, first=first, last=last):
                        with patch.object(sys, "argv", argv), redirect_stderr(StringIO()) as errors:
                            with self.assertRaises(SystemExit) as stopped:
                                runner.main()
                        self.assertEqual(stopped.exception.code, 2, errors.getvalue())
                        self.assertIn(f"{flag} must be a non-blank string", errors.getvalue())
                        self.assertFalse(output.exists())
        name = "  Local checker\t"
        report, implementation = output / "report.json", output / "implementation.json"
        subprocess.run([sys.executable, "-B", ROOT / "scripts/vate_conformance.py", "run", "--corpus-root", self.corpus,
                        "--implementation-report", implementation, "--report", report, "--implementation-name", "first",
                        "--implementation-name", name], check=True, capture_output=True, timeout=30)
        self.assertEqual(read(implementation)["implementation"]["name"], name)

    def test_in_process_report_accepts_only_text_pathlikes_for_paths(self):
        class CustomPath(os.PathLike):
            def __init__(self, value):
                self.value = value

            def __fspath__(self):
                return self.value

        report = runner.run_corpus(self.corpus)
        self.args.conformance_report_uri = None
        for path_type in (PurePosixPath, CustomPath):
            with self.subTest(path_type=path_type):
                self.args.corpus_root = path_type(str(self.corpus))
                self.args.report = path_type(str(self.conf_path))
                implementation = runner.make_implementation_report(self.args, report)
                self.assertEqual(implementation["conformance_report"]["uri"], str(self.conf_path))
                self.assert_bundle(report, implementation, reference=True)
                with self.assertRaisesRegex(SystemExit, "--corpus-root"):
                    runner.validate_args(self.args)
                with self.assertRaisesRegex(ValueError, "--implementation-name"):
                    runner.implementation_metadata(argparse.Namespace(implementation_name=self.args.report), report)
        for value in (PurePosixPath("  "), CustomPath("\t "), CustomPath(b"path"), CustomPath(123)):
            with self.subTest(value=value):
                self.args.corpus_root = value
                with self.assertRaisesRegex(ValueError, "--corpus-root must be a non-blank string"):
                    runner.make_implementation_report(self.args, report)

    def test_explicit_none_uses_reference_identity_and_proof_defaults(self):
        args = argparse.Namespace(**vars(self.args), implementation_name=None, implementation_type=None,
                                  implementation_version=None, implementation_language=None,
                                  proof_uri="urn:proof", proof_format=None)
        implementation = runner.make_implementation_report(args, runner.run_corpus(self.corpus))
        self.assertEqual(implementation["implementation"], {
            "name": "Unknown VATE verifier", "type": "external-verifier", "version": "unknown", "language": "unknown",
        })
        self.assertEqual(implementation["proofs"], [{"format": "other", "uri": "urn:proof"}])

    def test_in_process_run_rejects_blank_metadata_without_normalizing_valid_text(self):
        report = runner.run_corpus(self.corpus)
        for name in ("implementation_name", "implementation_type", "implementation_version",
                     "implementation_language", "implementation_repo", "implementation_commit",
                     "environment", "publication_published_at", "proof_uri", "conformance_report_uri",
                     "corpus_root", "report", "implementation_report"):
            for value in ("", "\t \u3000", False, 23, []):
                with self.subTest(name=name, value=value):
                    args = copy.copy(self.args)
                    setattr(args, name, value)
                    with self.assertRaisesRegex(SystemExit, "--" + name.replace("_", "-")):
                        runner.validate_args(args)
                    with self.assertRaisesRegex(ValueError, "--" + name.replace("_", "-")):
                        runner.make_implementation_report(args, report)
        self.args.implementation_name = "  Local checker\t"
        runner.validate_args(self.args)
        self.args.corpus_root = self.corpus
        self.args.report = self.conf_path
        with self.assertRaisesRegex(SystemExit, "--corpus-root"):
            runner.validate_args(self.args)
        implementation = runner.make_implementation_report(self.args, report)
        self.assertEqual(implementation["implementation"]["name"], self.args.implementation_name)
        self.assert_bundle(report, implementation, reference=True)

    def test_report_arguments_are_checked_before_selecting_the_implementation(self):
        compared, _ = self.compare()
        for command, report in (("run", runner.run_corpus(self.corpus)), ("compare", compared)):
            args = argparse.Namespace(**vars(self.args), command=command, publication_published_at=report["checked_at"],
                                      publication_immutability="release_asset", proof_format="other",
                                      proof_covered_artifact="conformance_report", proof_uri="  urn:proof  ")
            valid = runner.make_implementation_report(args, report)
            self.assertEqual(valid["proofs"][0]["uri"], args.proof_uri)
            self.assertEqual(runner.implementation_report_contract_failures(valid), [])
            for field, value in (
                ("proof_uri", " "), ("proof_key_ref", 7), ("conformance_report_uri", 7),
                ("implementation_report_uri", "\t"), ("publication_controlled_origin", []),
                ("implementation_name", ""), ("publication_published_at", "2026-01-01"),
                ("corpus_root", Path("   ")), ("report", Path("\t")), ("implementation_report", Path(" ")),
                ("publication_immutability", "other"), ("proof_format", "unknown"),
                ("proof_covered_artifact", "unknown"), ("proof_format", []), ("proof_covered_artifact", False),
            ):
                with self.subTest(command=command, field=field, value=value):
                    invalid = copy.copy(args)
                    setattr(invalid, field, value)
                    with self.assertRaisesRegex(ValueError, "--" + field.replace("_", "-")):
                        runner.make_implementation_report(invalid, report)

    def test_reference_run_failed_expectation_with_valid_binding(self):
        path = self.corpus / "cases/allow.json"
        case = read(path)
        # This is a possible expectation, but the fixture also reports
        # EVIDENCE_VERIFIED. A failed reference run remains reproducible.
        case["expected"]["reason_codes"] = ["POLICY_MATCH"]
        write(path, case)
        write(self.corpus / "corpus.json", runner.make_corpus_index(self.corpus))
        report = runner.run_corpus(self.corpus)
        self.assertEqual(report["summary"]["failed"], 1)
        self.assertEqual(report["request_binding_coverage"]["satisfied_cases"], 1)
        self.assertEqual(report["cases"][0]["actual_reason_codes"], ["EVIDENCE_VERIFIED", "POLICY_MATCH"])
        implementation = runner.make_implementation_report(self.args, report)
        self.assert_bundle(report, implementation, reference=True)

    def test_binding_success_does_not_require_comparison_success(self):
        changes = ({"should_execute": False}, {"outcome": "deny"},
                   {"reason_codes": ["POLICY_MATCH"]}, {"status": "skipped"}, {"status": "error"})
        for mode in ("fixtures", "generated"):
            for change in changes:
                with self.subTest(mode=mode, change=change):
                    self.sut = self.load_sut(mode)
                    self.sut["results"][0].update(change)
                    report, implementation = self.compare()
                    self.assertEqual(report["summary"]["failed"], 1)
                    self.assertEqual(implementation["status"], "fail")
                    assessment = report["cases"][0]["request_binding"]["assessment"]
                    self.assertEqual(assessment["status"], "checked")
                    self.assertIs(assessment["pass"], True)
                    self.assertIs(assessment["binding_requirement_met"], True)
                    self.assert_bundle(report, implementation)

    def test_failed_comparison_does_not_hide_changed_raw_binding(self):
        self.sut["results"][0]["should_execute"] = False
        report, implementation = self.compare()
        original = self.folder / "allow/original.json"
        original.write_bytes(original.read_bytes() + b" ")
        self.assert_bundle(report, implementation, passed=False,
                           check="request_binding.request-binding-allow.recomputed")

    def test_invalid_binding_remains_invalid_after_regenerating_reports(self):
        original = self.folder / "allow/original.json"
        original.write_bytes(original.read_bytes() + b" ")
        report, implementation = self.compare()
        self.assertEqual(report["summary"]["failed"], 1)
        self.assert_bundle(report, implementation, passed=False,
                           check="request_binding.request-binding-allow.recomputed")

    def test_resealed_binding_assessment_cannot_replace_recomputation(self):
        report, _ = self.compare()
        for field, value in (("pass", 1), ("binding_requirement_met", False),
                             ("decision_allows_immediate_execution", False)):
            with self.subTest(field=field):
                changed = copy.deepcopy(report)
                changed["cases"][0]["request_binding"]["assessment"][field] = value
                implementation = runner.make_implementation_report(self.args, changed)
                self.assert_bundle(changed, implementation, passed=False,
                                   check="request_binding.request-binding-allow.recomputed")
        changed = copy.deepcopy(report)
        del changed["cases"][0]["request_binding"]
        self.assert_bundle(changed, runner.make_implementation_report(self.args, changed),
                           passed=False, check="request_binding.coverage")

    def test_index_boolean_is_not_a_number(self):
        report, implementation = self.compare()
        for value in (1, 1.0, "true", None):
            with self.subTest(value=value):
                index = copy.deepcopy(self.index)
                index["cases"][0]["expected_should_execute"] = value
                write(self.corpus / "corpus.json", index)
                self.assert_bundle(report, implementation, passed=False, check="corpus_index.cases.entries")

    def test_index_counts_are_not_booleans(self):
        report, implementation = self.compare()
        for key in ("case_count", "category_counts"):
            with self.subTest(key=key):
                index = copy.deepcopy(self.index)
                if key == "case_count":
                    index["summary"][key] = True
                else:
                    index["summary"][key]["positive"] = True
                write(self.corpus / "corpus.json", index)
                self.assert_bundle(report, implementation, passed=False, check=f"corpus_index.summary.{key}")

    def test_index_equivalent_json_numbers_and_annotations_remain_valid(self):
        report, implementation = self.compare()
        index = copy.deepcopy(self.index)
        index["summary"]["case_count"] = 1.0
        index["summary"]["category_counts"]["positive"] = 1.0
        index["annotation"] = {"revision": 1}
        write(self.corpus / "corpus.json", index)
        self.assert_bundle(report, implementation)

    def test_failed_comparison_bundle_through_cli(self):
        self.sut["results"][0]["should_execute"] = False
        write(self.sut_path, self.sut)
        base = [sys.executable, str(ROOT / "scripts/vate_conformance.py")]
        common = ["--corpus-root", str(self.corpus), "--sut-results", str(self.sut_path)]
        compared = subprocess.run(base + ["compare"] + common + ["--report", str(self.conf_path),
            "--implementation-report", str(self.impl_path)], capture_output=True, text=True, timeout=30)
        self.assertEqual(compared.returncode, 1, compared.stdout + compared.stderr)
        verified = subprocess.run(base + ["verify-bundle"] + common + ["--conformance-report", str(self.conf_path),
            "--implementation-report", str(self.impl_path), "--report", str(self.folder / "bundle.json")],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)

    def test_generated_paths_produce_compare_and_bundle_reports(self):
        base = [sys.executable, "-B", str(ROOT / "scripts/vate_conformance.py")]
        common = ["--corpus-root", str(self.corpus), "--sut-results", str(self.sut_path)]
        bundle_path = self.folder / "bundle.json"
        for artifact in ("admission_receipt", "post_execution_receipt"):
            for path, diagnostic in ((None, None), ("bad\x00.json", "NUL characters"),
                                     ("not-found.json", "file not found")):
                with self.subTest(artifact=artifact, path=path):
                    self.sut = self.load_sut("generated")
                    if path is not None:
                        self.sut["results"][0]["generated_artifacts"][artifact]["local_path"] = path
                    write(self.sut_path, self.sut)
                    for output in (self.conf_path, self.impl_path, bundle_path):
                        output.unlink(missing_ok=True)
                    compared = subprocess.run(base + ["compare"] + common + ["--report", str(self.conf_path),
                        "--implementation-report", str(self.impl_path)], capture_output=True, text=True, timeout=30)
                    self.assertEqual(compared.returncode, 0 if path is None else 1, compared.stderr)
                    self.assertEqual(compared.stderr, "")
                    report, implementation = read(self.conf_path), read(self.impl_path)
                    self.assertEqual(runner.conformance_report_contract_failures(report), [])
                    self.assertEqual(runner.implementation_report_contract_failures(implementation), [])
                    self.assertEqual(report["summary"]["failed"], 0 if path is None else 1)
                    if diagnostic:
                        self.assertIn(diagnostic, json.dumps(report))
                    # Fresh reports bind the mutated SUT bytes. Bundle failure
                    # must come from the artifact path, not stale outer digests.
                    verified = subprocess.run(base + ["verify-bundle"] + common + [
                        "--conformance-report", str(self.conf_path), "--implementation-report", str(self.impl_path),
                        "--report", str(bundle_path)], capture_output=True, text=True, timeout=30)
                    self.assertEqual(verified.returncode, 0 if path is None else 1, verified.stderr)
                    self.assertEqual(verified.stderr, "")
                    bundle = read(bundle_path)
                    self.assertEqual(bundle["status"], "pass" if path is None else "fail")
                    failed = [row for row in bundle["checks"] if not row["pass"]]
                    if diagnostic:
                        check = next(row for row in failed
                                     if row["name"] == "sut_results.generated_artifacts.request-binding-allow")
                        self.assertIn(artifact, check["details"])
                        self.assertIn(diagnostic, check["details"])
                        self.assertTrue(all(row["name"].startswith(("sut_results.generated_artifacts.",
                                                                   "request_binding.")) for row in failed), failed)
                    if jsonschema is not None:
                        for document, schema in ((report, "conformance-report"),
                                                 (implementation, "implementation-report"),
                                                 (bundle, "report-bundle-verification")):
                            jsonschema.Draft202012Validator(read(ROOT / f"schemas/{schema}.schema.json"),
                                format_checker=jsonschema.FormatChecker()).validate(document)

    def test_generated_uri_fallback_rejects_nul(self):
        reference = copy.deepcopy(self.load_sut("generated")["results"][0]["generated_artifacts"]["admission_receipt"])
        del reference["local_path"]
        reference["uri"] = "bad\x00.json"
        for binding_required in (False, True):
            with self.subTest(binding_required=binding_required):
                artifact, path, failures = runner.load_sut_generated_artifact(
                    reference, self.sut_path, "admission_receipt", require_request_binding=binding_required)
                self.assertIsNone(artifact)
                self.assertIsNone(path)
                self.assertTrue(any("NUL characters" in failure for failure in failures), failures)

    def test_generated_filesystem_exceptions_remain_structured(self):
        reference = self.load_sut("generated")["results"][0]["generated_artifacts"]["admission_receipt"]
        for error in (OSError("inspection unavailable"), ValueError("invalid path"),
                      RuntimeError("symlink loop on older Python")):
            for method in ("resolve", "lstat", "stat"):
                with self.subTest(error=type(error).__name__, method=method):
                    effect = [self.folder, error] if method == "resolve" else error
                    with patch.object(Path, method, side_effect=effect):
                        artifact, path, failures = runner.load_sut_generated_artifact(
                            reference, self.sut_path, "admission_receipt", require_request_binding=True)
                    self.assertIsNone(artifact)
                    self.assertIsNone(path)
                    self.assertTrue(any(f"unable to inspect generated artifact path ({type(error).__name__})"
                                        in failure for failure in failures), failures)

    def test_old_alias_named_index_requires_explicit_rebuild(self):
        alias = self.folder / "historic-alias"
        alias.symlink_to(self.corpus, target_is_directory=True)
        old_index = copy.deepcopy(self.index)
        old_index["name"] = alias.name
        index_path = self.corpus / "corpus.json"
        write(index_path, old_index)
        old_bytes = index_path.read_bytes()
        write(self.sut_path, self.sut)
        report = runner.compare_sut_results(alias, self.sut_path)
        args = copy.copy(self.args)
        args.corpus_root = str(alias)
        implementation = runner.make_implementation_report(args, report)
        write(self.conf_path, report)
        write(self.impl_path, implementation)
        for root in (self.corpus, alias):
            with self.subTest(root=root):
                verified = runner.verify_report_bundle(root, self.conf_path, self.impl_path, self.sut_path)
                self.assertEqual([c["name"] for c in verified["checks"] if not c["pass"]],
                                 ["corpus_index.identity"])
                self.assertEqual(index_path.read_bytes(), old_bytes)
        # Rebuilding this temporary copy changes the index name only. Saved
        # reports and the originals owned by the caller are never rewritten.
        rebuilt = runner.make_corpus_index(alias)
        self.assertEqual(rebuilt, self.index)
        write(index_path, rebuilt)
        self.assertEqual(runner.verify_report_bundle(alias, self.conf_path, self.impl_path,
                                                    self.sut_path)["status"], "pass")


class CorpusPlacementTests(unittest.TestCase):
    def test_corpus_route_must_be_traversable_before_using_its_resolved_name(self):
        with tempfile.TemporaryDirectory(prefix="vate-route-", dir=ROOT) as temporary:
            folder = Path(temporary)
            (folder / "directory").mkdir()
            (folder / "regular-file").write_text("not a directory")
            sut = ROOT / "examples/conformance/sut-results-pass.example.json"
            corpus = ROOT / "conformance/al2-vate-v0.3"
            report_path, impl_path = folder / "baseline.json", folder / "baseline-impl.json"
            base = [sys.executable, "-B", str(ROOT / "scripts/vate_conformance.py")]

            def invoke(verb, root, *arguments):
                return subprocess.run(base + [verb, "--corpus-root", str(root), *map(str, arguments)],
                                      cwd=ROOT, capture_output=True, text=True, timeout=30)

            baseline = invoke("compare", corpus, "--sut-results", sut, "--report", report_path,
                              "--implementation-report", impl_path)
            self.assertEqual(baseline.returncode, 0, baseline.stderr)
            saved = {p: p.read_bytes() for p in (report_path, impl_path)}
            for component, valid in (("directory", True), ("missing", False), ("regular-file", False)):
                route = folder / component / ".." / ".." / "conformance/al2-vate-v0.3"
                self.assertEqual(route.is_dir(), valid)
                for verb in ("index", "run", "compare", "verify-bundle"):
                    with self.subTest(route=component, command=verb):
                        output = folder / f"{component}-{verb}.json"
                        implementation = folder / f"{component}-{verb}-impl.json"
                        arguments = ["--out" if verb == "index" else "--report", output]
                        if verb in ("run", "compare"):
                            arguments += ["--implementation-report", implementation]
                        if verb in ("compare", "verify-bundle"):
                            arguments += ["--sut-results", sut]
                        if verb == "verify-bundle":
                            arguments += ["--conformance-report", report_path, "--implementation-report", impl_path]
                        result = invoke(verb, route, *arguments)
                        self.assertEqual(result.returncode, 0 if valid else 1, result.stderr)
                        self.assertNotIn("Traceback", result.stderr)
                        if verb == "index":
                            if valid:
                                self.assertEqual(read(output), read(corpus / "corpus.json"))
                            else:
                                self.assertFalse(output.exists())
                        elif verb in ("run", "compare"):
                            report = read(output)
                            self.assertEqual(report["summary"]["total"], 76 if valid else 0)
                            self.assertEqual(report["summary"]["passed"], 76 if valid else 0)
                            self.assertEqual(implementation.exists(), valid)
                            if not valid:
                                self.assertTrue(report["fatal_errors"])
                                self.assertIn("corpus cases could not be listed", str(report["fatal_errors"]))
                        else:
                            verified = read(output)
                            self.assertEqual(verified["status"], "pass" if valid else "fail")
                            if not valid:
                                self.assertIn("corpus.cases.directory",
                                              [c["name"] for c in verified["checks"] if not c["pass"]])
                        self.assertEqual({p: p.read_bytes() for p in saved}, saved)

    def test_distributed_corpora_share_indexes_and_bundles_across_placements(self):
        with tempfile.TemporaryDirectory(prefix="vate-placement-") as temporary:
            folder = Path(temporary).resolve()
            sequence = 0

            def cli(location, verb, *arguments):
                nonlocal sequence
                sequence += 1
                output = folder / f"output-{sequence}.json"
                command = [sys.executable, "-B", str(ROOT / "scripts/vate_conformance.py"),
                           verb, "--corpus-root", str(location[1]),
                           "--out" if verb == "index" else "--report", str(output),
                           *map(str, arguments)]
                completed = subprocess.run(command, cwd=location[0], capture_output=True,
                                           text=True, timeout=30)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(completed.stderr, "")
                return output, read(output)

            for family, example in (("al2-vate-v0.3", "sut-results-pass.example.json"),
                                    ("request-binding-v1", "request-binding/sut-results-generated.json")):
                corpus = ROOT / "conformance" / family
                index_path = corpus / "corpus.json"
                original = index_path.read_bytes()
                index = json.loads(original)
                sut = ROOT / "examples/conformance" / example
                links = folder / family
                links.mkdir()
                (links / "parent").symlink_to(ROOT, target_is_directory=True)
                (links / "current").symlink_to(corpus, target_is_directory=True)
                (links / "chain").symlink_to("current", target_is_directory=True)
                locations = {
                    "normal": (ROOT, "conformance/" + family),
                    "parent": (ROOT, links / "parent/conformance" / family),
                    "alias": (ROOT, links / "current"),
                    "chain": (ROOT, links / "chain"),
                    "dot": (corpus, "."),
                    "up": (corpus / "cases", ".."),
                }
                normal_pairs = {}
                for name, location in locations.items():
                    with self.subTest(corpus=family, placement=name):
                        self.assertEqual(cli(location, "index")[1], index)
                        for verb in ("run", "compare"):
                            arguments = ["--sut-results", sut] if verb == "compare" else []
                            impl_path = links / f"{name}-{verb}-implementation.json"
                            report_path, report = cli(location, verb, *arguments,
                                                      "--implementation-report", impl_path)
                            implementation = read(impl_path)
                            self.assertEqual(report["summary"], {"total": index["summary"]["case_count"],
                                "passed": index["summary"]["case_count"], "failed": 0, "skipped": 0})
                            for kind, document in (("conformance", report), ("implementation", implementation)):
                                self.assertEqual(document["corpus"]["name"], corpus.name)
                                self.assertEqual(document["corpus"]["root"], index["root"])
                                self.assertEqual(document["corpus"]["digest"], index["digest"])
                                if jsonschema is not None:
                                    jsonschema.Draft202012Validator(read(ROOT / f"schemas/{kind}-report.schema.json"),
                                        format_checker=jsonschema.FormatChecker()).validate(document)
                            if name == "normal":
                                normal_pairs[verb] = report_path, impl_path
                            for reader, pair in ((locations["normal"], (report_path, impl_path)),
                                                 (location, normal_pairs[verb]),
                                                 (location, (report_path, impl_path))):
                                verified = cli(reader, "verify-bundle", *arguments,
                                    "--conformance-report", pair[0], "--implementation-report", pair[1])[1]
                                self.assertEqual(verified["status"], "pass", verified)
                                self.assertEqual(verified["summary"]["failed"], 0)
                self.assertEqual(index_path.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()

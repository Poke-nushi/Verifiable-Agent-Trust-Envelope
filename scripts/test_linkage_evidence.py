"""Separate invalid linkage fixtures, submitted differences and saved evidence."""
import argparse
from contextlib import ExitStack, redirect_stderr
from copy import deepcopy
import errno
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if __spec__ and __spec__.parent:
    from . import check_repo, vate_conformance as runner
else:
    import check_repo
    import vate_conformance as runner


ROOT = Path(__file__).resolve().parents[1]
AL2 = ROOT / "conformance/al2-vate-v0.3"
SUCCESS = "post-execution-linkage-success"
MATCH = "EFFECTIVE_REQUEST_HASH_MATCH"
HASH = "effective_request_hash"
MISMATCH = "POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH"
read, write = runner.read_json, runner.write_json


def selected(case, kind):
    return next(check for check in case["linkage_checks"] if check["kind"] == kind)


def omit(case, *kinds):
    case["linkage_checks"] = [c for c in case["linkage_checks"] if c["kind"] not in kinds]


class LinkageEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="vate-linkage-")
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name).resolve()
        self.corpus = self.folder / "corpus"
        (self.corpus / "cases").mkdir(parents=True)
        shutil.copyfile(AL2 / "conformance-case.schema.json", self.corpus / "conformance-case.schema.json")
        self.index = self.corpus / "corpus.json"
        self.sut_path = self.folder / "sut.json"
        self.report = self.folder / "report.json"
        self.impl = self.folder / "impl.json"
        self.load_case(SUCCESS)

    def load_case(self, name):
        self.case = read(AL2 / "cases" / (name + ".json"))
        self.case_path = self.corpus / "cases" / (name + ".json")
        self.admission = runner.load_artifact(self.case, "admission_receipt")
        self.post = runner.load_artifact(self.case, "post_execution_receipt")
        check_repo.write_sut_result_with_generated_linkage_case(self.sut_path, name)
        self.sut = read(self.sut_path)
        self.row = next(row for row in self.sut["results"] if row["case_id"] == name)
        self.sut["results"] = [self.row]

    def install(self):
        write(self.case_path, self.case)
        self.sut["corpus"]["digest"] = runner.corpus_manifest(self.corpus)[1]
        write(self.sut_path, self.sut)

    def save_fixture(self, role, value):
        path = self.folder / (role + ".json")
        write(path, value)
        self.case["artifacts"][role] = str(path)
        self.row["artifacts"][role].update(uri=str(path), digest=dict(alg="sha-256", value=runner.sha256_file(path)))

    def save_reports(self, report):
        args = argparse.Namespace(corpus_root=str(self.corpus), report=str(self.report),
                                  conformance_report_uri=str(self.report))
        write(self.report, report)
        write(self.impl, runner.make_implementation_report(args, report))

    def bundle_checks(self):
        bundle = runner.verify_report_bundle(self.corpus, self.report, self.impl, self.sut_path)
        return {item["name"]: item for item in bundle["checks"]}

    def cli(self, command, *args, success):
        proc = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/vate_conformance.py"),
                               command, "--corpus-root", self.corpus, *args],
                              capture_output=True, text=True, timeout=30)
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(proc.returncode, 0 if success else 1, proc.stderr)
        return proc.stderr

    def compare(self):
        self.install()
        with redirect_stderr(StringIO()):
            return runner.compare_sut_results(self.corpus, self.sut_path)

    def run_main(self, report=None):
        args = ["runner", "run", "--corpus-root", str(self.corpus),
                "--report", str(report or self.report), "--implementation-report", str(self.impl)]
        with patch.object(sys, "argv", args), redirect_stderr(StringIO()) as errors:
            status = runner.main()
        return status, errors.getvalue()

    def assert_invalid(self):
        self.install()
        report = runner.run_corpus(self.corpus)
        self.assertEqual(report["summary"]["failed"], 1, report)
        with self.assertRaisesRegex(RuntimeError, "corpus.linkage"):
            runner.make_corpus_index(self.corpus)
        for mode in ("generated-receipts", "corpus-fixture-validation"):
            self.row["artifact_mode"] = mode
            if mode != "generated-receipts":
                self.row.pop("generated_artifacts", None)
            report = self.compare()
            self.assertIn("corpus.linkage." + self.case["case_id"], str(report.get("fatal_errors")))
            self.assertNotIn("sut_results", report)
            self.assertEqual(report["cases"], [])
            self.assertEqual(report["summary"], dict(total=0, failed=0, passed=0, skipped=0))
            self.assertEqual(report["request_binding_coverage"], runner.request_binding_coverage([]))
            self.assertEqual(runner.conformance_report_contract_failures(report), [])

    def test_original_request_does_not_establish_attenuated_match(self):
        omit(self.case, HASH)
        self.post["execution"][HASH] = self.admission["request"]["input_hash"]
        metadata = runner.load_artifact(self.case, "a2a_metadata")
        metadata["post_execution_receipt"]["digest"] = runner.digest_descriptor(self.post)
        for role, payload in (("post_execution_receipt", self.post), ("a2a_metadata", metadata)):
            path = self.folder / (role + ".json")
            write(path, payload)
            self.case["artifacts"][role] = str(path)
        self.row["artifacts"]["post_execution_receipt"]["digest"]["value"] = runner.sha256_file(
            self.folder / "post_execution_receipt.json")
        self.install()
        result = runner.evaluate_case(self.case_path)
        self.assertNotIn(MATCH, result["actual_reason_codes"])
        self.assertIn("attenuation.effective_request_hash", str(result["failures"]))
        self.assert_invalid()

    def test_omitted_checks_require_independent_evidence(self):
        for name in (SUCCESS, "post-execution-ap2-hnp-linkage-success"):
            self.load_case(name)
            omit(self.case, HASH, "admission_digest", "admission_receipt_id", "admission_decision")
            def codes(a, p):
                return runner.actual_linkage_reason_codes(self.case, a, p)

            self.assertIn(MATCH, codes(self.admission, self.post))
            for field, value in (("receipt_id", ""), ("receipt_id", "another"), ("decision", "deny"),
                                 ("digest", {"alg": "sha-256", "value": "0" * 64})):
                post = deepcopy(self.post)
                post["admission"][field] = value
                self.assertNotIn("ADMISSION_RECEIPT_LINKED", codes(self.admission, post))
            for left, right in [(None, None), ("bad", "bad"), (False, 0), (None, "valid"),
                                ("valid", None), ("valid", "sha-256:" + "0" * 64)]:
                a, p = deepcopy(self.admission), deepcopy(self.post)
                source, key = ((a["attenuation"], HASH) if "attenuation" in a else (a["request"], "input_hash"))
                for obj, field, value in ((source, key, left), (p["execution"], HASH, right)):
                    if value is None:
                        del obj[field]
                    elif value != "valid":
                        obj[field] = value
                p["admission"]["digest"] = runner.digest_descriptor(a)
                self.assertNotIn(MATCH, codes(a, p))

    def test_omission_warns_once_and_preserves_correct_results(self):
        omit(self.case, HASH, "admission_digest")
        self.install()
        for command, args in [
            ("index", ["--out", self.index]),
            ("run", ["--report", self.report]),
            ("compare", ["--report", self.report, "--implementation-report", self.impl,
                         "--conformance-report-uri", self.report, "--sut-results", self.sut_path]),
            ("verify-bundle", ["--report", self.folder / "bundle.json", "--conformance-report",
                               self.report, "--implementation-report", self.impl, "--sut-results", self.sut_path]),
        ]:
            warning = self.cli(command, *args, success=True)
            self.assertEqual(warning.count(SUCCESS), 1, warning)
            self.assertIn("admission_digest", warning)
            self.assertIn("attenuation.effective_request_hash", warning)
        self.assertEqual(read(self.report)["cases"][0]["actual_reason_codes"], self.row["reason_codes"])

    def test_wrong_field_and_contradictory_expectations_stop_comparison(self):
        for kind, fields in [
            (HASH, {"admission_path": "request.input_hash"}),
            ("runtime", {"post_execution_path": "execution.transaction_id"}),
            ("transaction_id", {"admission_path": "subject.runtime"}),
            ("admission_digest", {"post_execution_path": "result.output_hash"}),
            ("admission_digest", {"artifact": "post_execution_receipt"}),
            ("admission_receipt_id", {"expect_match": False}),
            ("admission_time_window", {"expect_valid": False}),
        ]:
            with self.subTest(kind=kind, fields=fields):
                self.load_case(SUCCESS)
                selected(self.case, kind).update(fields)
                self.assert_invalid()

    def test_negative_requires_an_observed_difference(self):
        self.load_case("post-execution-linkage-mismatch")
        self.assertEqual(self.compare()["summary"]["passed"], 1)
        for path, problem in (("request.input_hash", "wrong fields"), ("no.such.field", "field missing")):
            selected(self.case, HASH)["admission_path"] = path
            self.assertIn(problem, str(runner.evaluate_linkage_checks(self.case, self.admission, self.post)))
            self.assert_invalid()
        self.load_case("post-execution-linkage-mismatch")
        selected(self.case, "policy_violation")["expect_present"] = False
        self.assert_invalid()
        self.load_case("post-execution-linkage-mismatch")
        self.post["execution"][HASH] = "invalid"
        write(self.folder / "post.json", self.post)
        self.case["artifacts"]["post_execution_receipt"] = str(self.folder / "post.json")
        self.assert_invalid()

    def test_public_cases_require_a_nonempty_definition(self):
        for checks in (None, []):
            self.load_case(SUCCESS)
            if checks is None:
                del self.case["linkage_checks"]
            else:
                self.case["linkage_checks"] = checks
            self.assert_invalid()

    def test_unintended_second_mismatch_does_not_grade_an_independent_issuer(self):
        name = "post-execution-linkage-mismatch"
        for field, value in (("receipt_id", "stale"), ("digest", runner.digest_descriptor({})),
                             ("decision", "allow")):
            with self.subTest(field=field):
                self.load_case(name)
                self.post["admission"][field] = value
                self.save_fixture("post_execution_receipt", self.post)
                self.assertIn("undeclared", str(runner.evaluate_linkage_checks(self.case, self.admission, self.post)))
                self.assert_invalid()
        self.load_case(name)
        self.admission["receipt_id"] = self.post["admission"]["receipt_id"] = "new-id"
        self.post["admission"]["digest"] = runner.digest_descriptor(self.admission)
        self.save_fixture("admission_receipt", self.admission)
        self.save_fixture("post_execution_receipt", self.post)
        self.assertEqual(self.compare()["summary"]["passed"], 1)

    def test_declared_broken_admission_link_is_still_a_valid_negative(self):
        self.load_case("post-execution-linkage-mismatch")
        self.post["admission"]["digest"] = runner.digest_descriptor({})
        self.case["artifact_reference_checks"] = [{
            "artifact": "admission_receipt", "expect_match": False,
            "reference_paths": [{"artifact": "post_execution_receipt", "path": "admission.digest"}],
        }]
        self.save_fixture("post_execution_receipt", self.post)
        # The independently issued pair does not reproduce the second mismatch.
        comparison = self.compare()
        self.assertNotIn("fatal_errors", comparison)
        self.assertIn("linkage.digest_match", str(comparison["cases"][0]["failures"]))
        self.case["artifact_reference_checks"][0]["artifact"] = "post_execution_receipt"
        self.assert_invalid()

    def test_unreadable_negative_evidence_is_not_an_undeclared_mismatch(self):
        self.load_case("post-execution-linkage-mismatch")
        self.post["admission"]["digest"] = runner.digest_descriptor({})
        self.case["artifacts"]["basis"] = self.case["artifacts"]["admission_receipt"]
        self.case["artifact_reference_checks"] = [{
            "artifact": "basis", "expect_match": False,
            "reference_paths": [{"artifact": "post_execution_receipt", "path": "admission.digest"}],
        }]
        self.save_fixture("post_execution_receipt", self.post)
        self.row.pop("generated_artifacts")
        self.row.pop("artifact_mode")
        healthy = self.compare()
        self.assertEqual(healthy["summary"]["passed"], 1, healthy.get("fatal_errors"))
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(healthy)
        read_source = runner.read_case_artifact

        def interrupted(case, name):
            nonlocal failed
            if name == "basis" and not failed:
                failed = True
                return None, "cannot read artifact (OSError)"
            return read_source(case, name)

        with patch.object(runner, "read_case_artifact", interrupted):
            failed = False
            stopped = runner.compare_sut_results(self.corpus, self.sut_path)
            self.assertTrue(failed)
            self.assertEqual(stopped["summary"]["total"], 0)
            failed = False
            checks = self.bundle_checks()
            self.assertTrue(failed)
            for errors in (stopped["fatal_errors"], checks["corpus.linkage." + self.case["case_id"]]["actual"]):
                self.assertIn("cannot read artifact", str(errors))
                self.assertIn("basis", str(errors))
                self.assertNotIn("undeclared", str(errors))
        self.assertEqual(self.compare()["summary"]["passed"], 1)

    def test_denied_request_keeps_an_explicit_generic_comparison(self):
        for equal in (True, False):
            self.load_case("post-execution-after-deny")
            self.case["linkage_checks"].append({
                "kind": "path_match", "admission_path": "request.input_hash",
                "post_execution_path": "execution.effective_request_hash", "expect_match": equal,
                "reason_code": "POST_EXEC_LINKAGE_MISMATCH",
            })
            if equal:
                self.post["execution"][HASH] = self.admission["request"]["input_hash"]
                self.save_fixture("post_execution_receipt", self.post)
                ref = self.row["generated_artifacts"]["post_execution_receipt"]
                path = self.folder / ref["local_path"]
                post = read(path)
                post["execution"][HASH] = self.post["execution"][HASH]
                write(path, post)
                ref["digest"]["value"] = runner.sha256_file(path)
            else:
                self.case["expected"]["reason_codes"].append("POST_EXEC_LINKAGE_MISMATCH")
                self.row["reason_codes"] = self.case["expected"]["reason_codes"]
            report = self.compare()
            self.assertEqual(report["summary"]["passed"], 1, report)
            self.assertEqual(report["cases"][0]["actual_reason_codes"], self.case["expected"]["reason_codes"])
        self.post["admission"]["decision"] = "deny"
        self.save_fixture("post_execution_receipt", self.post)
        self.assert_invalid()

    def test_an_unreadable_gate_does_not_prove_denial(self):
        self.load_case("post-execution-after-deny")
        del self.admission["decision"]
        self.post["admission"]["digest"] = runner.digest_descriptor(self.admission)
        self.save_fixture("admission_receipt", self.admission)
        self.save_fixture("post_execution_receipt", self.post)
        self.assertIn("decision.outcome", str(runner.evaluate_linkage_checks(self.case, self.admission, self.post)))
        self.assert_invalid()

    def test_reversed_execution_is_a_window_violation_but_does_not_prove_expiry(self):
        self.load_case("post-execution-finish-after-admission-expiry")
        self.post["execution"].update(started_at="2026-05-04T03:02:00Z", finished_at="2026-05-04T03:01:00Z")
        self.save_fixture("post_execution_receipt", self.post)
        self.install()
        warning = self.cli("run", "--report", self.report, success=True)
        self.assertIn("finished before it started", warning)
        self.assertEqual(read(self.report)["cases"][0]["actual_reason_codes"], ["POST_EXEC_ADMISSION_EXPIRED"])
        self.post["execution"]["finished_at"] = "unavailable"
        self.save_fixture("post_execution_receipt", self.post)
        self.assert_invalid()

    def test_digest_violation_token_with_observed_mismatch_preserves_legacy_intent(self):
        self.load_case("post-execution-admission-digest-mismatch")
        omit(self.case, "admission_digest")
        self.install()
        self.assertIn("policy_violation only", self.cli("run", "--report", self.report, success=True))
        self.assertTrue(read(self.report)["cases"][0]["pass"])

    def test_missing_projection_field_in_fixture_cannot_be_charged_to_submitter(self):
        self.load_case("post-execution-linkage-mismatch")
        del self.post["result"]["output_hash"]
        self.save_fixture("post_execution_receipt", self.post)
        self.assertIn("result.output_hash", str(self.compare()["fatal_errors"]))
        self.assert_invalid()

    def test_unreadable_amount_cannot_prove_a_violation_even_after_an_excess(self):
        for amount in (None, {}, {"currency": "", "value": 10}, {"currency": "USD", "value": "unknown"},
                       {"currency": "EUR", "value": True}):
            with self.subTest(amount=amount):
                self.load_case("post-execution-effective-constraints-aggregate-exceeded")
                effects = self.post["result"]["side_effects"]
                effects[1]["amount"] = amount
                for first in ("20.00", "30.00"):
                    effects[0]["amount"]["value"] = first
                    self.save_fixture("post_execution_receipt", self.post)
                    reasons, errors = runner.observe_linkage(self.case, self.admission, self.post)
                    self.assertEqual(reasons, [])
                    self.assertIn("side_effects[1].amount", str(errors))
                    self.assert_invalid()

    def test_allow_cap_and_currency_require_comparable_values(self):
        self.admission.pop("attenuation")
        self.admission["decision"] = {"outcome": "allow", "reason_codes": ["POLICY_MATCH"]}
        cap = {"currency": "USD", "value": "25,00"}
        self.admission["request"]["constraints"] = {"max_amount": cap}
        effect = self.post["result"]["side_effects"][0]
        effect["amount"]["value"] = "120.00"
        self.case["linkage_checks"] = [selected(self.case, "effective_constraints")]
        reasons, errors = runner.observe_linkage(self.case, self.admission, self.post)
        self.assertEqual(reasons, [])
        self.assertIn("max_amount.value", str(errors))
        cap["value"] = "25.00"
        effect["amount"] = {"value": "10.00", "currency": "EUR"}
        self.post["admission"].update(decision="allow", digest=runner.digest_descriptor(self.admission))
        selected(self.case, "effective_constraints")["expect_valid"] = False
        self.assertEqual(runner.observe_linkage(self.case, self.admission, self.post),
                         (["POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED"], []))

    def test_malformed_check_keeps_other_fixture_diagnostics(self):
        other = "post-execution-after-deny.json"
        shutil.copyfile(AL2 / "cases" / other, self.corpus / "cases" / other)
        selected(self.case, HASH)["expect_match"] = "yes"
        self.install()
        report = runner.run_corpus(self.corpus)
        self.assertEqual(report["summary"], dict(total=1, passed=1, failed=0, skipped=0))
        self.assertIn("corpus.linkage." + SUCCESS, str(report["fatal_errors"]))
        stopped = runner.compare_sut_results(self.corpus, self.sut_path)
        self.assertNotIn("sut_results", stopped)
        self.assertIn("expect_match", str(stopped["fatal_errors"]))

    def test_broken_definitions_stop_grading_but_not_saved_file_inspection(self):
        other = "post-execution-linkage-mismatch"
        shutil.copyfile(AL2 / "cases" / (other + ".json"), self.corpus / "cases/second.json")
        data = read(ROOT / "examples/conformance/sut-results-pass.example.json")
        self.sut["results"].append(next(row for row in data["results"] if row["case_id"] == other))
        comparison = self.compare()
        self.assertEqual(comparison["summary"]["passed"], 2)
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(comparison)
        ref = self.row["generated_artifacts"]["post_execution_receipt"]
        with (self.folder / ref["local_path"]).open("ab") as stream:
            stream.write(b" ")
        for malformed in ("check", "json", "missing"):
            with self.subTest(malformed=malformed):
                if malformed == "missing":
                    self.case_path.unlink()
                elif malformed == "json":
                    self.case_path.write_text("{", encoding="utf-8")
                else:
                    del selected(self.case, HASH)["expect_match"]
                    write(self.case_path, self.case)
                self.assertEqual(runner.run_corpus(self.corpus)["summary"]["passed"], 1)
                if malformed != "missing":
                    stopped = runner.compare_sut_results(self.corpus, self.folder / "absent.json")
                    self.assertNotIn("sut_results", stopped)
                    self.assertEqual(stopped["cases"], [])
                    self.assertNotIn("sut_results", str(stopped["fatal_errors"]))
                checks = self.bundle_checks()
                self.assertTrue(any("expected submitted artifact digest" in c.get("details", "")
                                    for c in checks.values() if not c["pass"]))
                if malformed == "check":
                    for key in ("request_binding.coverage_summary", "sut_results.results.structure",
                                "conformance_report.cases.coverage"):
                        self.assertTrue(checks[key]["pass"], checks[key])

    def test_duplicate_case_ids_and_missing_inputs_issue_no_implementation_report(self):
        self.sut_path = self.folder / "submission/sut.json"
        self.sut_path.parent.mkdir()
        self.install()
        for issue in ("duplicate", "missing"):
            with self.subTest(issue=issue):
                if issue == "duplicate":
                    write(self.corpus / "cases/copy.json", self.case)
                else:
                    (self.corpus / "cases/copy.json").unlink()
                    self.case["artifacts"]["extra"] = str(self.folder / "missing.json")
                    self.install()
                target = self.folder / (issue + "-diagnostic.json")
                self.cli("compare", "--sut-results", self.sut_path, "--report", target,
                         "--implementation-report", self.impl, success=False)
                self.assertFalse(self.impl.exists())
                self.assertEqual(read(target)["summary"]["total"], 0)
                self.assertNotIn("sut_results", read(target))

    def test_first_observation_orders_multiple_violations(self):
        self.load_case("post-execution-linkage-mismatch")
        token = selected(self.case, "policy_violation")
        # The token alone does not compare the hashes.
        self.post["execution"][HASH] = self.admission["attenuation"][HASH]
        self.case["linkage_checks"] = [token]
        with redirect_stderr(StringIO()) as stderr:
            self.assertEqual(runner.observe_linkage(self.case, self.admission, self.post, warn=True),
                             ([MISMATCH], []))
        self.assertIn("policy_violation only", stderr.getvalue())
        runtime = {"kind": "runtime", "admission_path": "subject.runtime",
                   "post_execution_path": "execution.runtime", "expect_match": False,
                   "reason_code": "POST_EXEC_RUNTIME_MISMATCH"}
        self.post["execution"]["runtime"] = "other"
        for checks in ([runtime, token, runtime], [token, runtime, token]):
            self.case["linkage_checks"] = checks
            expected = [c["reason_code"] for c in checks[:2]]
            self.assertEqual(runner.observe_linkage(self.case, self.admission, self.post), (expected, []))

    def test_missing_timestamp_does_not_prove_expiry(self):
        self.load_case("post-execution-after-admission-expiry")
        self.assertEqual(runner.evaluate_linkage_checks(self.case, self.admission, self.post), [])
        del self.admission["expires_at"]
        errors = runner.evaluate_linkage_checks(self.case, self.admission, self.post)
        self.assertIn("admission timestamps must be valid", str(errors))

    def test_custom_path_match_keeps_generic_reason(self):
        selected(self.case, HASH).update(kind="path_match", reason_code="POST_EXEC_LINKAGE_MISMATCH")
        self.install()
        self.assertEqual(self.cli("run", "--report", self.report, success=True), "")
        self.post["execution"][HASH] = self.admission["request"]["input_hash"]
        self.assertEqual(runner.actual_linkage_reason_codes(self.case, self.admission, self.post),
                         ["POST_EXEC_LINKAGE_MISMATCH"])

    def test_reissued_admission_uses_the_generated_pair_for_every_fixture_alias(self):
        other = self.folder / "alternate.json"
        write(other, self.admission)
        internal = tempfile.TemporaryDirectory(prefix="vate-reissued-", dir=ROOT)
        self.addCleanup(internal.cleanup)
        inside = Path(internal.name) / "alternate.json"
        write(inside, self.admission)
        self.case["artifacts"]["alias"] = str(other)
        check = selected(self.case, "admission_digest")
        for ref in (None, "alias", str(inside.relative_to(ROOT)), str(other)):
            with self.subTest(ref=ref):
                if ref:
                    check["artifact"] = ref
                else:
                    del check["artifact"]
                report = self.compare()
                self.assertEqual(report["summary"]["passed"], 1, report)
        check["artifact"] = os.path.relpath(other, ROOT)
        report = self.compare()
        self.assertEqual(report["summary"]["total"], 0)
        self.assertIn("relative selector leaves checkout ROOT", str(report["fatal_errors"]))
        check["artifact"] = str(other)
        write(other, dict(self.admission, receipt_id="another"))
        self.assert_invalid()

    def test_generated_only_differences_fail_the_submission(self):
        omit(self.case, HASH, "admission_digest")
        ref = self.row["generated_artifacts"]["post_execution_receipt"]
        path = self.folder / ref["local_path"]
        original = read(path)
        for block, field, replacement in (
            ("execution", HASH, self.admission["request"]["input_hash"]),
            ("admission", "receipt_id", "wrong"),
            ("admission", "uri", "different.json"),
            ("admission", "digest", runner.digest_descriptor(self.admission)),
        ):
            post = deepcopy(original)
            post[block][field] = replacement
            write(path, post)
            ref["digest"]["value"] = runner.sha256_file(path)
            report = self.compare()
            self.assertNotIn("fatal_errors", report)
            self.assertEqual(report["summary"]["failed"], 1)
            self.assertIn("generated_artifacts.linkage", str(report["cases"][0]["failures"]))

    def use_admission_case(self):
        self.case["category"] = "positive"
        del self.case["expected"]["post_execution_outcome"]
        self.case["expected"]["admission_decision"] = self.admission["decision"]["outcome"]
        self.case["expected"]["reason_codes"] = self.row["reason_codes"] = self.admission["decision"]["reason_codes"]
        self.row["outcome"] = self.admission["decision"]["outcome"]

    def assert_bad_admission_fixture(self, problem):
        self.install()
        self.assertIn(problem, str(runner.run_corpus(self.corpus)["cases"][0]["failures"]))
        with self.assertRaisesRegex(RuntimeError, "corpus.fixture"):
            runner.make_corpus_index(self.corpus)
        for mode in ("generated-receipts", "corpus-fixture-validation"):
            self.row["artifact_mode"] = mode
            if mode == "corpus-fixture-validation":
                self.row.pop("generated_artifacts", None)
            report = self.compare()
            self.assertNotIn("sut_results", report)
            self.assertEqual(report["summary"]["total"], 0)
            self.assertIn(problem, str(report["fatal_errors"]))

    def test_non_linkage_case_only_rebinds_aliases_of_the_selected_admission(self):
        self.use_admission_case()
        alias = self.folder / "receipt.json"
        self.case["artifacts"]["alias"] = str(alias)
        selected(self.case, "admission_digest")["artifact"] = "alias"
        write(alias, self.admission)
        self.assertEqual(self.compare()["summary"]["passed"], 1)
        write(alias, dict(self.admission, receipt_id="another"))
        self.assert_bad_admission_fixture("does not identify")

    def test_admission_case_does_not_grade_a_missing_fixture_field_against_the_submitter(self):
        self.use_admission_case()
        del self.case["artifact_reference_checks"]
        del self.case["linkage_checks"]
        self.assertEqual(self.compare()["summary"]["passed"], 1)
        del self.admission["policy"]["policy_ref"]
        self.post["admission"]["digest"] = runner.digest_descriptor(self.admission)
        self.save_fixture("admission_receipt", self.admission)
        self.save_fixture("post_execution_receipt", self.post)
        self.assert_bad_admission_fixture("policy_ref")

    def test_declared_linkage_checks_are_not_weaker_in_an_admission_case(self):
        for change, expected in (("path", "wrong fields"), ("stale", "undeclared"),
                                 ("amount", "amount.value"), ("time", "timestamps")):
            with self.subTest(change=change):
                self.load_case(SUCCESS)
                self.use_admission_case()
                del self.case["artifact_reference_checks"]
                if change == "path":
                    selected(self.case, HASH)["admission_path"] = "request.input_hash"
                    self.post["execution"][HASH] = self.admission["request"]["input_hash"]
                elif change == "stale":
                    omit(self.case, "admission_digest")
                    self.post["admission"]["digest"]["value"] = "0" * 64
                elif change == "amount":
                    selected(self.case, "effective_constraints")["expect_valid"] = False
                    self.post["result"]["side_effects"][0]["amount"]["value"] = "unknown"
                else:
                    selected(self.case, "admission_time_window")["expect_valid"] = False
                    self.post["execution"]["started_at"] = "unknown"
                self.save_fixture("post_execution_receipt", self.post)
                self.assert_bad_admission_fixture(expected)

    def test_invalid_admission_reason_order_is_a_fixture_error(self):
        self.use_admission_case()
        self.case["expected"]["reason_codes"] = ["POLICY_MATCH", "EVIDENCE_VERIFIED"]
        self.assert_bad_admission_fixture("expected_reason_codes")

    def invalid_admission_reasons(self):
        allow = "post-execution-ap2-hnp-linkage-success"
        deny = "post-execution-after-deny"
        return (
            (allow, ["EVIDENCE_VERIFIED", "FAIL_CLOSED"], "FAIL_CLOSED requires deny outcome"),
            (SUCCESS, [*self.admission["decision"]["reason_codes"], "FAIL_CLOSED"],
             "FAIL_CLOSED requires deny outcome"),
            (allow, ["EVIDENCE_VERIFIED", "EVIDENCE_VERIFIED"], "duplicate reason codes are not allowed"),
            (allow, ["POLICY_MATCH", "EVIDENCE_VERIFIED"], "POLICY_MATCH must be last for allow outcomes"),
            (deny, ["FAIL_CLOSED", "AUDIENCE_MISMATCH"], "FAIL_CLOSED must be last"),
            (deny, ["FAIL_CLOSED"], "FAIL_CLOSED must follow a primary denial reason"),
        )

    def test_linkage_admission_reasons_rejected_by_all_four_commands(self):
        for name, codes, error in self.invalid_admission_reasons():
            with self.subTest(name=name, codes=codes):
                self.case_path.unlink(missing_ok=True)
                self.load_case(name)
                saved = self.compare()
                self.assertEqual(saved["summary"]["passed"], 1, saved)
                index = runner.make_corpus_index(self.corpus)
                self.admission["decision"]["reason_codes"] = codes
                self.post["admission"]["digest"] = runner.digest_descriptor(self.admission)
                self.save_fixture("admission_receipt", self.admission)
                self.save_fixture("post_execution_receipt", self.post)
                if "a2a_metadata" in self.case["artifacts"]:
                    metadata = runner.load_artifact(self.case, "a2a_metadata")
                    metadata["admission_receipt"]["digest"] = runner.digest_descriptor(self.admission)
                    metadata["post_execution_receipt"]["digest"] = runner.digest_descriptor(self.post)
                    path = self.folder / "metadata.json"
                    write(path, metadata)
                    self.case["artifacts"]["a2a_metadata"] = str(path)
                self.install()
                problem = "admission_receipt.decision.reason_codes: " + error
                with self.assertRaisesRegex(RuntimeError, problem):
                    runner.make_corpus_index(self.corpus)
                run = runner.run_corpus(self.corpus)
                self.assertEqual(run["cases"][0]["failures"], [problem])
                stopped = self.compare()
                self.assertEqual(stopped["cases"], [])
                self.assertIn(problem, str(stopped["fatal_errors"]))
                # Recompute the outer descriptors so a stale digest cannot explain the rejection.
                index["manifest"], index["digest"], errors = runner.corpus_manifest(self.corpus)
                self.assertEqual(errors, [])
                write(self.index, index)
                saved["corpus"].update(digest=index["digest"], artifact_count=len(index["manifest"]))
                saved["sut_results"]["digest"] = runner.digest_descriptor(self.sut)
                self.save_reports(saved)
                check = self.bundle_checks()["corpus.linkage." + name]
                self.assertFalse(check["pass"])
                self.assertEqual(check["actual"], [problem])

    def test_generated_admission_reasons_are_checked_against_their_own_decision(self):
        invalid = [(name, codes, "reason_codes: " + error)
                   for name, codes, error in self.invalid_admission_reasons()]
        invalid.extend((
            (SUCCESS, None, "reason_codes: expected array"),
            (SUCCESS, "POLICY_MATCH", "reason_codes: expected array"),
            (SUCCESS, ["EVIDENCE_VERIFIED", 1], "reason_codes[1]: expected non-empty string"),
        ))
        for name, codes, error in invalid:
            with self.subTest(name=name, codes=codes):
                self.case_path.unlink(missing_ok=True)
                self.load_case(name)
                self.assertEqual(self.compare()["summary"]["passed"], 1)
                refs = self.row["generated_artifacts"]
                admission_path = self.folder / refs["admission_receipt"]["local_path"]
                post_path = self.folder / refs["post_execution_receipt"]["local_path"]
                admission, post = read(admission_path), read(post_path)
                admission["decision"]["reason_codes"] = codes
                post["admission"]["digest"] = runner.digest_descriptor(admission)
                write(admission_path, admission)
                write(post_path, post)
                for ref in refs.values():
                    ref["digest"]["value"] = runner.sha256_file(self.folder / ref["local_path"])
                report = self.compare()
                self.assertEqual(report["summary"]["failed"], 1)
                failures = report["cases"][0]["failures"]
                prefix = "generated_artifacts.admission_receipt.decision."
                self.assertEqual([f for f in failures if f.startswith(prefix + "reason_codes")],
                                 [prefix + error], failures)
                self.assertNotIn("digest mismatch", str(failures))

    def test_named_fixture_contradictions_cannot_be_satisfied_by_reporting_pass(self):
        for name, expectation in (("result.policy_violations", "fail"),
                                  ("decision.outcome", "fail"), ("policy.policy_version", "absent")):
            with self.subTest(name=name):
                self.load_case(SUCCESS)
                self.use_admission_case()
                self.case["expected"]["checks"] = [{"name": name, "expected": expectation}]
                self.row["checks"] = [{"name": name, "pass": True}]
                self.assert_bad_admission_fixture("check " + name)
                self.row["checks"][0]["pass"] = False
                self.assertEqual(self.compare()["summary"]["total"], 0)

        self.case_path.unlink()
        self.load_case("post-execution-linkage-mismatch")
        self.use_admission_case()
        self.case["expected"]["checks"] = [{"name": "result.policy_violations", "expected": "fail"}]
        self.row["checks"] = [{"name": "result.policy_violations", "pass": True}]
        self.assertEqual(self.compare()["summary"]["passed"], 1)

    def test_unreadable_selected_input_is_not_an_absent_field_or_a_submission_failure(self):
        self.use_admission_case()
        self.case.pop("artifact_reference_checks")
        artifact = self.folder / "metadata.json"
        self.case["artifacts"]["a2a_metadata"] = str(artifact)
        name = "a2a_metadata.optional"
        self.case["expected"]["checks"] = [{"name": name, "expected": "absent"}]
        self.row["checks"] = [{"name": name, "pass": True}]
        write(artifact, {})
        self.assertEqual(self.compare()["summary"]["passed"], 1)
        generated = self.row["generated_artifacts"]
        for raw in ("{", "[]", "null"):
            with self.subTest(raw=raw):
                self.row["generated_artifacts"] = generated
                artifact.write_text(raw)
                self.assert_bad_admission_fixture("a2a_metadata")

        # The submitter can supply the exact bytes and still have nothing
        # to compare against if the selected corpus input is unreadable.
        self.case["expected"]["checks"] = []
        self.case["sut_inputs"] = [dict(artifact="a2a_metadata", role="metadata", media_type="application/json")]
        self.row["checks"] = []
        ref = dict(case_artifact="a2a_metadata", role="metadata", uri=str(artifact),
                   media_type="application/json", digest=dict(alg="sha-256", value=runner.sha256_file(artifact)))
        self.row["artifacts"] = {"input_artifacts": [ref]}
        self.assert_bad_admission_fixture("a2a_metadata")
        write(artifact, {})
        ref["digest"]["value"] = runner.sha256_file(artifact)
        self.assertEqual(self.compare()["summary"]["passed"], 1)
        ref["digest"]["value"] = "0" * 64
        self.assertEqual(self.compare()["summary"]["failed"], 1)

    def test_unreadable_proof_cannot_establish_an_expected_negative(self):
        self.case = read(AL2 / "cases/deny-jose-es384-not-allowed.json")
        # The well-formed example fails for the intended algorithm reason.
        self.install()
        runner.make_corpus_index(self.corpus)
        proof = self.folder / "proof.json"
        proof.write_text("[]")
        self.case["artifacts"]["jose_proof"] = str(proof)
        self.case["expected"]["checks"] = [dict(name="jose.protected_header", expected="fail")]
        for explicit in (False, True):
            with self.subTest(explicit=explicit):
                if explicit:
                    self.case["sut_inputs"] = [
                        dict(artifact="detached_payload", role="payload", media_type="application/json")]
                self.install()
                with self.assertRaisesRegex(RuntimeError, "jose_proof"):
                    runner.make_corpus_index(self.corpus)
                result = runner.compare_sut_results(self.corpus, self.folder / "not-read.json")
                self.assertEqual(result["summary"]["total"], 0)
                self.assertIn("jose_proof", str(result["fatal_errors"]))

    def test_missing_jose_observation_cannot_satisfy_a_negative_expectation(self):
        self.case = read(AL2 / "cases/deny-jose-es384-not-allowed.json")
        del self.case["jose_checks"]
        for name in ("jose.protected_header", "jose.detached_payload_digest", "jose.signing_input"):
            self.case["expected"]["checks"] = [dict(name=name, expected="fail")]
            self.install()
            with self.assertRaisesRegex(RuntimeError, "requires a readable jose_checks entry"):
                runner.make_corpus_index(self.corpus)
            result = runner.compare_sut_results(self.corpus, self.sut_path)
            self.assertEqual(result["summary"]["total"], 0)
            self.assertIn(name, str(result["fatal_errors"]))
            self.case["jose_checks"] = []
        self.case["expected"]["checks"] = []
        self.install()
        runner.make_corpus_index(self.corpus)

    def test_named_jose_checks_observe_each_relationship_after_an_earlier_failure(self):
        self.case = read(AL2 / "cases/deny-jose-payload-digest-mismatch.json")
        proof = runner.load_artifact(self.case, "jose_proof")
        path = self.folder / "proof.json"
        self.case["artifacts"]["jose_proof"] = str(path)
        check = self.case["jose_checks"][0]
        self.case["expected"]["checks"] = [dict(name="jose.signing_input", expected="pass")]
        for earlier in ("payload", "header"):
            with self.subTest(earlier=earlier):
                if earlier == "header":
                    proof["protected"]["kid"] = "changed"
                    proof["detached_payload_sha256"] = runner.digest_descriptor(
                        runner.load_artifact(self.case, "detached_payload"))
                    check["expected_failure_reason"] = "SCHEMA_INVALID"
                write(path, proof)
                self.install()
                observed, errors = runner.evaluate_jose_checks(self.case)
                self.assertEqual(errors, [])
                self.assertEqual(observed, {"jose.protected_header": earlier != "header",
                                            "jose.detached_payload_digest": earlier != "payload",
                                            "jose.signing_input": True})
                runner.make_corpus_index(self.corpus)
                self.assertEqual(runner.run_corpus(self.corpus)["summary"]["passed"], 1)
        self.case["expected"]["checks"][0]["expected"] = "fail"
        self.install()
        with self.assertRaisesRegex(RuntimeError, "jose.signing_input"):
            runner.make_corpus_index(self.corpus)
        proof["signing_input_sha256"]["value"] = "0" * 64
        write(path, proof)
        runner.make_corpus_index(self.corpus)

    def test_named_jose_byte_checks_distinguish_bad_text_from_missing_text(self):
        case = read(AL2 / "cases/deny-jose-es384-not-allowed.json")
        original = runner.load_artifact(case, "jose_proof")
        payload = runner.load_artifact(case, "detached_payload")
        for field, name, reason in (
            ("protected_b64u", "jose.protected_header", "SCHEMA_INVALID"),
            ("detached_payload_b64u", "jose.detached_payload_digest", "DIGEST_MISMATCH"),
        ):
            with self.subTest(field=field):
                proof = deepcopy(original)
                proof[field] += "*"
                raw = (proof["protected_b64u"] + "." + proof["detached_payload_b64u"]).encode("ascii")
                proof["signing_input_sha256"]["value"] = hashlib.sha256(raw).hexdigest()
                valid, failure, observations = runner.evaluate_jose_check(proof, payload, {}, {})
                self.assertFalse(valid)
                self.assertEqual(failure, reason)
                self.assertIs(observations[name], False)
                self.assertIs(observations["jose.signing_input"], True)
                proof["signing_input_sha256"]["value"] = "0" * 64
                self.assertIs(runner.jose_byte_observations(proof, payload)["jose.signing_input"], False)
                for missing in ("", None, False):
                    proof[field] = missing
                    observations = runner.jose_byte_observations(proof, payload)
                    self.assertNotIn(name, observations)
                    self.assertNotIn("jose.signing_input", observations)
                proof[field] = "声"
                observations = runner.jose_byte_observations(proof, payload)
                self.assertIs(observations[name], False)
                self.assertNotIn("jose.signing_input", observations)

    def test_declared_digest_text_can_be_wrong_without_being_missing(self):
        case = read(AL2 / "cases/deny-jose-es384-not-allowed.json")
        original = runner.load_artifact(case, "jose_proof")
        payload = runner.load_artifact(case, "detached_payload")
        for field, name, reason in (
            ("detached_payload_sha256", "jose.detached_payload_digest", "DIGEST_MISMATCH"),
            ("signing_input_sha256", "jose.signing_input", "SIGNATURE_INVALID"),
        ):
            for text in ("0", "unknown", "", None, 0):
                with self.subTest(field=field, text=text):
                    proof = deepcopy(original)
                    proof[field]["value"] = text
                    valid, failure, observed = runner.evaluate_jose_check(proof, payload, {}, {})
                    self.assertFalse(valid)
                    if isinstance(text, str) and text:
                        self.assertEqual(failure, reason)
                        self.assertIs(observed[name], False)
                    else:
                        self.assertEqual(failure, "SCHEMA_INVALID")
                        self.assertNotIn(name, observed)
            proof[field] = {"alg": "other", "value": "0"}
            self.assertNotIn(name, runner.jose_byte_observations(proof, payload))

    def test_missing_jose_digest_cannot_stand_in_for_a_measured_difference(self):
        self.case = read(AL2 / "cases/deny-jose-es384-not-allowed.json")
        check = self.case["jose_checks"][0]
        self.case["expected"]["checks"] = []
        original = runner.load_artifact(self.case, "jose_proof")
        path = self.folder / "proof.json"
        self.case["artifacts"]["jose_proof"] = str(path)
        for field, reason in (("signing_input_sha256", "SIGNATURE_INVALID"),
                              ("detached_payload_sha256", "DIGEST_MISMATCH")):
            for bad in (None, {"alg": "sha-512", "value": "0"}, {"alg": "sha-256", "value": ""}):
                with self.subTest(field=field, bad=bad):
                    proof = deepcopy(original)
                    if bad is None:
                        del proof[field]
                    else:
                        proof[field] = bad
                    write(path, proof)
                    check["expected_failure_reason"] = reason
                    self.install()
                    self.assertIn("SCHEMA_INVALID", str(runner.run_corpus(self.corpus)["cases"][0]["failures"]))
                    with self.assertRaisesRegex(RuntimeError, "SCHEMA_INVALID"):
                        runner.make_corpus_index(self.corpus)
                    result = runner.compare_sut_results(self.corpus, self.folder / "unread.json")
                    self.assertIn("SCHEMA_INVALID", str(result["fatal_errors"]))
                    self.assertNotIn("sut_results", result)
                    check["expected_failure_reason"] = "SCHEMA_INVALID"
                    self.install()
                    runner.make_corpus_index(self.corpus)
                    self.assertEqual(runner.run_corpus(self.corpus)["summary"]["passed"], 1)

    def test_an_unreadable_jose_entry_cannot_borrow_the_other_entrys_results(self):
        case = read(AL2 / "cases/deny-jose-es384-not-allowed.json")
        check = case["jose_checks"][0]
        unavailable = dict(check, proof_package="missing")
        case["artifacts"]["missing"] = str(self.folder / "missing.json")
        for entries in ([check, unavailable], [unavailable, check]):
            case["jose_checks"] = entries
            observations, failures = runner.evaluate_jose_checks(case)
            self.assertEqual(observations, {})
            self.assertIn("jose missing", str(failures))

    def test_named_jose_checks_require_the_declared_format_and_ignore_digest_annotations(self):
        self.case = read(AL2 / "cases/deny-jose-es384-not-allowed.json")
        proof = runner.load_artifact(self.case, "jose_proof")
        path = self.folder / "declared-proof.json"
        self.case["artifacts"]["jose_proof"] = str(path)
        for field in ("detached_payload_sha256", "signing_input_sha256"):
            proof[field]["annotation"] = "example"
        write(path, proof)
        self.case["expected"]["checks"] = [dict(name="jose.signing_input", expected="pass")]
        self.install()
        runner.make_corpus_index(self.corpus)
        self.assertEqual(runner.run_corpus(self.corpus)["summary"]["passed"], 1)
        for field in ("proof_type", "payload_canonicalization"):
            write(path, dict(proof, **{field: "unsupported"}))
            for expected in ("pass", "fail"):
                with self.subTest(field=field, expected=expected):
                    self.case["expected"]["checks"][0]["expected"] = expected
                    self.install()
                    with self.assertRaisesRegex(RuntimeError, "jose.signing_input"):
                        runner.make_corpus_index(self.corpus)
                    result = runner.compare_sut_results(self.corpus, self.sut_path)
                    self.assertEqual(result["summary"]["total"], 0)
                    self.assertIn("jose.signing_input", str(result["fatal_errors"]))

    def test_missing_jose_values_cannot_borrow_observations_from_another_entry(self):
        self.case = read(AL2 / "cases/deny-jose-payload-digest-mismatch.json")
        path = self.folder / "second.json"
        self.case["artifacts"]["second"] = str(path)
        self.case["jose_checks"].append(dict(self.case["jose_checks"][0], proof_package="second"))
        for field, name, value in (("protected", "jose.protected_header", None),
                                   ("detached_payload_sha256", "jose.detached_payload_digest", None),
                                   ("protected_b64u", "jose.signing_input", "声"),
                                   ("signing_input_sha256", "jose.signing_input", None)):
            with self.subTest(field=field):
                proof = runner.load_artifact(self.case, "jose_proof")
                proof[field] = value
                write(path, proof)
                self.case["expected"]["checks"] = [dict(name=name, expected="absent")]
                self.install()
                with self.assertRaisesRegex(RuntimeError, name):
                    runner.make_corpus_index(self.corpus)
                result = runner.compare_sut_results(self.corpus, self.sut_path)
                self.assertEqual(result["summary"]["total"], 0)
                self.assertIn(name, str(result["fatal_errors"]))

    def test_evidence_result_requires_at_least_one_verified_item(self):
        self.case = read(AL2 / "cases/deny-empty-evidence-refs.json")
        self.case.pop("artifact_reference_checks")
        receipt = runner.load_artifact(self.case, "admission_receipt")
        self.case["expected"]["checks"] = [dict(name="evidence.verification.result", expected="fail")]
        self.case["artifacts"]["admission_receipt"] = str(self.folder / "receipt.json")
        for items, expected in ((receipt["evidence"], "fail"), ([], "fail"), (self.admission["evidence"], "pass")):
            with self.subTest(size=len(items)):
                write(self.folder / "receipt.json", dict(receipt, evidence=items))
                self.case["expected"]["checks"][0]["expected"] = expected
                self.install()
                self.assertEqual(runner.run_corpus(self.corpus)["summary"]["passed"], 1)
                runner.make_corpus_index(self.corpus)
                self.case["expected"]["checks"][0]["expected"] = "pass" if expected == "fail" else "fail"
                self.install()
                with self.assertRaisesRegex(RuntimeError, "evidence.verification.result"):
                    runner.make_corpus_index(self.corpus)

    def test_impossible_execution_flag_is_a_fixture_error_even_with_a_receipt(self):
        for name in ("deny-empty-evidence-refs", "allow-valid-admission"):
            with self.subTest(name=name):
                self.case = read(AL2 / "cases" / (name + ".json"))
                self.install()
                write(self.index, runner.make_corpus_index(self.corpus))
                self.case["expected"]["should_execute"] = not self.case["expected"]["should_execute"]
                self.install()
                with self.assertRaisesRegex(RuntimeError, "expected.should_execute"):
                    runner.make_corpus_index(self.corpus)
                self.assertEqual(self.compare()["summary"]["total"], 0)
                self.save_reports(runner.run_corpus(self.corpus))
                result = runner.verify_report_bundle(self.corpus, self.report, self.impl, None)
                self.assertIn("corpus.fixture." + name, [x["name"] for x in result["checks"] if not x["pass"]])

    def use_case_without_receipts(self):
        self.case = read(AL2 / "cases/deny-attenuation-malformed-money.json")
        self.case["artifacts"] = {"base_artifact": self.case["artifacts"]["bad_attenuation"], "mutation": {}}
        del self.case["attenuation_checks"]
        self.case["expected"]["checks"] = []
        self.row = dict(case_id=self.case["case_id"], outcome="deny", should_execute=False,
                        reason_codes=self.case["expected"]["reason_codes"], status="completed")
        self.sut["results"] = [self.row]

    def test_empty_expected_reasons_still_require_an_explicit_array(self):
        self.use_case_without_receipts()
        self.case["expected"]["reason_codes"] = []
        self.row["reason_codes"] = []
        saved = self.compare()
        self.assertEqual(saved["summary"]["passed"], 1)
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(saved)
        self.assertTrue(all(c["pass"] for c in self.bundle_checks().values()))

        del self.row["reason_codes"]
        report = self.compare()
        self.assertEqual(report["summary"]["failed"], 1)
        self.assertEqual(report["cases"][0]["failures"], ["reason_codes: expected array"])
        # The projected reasons are unchanged. Even a refreshed digest cannot
        # make the omitted field valid in the original passing comparison.
        saved["sut_results"]["digest"] = runner.digest_descriptor(self.sut)
        self.save_reports(saved)
        failures = {name: c["actual"] for name, c in self.bundle_checks().items() if not c["pass"]}
        self.assertEqual(failures, {"sut_results.envelope": ["sut_results.results[0].reason_codes: expected array"]})

    def test_execution_expectation_without_a_receipt(self):
        self.use_case_without_receipts()
        self.assertEqual(self.compare()["summary"]["passed"], 1)
        # No receipts apply. An empty map does not hide any output paths.
        self.row.update(artifact_mode="generated-receipts", generated_artifacts={})
        self.install()
        self.cli("compare", "--sut-results", self.sut_path, "--report", self.report, success=True)
        self.assertEqual(read(self.report)["summary"]["passed"], 1)
        self.case["expected"]["should_execute"] = True
        for execute in (True, False):
            self.row["should_execute"] = execute
            result = self.compare()
            self.assertEqual(result["summary"]["total"], 0)
            self.assertIn("should_execute", str(result["fatal_errors"]))

    def test_optional_linkage_checks_can_be_omitted_but_must_not_be_empty(self):
        self.use_admission_case()
        del self.case["linkage_checks"]
        self.assertEqual(self.compare()["summary"]["passed"], 1)
        self.case["linkage_checks"] = []
        self.assert_bad_admission_fixture("at least one check")

    def test_failed_reference_run_is_not_a_comparison_basis(self):
        self.use_admission_case()
        self.case["expected"]["should_execute"] = False
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.assertEqual(runner.run_corpus(self.corpus)["summary"]["failed"], 1)
        stopped = runner.compare_sut_results(self.corpus, self.folder / "absent.json")
        self.assertIn("admission_receipt.should_execute", str(stopped["fatal_errors"]))
        self.assertNotIn("sut_results", str(stopped))
        self.assertEqual(stopped["summary"]["total"], 0)

    def test_intentional_mismatch_does_not_replace_admission_reasons(self):
        self.load_case("post-execution-linkage-mismatch")
        self.use_admission_case()
        result = self.compare()
        self.assertEqual(result["summary"]["passed"], 1, result)
        self.assertEqual(result["cases"][0]["actual_reason_codes"], self.admission["decision"]["reason_codes"])

    def test_unsolicited_binding_is_a_submission_error_not_an_assessment(self):
        supplied = read(ROOT / "examples/conformance/request-binding/sut-results-fixtures.json")
        self.row["request_binding_artifacts"] = supplied["results"][0]["request_binding_artifacts"]
        report = self.compare()
        case = report["cases"][0]
        self.assertFalse(case["pass"])
        self.assertFalse(case["request_binding_required"])
        self.assertNotIn("request_binding", case)
        self.assertIn("does not require binding", str(case["failures"]))
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(report)
        self.assertTrue(all(check["pass"] for check in self.bundle_checks().values()))
        # The earlier runner attached an explicit null assessment with the error.
        case["request_binding"] = runner.evaluate_request_binding(self.case, sut_result=self.row)
        self.save_reports(report)
        self.assertTrue(all(check["pass"] for check in self.bundle_checks().values()))
        case["request_binding"]["failures"] = []
        self.save_reports(report)
        self.assertFalse(self.bundle_checks()["request_binding.coverage"]["pass"])
        del case["request_binding"]
        case["failures"] = ["unrelated failure"]
        self.save_reports(report)
        self.assertFalse(self.bundle_checks()["conformance_report.cases.sut_actual_projection"]["pass"])

    def test_unsolicited_binding_still_requires_a_well_formed_manifest_reference(self):
        ref = dict(uri="urn:binding", media_type="application/json", digest=runner.digest_descriptor({}))
        self.row["request_binding_artifacts"] = ref
        saved = self.compare()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(saved)
        self.assertTrue(all(c["pass"] for c in self.bundle_checks().values()))
        for value, field in (
            (None, ":"), ([], ":"), (dict(ref, uri=""), ".uri"), (dict(ref, uri=1), ".uri"),
            (dict(ref, local_path=""), ".local_path"), (dict(ref, local_path=None), ".local_path"),
            (dict(ref, media_type=None), ".media_type"), (dict(ref, media_type=""), ".media_type"),
            (dict(ref, media_type="text/plain"), ".media_type"), (dict(ref, digest=None), ".digest"),
            (dict(ref, digest=dict(ref["digest"], value="bad")), ".digest.value"),
        ):
            with self.subTest(value=value):
                self.row["request_binding_artifacts"] = value
                failures = self.compare()["cases"][0]["failures"]
                label = "request_binding_artifacts" + field
                self.assertEqual(sum(f.startswith(label) for f in failures), 1, failures)
                saved["sut_results"]["digest"] = runner.digest_descriptor(self.sut)
                self.save_reports(saved)
                checks = self.bundle_checks()
                self.assertEqual([k for k, v in checks.items() if not v["pass"]], ["sut_results.envelope"])
                self.assertIn(f"sut_results.results[0].{label}", str(checks["sut_results.envelope"]["actual"]))

    def test_lost_case_still_checks_declared_mode_and_does_not_follow_binding_links(self):
        report = self.compare()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(report)
        self.case_path.unlink()
        generated = self.row.pop("generated_artifacts")
        write(self.sut_path, self.sut)
        key = "sut_results.generated_artifacts.result_0"
        self.assertIn("generated_artifacts", self.bundle_checks()[key]["details"])
        self.row["generated_artifacts"] = generated
        self.row["artifact_mode"] = []
        write(self.sut_path, self.sut)
        self.assertFalse(self.bundle_checks()["sut_results.artifact_mode.result_0"]["pass"])
        self.row["artifact_mode"] = "corpus-fixture-validation"
        write(self.sut_path, self.sut)
        self.assertIn("requires generated-receipts", self.bundle_checks()[key]["details"])
        self.row["artifact_mode"] = "generated-receipts"
        self.row["request_binding_artifacts"] = {}
        path = self.folder / generated["admission_receipt"]["local_path"]
        moved = path.with_name("moved.json")
        path.rename(moved)
        path.symlink_to(moved.name)
        write(self.sut_path, self.sut)
        self.assertIn("symbolic links", self.bundle_checks()[key]["details"])

    def test_unassignable_rows_stop_comparison_before_receipt_grading(self):
        wrong = dict(self.row, outcome="deny")
        for rows, reason in (
            ([wrong, self.row], "duplicate case_id"),
            ([self.row, wrong], "duplicate case_id"),
            ([self.row, dict(self.row, case_id="other")], "unknown case_id"),
            ([self.row, None], "expected object"),
            ([{}], "expected non-empty string case_id"),
            ([{"case_id": []}], "expected non-empty string case_id"),
        ):
            self.sut["results"] = rows
            with self.subTest(reason=reason), patch.object(runner, "load_sut_generated_artifact",
                                                           side_effect=AssertionError("receipt graded")):
                report = self.compare()
                self.assertIn(reason, str(report["fatal_errors"]))
                self.assertNotIn("sut_results", report)
                self.assertEqual(report["cases"], [])
                self.assertEqual(report["summary"], dict(total=0, passed=0, failed=0, skipped=0))
                self.assertEqual(runner.conformance_report_contract_failures(report), [])
        self.sut["results"] = [wrong]
        self.assertEqual(self.compare()["summary"]["failed"], 1)

    def test_duplicate_submission_cannot_hide_changed_bytes_in_the_first_row(self):
        report = self.compare()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(report)
        self.sut["results"].append(deepcopy(self.row))
        self.row["generated_artifacts"]["admission_receipt"]["digest"]["value"] = "0" * 64
        write(self.sut_path, self.sut)
        checks = self.bundle_checks()
        self.assertFalse(checks["sut_results.results.structure"]["pass"])
        for index in (0, 1):
            check = checks[f"sut_results.generated_artifacts.result_{index}"]
            self.assertFalse(check["pass"])
            self.assertIn("duplicate result", check["details"])
            self.assertEqual("expected submitted artifact digest" in check["details"], index == 0)

    def test_saved_mixed_bundle_keeps_its_counts_and_independent_checks(self):
        purchase = ROOT / "conformance/request-binding-v1"
        shutil.copyfile(purchase / "cases/allow.json", self.corpus / "cases/allow.json")
        shutil.copytree(purchase / "fixtures/allow", self.folder / "allow")
        other = read(ROOT / "examples/conformance/request-binding/sut-results-fixtures.json")["results"][0]
        other["status"] = "skipped"
        self.sut["results"].append(other)
        report = self.compare()
        self.assertEqual(report["summary"], dict(total=2, passed=1, failed=1, skipped=1))
        index = runner.make_corpus_index(self.corpus)

        # Model a saved comparison against the same expected reasons, but a
        # contradictory per-check expectation. Bind all files to those bytes.
        selected(self.case, "admission_receipt_id")["expect_match"] = False
        self.install()
        index["manifest"], index["digest"], errors = runner.corpus_manifest(self.corpus)
        self.assertEqual(errors, [])
        write(self.index, index)
        report["corpus"]["digest"] = index["digest"]
        report["sut_results"]["digest"] = runner.digest_descriptor(self.sut)
        self.save_reports(report)

        run = runner.run_corpus(self.corpus)
        self.assertEqual(run["summary"], dict(total=2, passed=1, failed=1, skipped=0))
        self.assertEqual(runner.compare_sut_results(self.corpus, self.sut_path)["summary"],
                         dict(total=0, passed=0, failed=0, skipped=0))

        generated = "sut_results.generated_artifacts." + SUCCESS
        basis = "corpus.linkage." + SUCCESS
        checks = self.bundle_checks()
        self.assertEqual({k for k, v in checks.items() if not v["pass"]}, {basis})
        self.assertIn("not assessed", checks[generated]["details"])
        missing = runner.verify_report_bundle(self.corpus, self.report, self.impl, None)
        self.assertIn("request_binding.request-binding-allow.recomputed",
                      [check["name"] for check in missing["checks"] if not check["pass"]])
        ref = self.row["generated_artifacts"]["post_execution_receipt"]
        with (self.folder / ref["local_path"]).open("ab") as stream:
            stream.write(b" ")
        checks = self.bundle_checks()
        self.assertEqual({k for k, v in checks.items() if not v["pass"]}, {basis, generated})
        self.assertIn("digest", checks[generated]["details"])
        for rows in ([self.row], [self.row, other, other], [self.row, dict(other, artifacts={})]):
            write(self.sut_path, dict(self.sut, results=rows))
            self.assertFalse(self.bundle_checks()["request_binding.request-binding-allow.recomputed"]["pass"])

    def test_saved_shape_is_independent_of_an_unusable_fixture_and_renewed_digests(self):
        report = self.compare()
        index = runner.make_corpus_index(self.corpus)
        selected(self.case, "admission_receipt_id")["expect_match"] = False
        self.install()
        index["manifest"], index["digest"], errors = runner.corpus_manifest(self.corpus)
        self.assertEqual(errors, [])
        write(self.index, index)
        report["corpus"]["digest"] = index["digest"]
        ref = self.row["generated_artifacts"]["post_execution_receipt"]
        path = self.folder / ref["local_path"]
        original = read(path)
        for field in ("execution", "profile", HASH):
            with self.subTest(field=field):
                post = deepcopy(original)
                if field == HASH:
                    post["execution"][HASH] = "invalid"
                else:
                    del post[field]
                write(path, post)
                ref["digest"]["value"] = runner.sha256_file(path)
                write(self.sut_path, self.sut)
                report["sut_results"]["digest"] = runner.digest_descriptor(self.sut)
                self.save_reports(report)
                checks = self.bundle_checks()
                name = "sut_results.generated_artifacts." + SUCCESS
                self.assertEqual({k for k, v in checks.items() if not v["pass"]}, {"corpus.linkage." + SUCCESS, name})
                self.assertIn(field, checks[name]["details"])
                self.assertIn("not assessed", checks[name]["details"])

    def test_binding_coverage_depends_on_the_selected_admission_not_the_post_verdict(self):
        self.corpus = ROOT / "conformance/request-binding-v1"
        folder = self.folder / "purchase"
        shutil.copytree(ROOT / "examples/conformance/request-binding", folder)
        self.sut_path = folder / "sut-results-fixtures.json"
        original = read(self.sut_path)
        self.save_reports(runner.compare_sut_results(self.corpus, self.sut_path))
        duplicate = dict(original, results=original["results"] + [
            next(row for row in original["results"] if row["case_id"] == "request-binding-allow")
        ])
        write(self.sut_path, duplicate)
        stopped = runner.compare_sut_results(self.corpus, self.sut_path)
        self.assertNotIn("sut_results", stopped)
        self.assertEqual(stopped["request_binding_coverage"], runner.request_binding_coverage([]))
        checks = self.bundle_checks()
        self.assertFalse(checks["sut_results.results.structure"]["pass"])
        self.assertFalse(checks["request_binding.request-binding-allow.recomputed"]["pass"])
        for problem in ("admission_receipt", "post_execution_receipt", "empty", "mode", "outcome"):
            with self.subTest(problem=problem):
                data = deepcopy(original)
                row = next(row for row in data["results"] if row["case_id"] == "request-binding-allow")
                if problem == "empty":
                    row["artifacts"] = {}
                elif problem == "mode":
                    row["artifact_mode"] = "invalid"
                elif problem == "outcome":
                    row["outcome"] = "deny"
                else:
                    row["artifacts"][problem]["digest"]["value"] = "0" * 64
                write(self.sut_path, data)
                report = runner.compare_sut_results(self.corpus, self.sut_path)
                self.assertEqual(report["summary"]["failed"], 1)
                independent = problem in ("post_execution_receipt", "outcome")
                self.assertEqual(report["request_binding_coverage"]["satisfied_cases"], 4 if independent else 3)
                self.save_reports(report)
                checks = self.bundle_checks()
                self.assertTrue(checks["request_binding.coverage_summary"]["pass"])
                check = checks["request_binding.request-binding-allow.recomputed"]
                self.assertEqual(check["pass"], independent)
                if not independent:
                    self.assertIsNone(check["actual"]["assessment"])
                    self.assertIn("cannot recompute", check["details"])
                    self.assertIn("saved failure was reproduced", check["details"])

    def test_compare_requires_both_fixture_receipt_references(self):
        self.row.pop("generated_artifacts")
        self.row.pop("artifact_mode")
        self.assertEqual(self.compare()["summary"]["passed"], 1)
        for name in ("admission_receipt", "post_execution_receipt"):
            with self.subTest(name=name), patch.dict(self.row["artifacts"]):
                del self.row["artifacts"][name]
                self.install()
                self.cli("compare", "--sut-results", self.sut_path, "--report", self.report, success=False)
                case = read(self.report)["cases"][0]
                self.assertEqual(case["case_id"], self.row["case_id"])
                self.assertFalse(case["pass"])
                self.assertEqual(case["failures"], [f"artifacts.{name}: required for this case"])

    def test_wrong_submission_is_scored_and_a_failed_report_can_be_intact(self):
        self.row["reason_codes"] = [MISMATCH]
        for generated in (True, False):
            if not generated:
                self.row.pop("generated_artifacts")
                self.row.pop("artifact_mode")
            comparison = self.compare()
            self.assertNotIn("fatal_errors", comparison)
            self.assertEqual(comparison["summary"], dict(total=1, passed=0, failed=1, skipped=0))
            write(self.index, runner.make_corpus_index(self.corpus))
            args = argparse.Namespace(corpus_root=str(self.corpus), report=str(self.report),
                                      conformance_report_uri=str(self.report))
            write(self.report, comparison)
            write(self.impl, runner.make_implementation_report(args, comparison))
            self.assertEqual(read(self.impl)["status"], "fail")
            bundle = runner.verify_report_bundle(self.corpus, self.report, self.impl, self.sut_path)
            self.assertEqual(bundle["status"], "pass", [c for c in bundle["checks"] if not c["pass"]])

    def test_full_post_execution_linkage_reports_exact_field_and_window_failures(self):
        check = runner.post_execution_linkage_failures
        self.assertEqual(check(self.admission, self.post), [])
        start, finish = (self.post["execution"][key] for key in ("started_at", "finished_at"))
        issued, expiry = self.admission["issued_at"], self.admission["expires_at"]
        for block, key, value, expected in (
            ("execution", "transaction_id", "other", ["transaction_id mismatch"]),
            ("execution", "runtime", "other", ["runtime mismatch"]),
            ("admission", "receipt_id", "other", ["admission receipt_id mismatch"]),
            ("admission", "decision", "allow", ["admission decision mismatch"]),
            ("admission", "digest", runner.digest_descriptor({}), ["admission digest mismatch"]),
            ("execution", HASH, self.admission["request"]["input_hash"], ["effective_request_hash mismatch"]),
            ("execution", "finished_at", issued, ["execution finished before it started"]),
            ("execution", "finished_at", start, []),
            ("execution", "started_at", finish, []),
            ("execution", "started_at", "2026-05-04T03:00:07.999999Z",
             ["execution started before admission was issued"]),
            ("execution", "started_at", issued, []),
            ("execution", "finished_at", "2026-05-04T03:10:08.000001Z",
             ["execution finished after admission expiry"]),
            ("execution", "finished_at", expiry, []),
            ("execution", "started_at", None, ["execution timestamps must be valid"]),
            ("execution", "finished_at", "bad", ["execution timestamps must be valid"]),
        ):
            with self.subTest(block=block, key=key, value=value):
                post = deepcopy(self.post)
                post[block][key] = value
                self.assertEqual(check(self.admission, post), expected)

        # A start after expiry cannot also precede an in-window finish.
        # Hold the finish just outside the window to isolate the start check.
        post = deepcopy(self.post)
        after = "2026-05-04T03:10:08.000001Z"
        post["execution"].update(started_at=expiry, finished_at=expiry)
        self.assertEqual(check(self.admission, post), [])
        post["execution"]["finished_at"] = after
        self.assertEqual(check(self.admission, post), ["execution finished after admission expiry"])
        post["execution"]["started_at"] = after
        self.assertEqual(check(self.admission, post), [
            "execution started after admission expiry", "execution finished after admission expiry",
        ])

    def test_full_post_execution_linkage_propagates_admission_and_side_effect_failures(self):
        check = runner.post_execution_linkage_failures
        self.assertEqual(check(self.admission, self.post), [])
        for field, value, expected in (
            ("issued_at", None, ["admission timestamps must be valid"]),
            ("expires_at", "invalid", ["admission timestamps must be valid"]),
            ("require_new_permit", True, ["post-execution receipt must not link to an admission requiring a new permit"]),
            ("mode", "require_new_permit", ["post-execution receipt must not link to an admission requiring a new permit"]),
            (HASH, "same malformed hash", ["effective_request_hash mismatch"]),
            ("amount", "25.00", []),
            ("amount", "25.01", ["side_effects aggregate amount exceeds admitted max_amount"]),
        ):
            with self.subTest(field=field, value=value):
                admission, post = deepcopy(self.admission), deepcopy(self.post)
                if field == "amount":
                    post["result"]["side_effects"][0]["amount"]["value"] = value
                elif field in ("issued_at", "expires_at"):
                    admission[field] = value
                else:
                    admission["attenuation"][field] = value
                    if field == HASH:
                        post["execution"][HASH] = value
                post["admission"]["digest"] = runner.digest_descriptor(admission)
                self.assertEqual(check(admission, post), expected)

        self.load_case("post-execution-ap2-hnp-linkage-success")
        self.assertEqual(check(self.admission, self.post), [])
        self.admission["decision"]["outcome"] = self.post["admission"]["decision"] = "deny"
        self.post["admission"]["digest"] = runner.digest_descriptor(self.admission)
        self.assertEqual(check(self.admission, self.post), [
            "post-execution receipt must not link to a denied admission",
            "admission decision must be allow or attenuate for post-execution linkage",
        ])

    def test_full_post_execution_linkage_missing_artifacts_and_malformed_blocks(self):
        check = runner.post_execution_linkage_failures
        self.assertEqual(check(self.admission, self.post), [])
        for admission, post in ((None, self.post), (self.admission, None), (None, None)):
            self.assertEqual(check(admission, post), ["admission or post-execution artifact missing"])
        for block in ("admission", "execution"):
            for value in (None, [], "bad"):
                with self.subTest(block=block, value=value):
                    self.assertEqual(check(self.admission, dict(self.post, **{block: value})),
                                     ["post-execution admission or execution block missing"])
        for block, expected in (
            ("admission", ["admission receipt_id mismatch", "admission decision mismatch", "admission digest mismatch"]),
            ("execution", ["transaction_id mismatch", "runtime mismatch", "effective_request_hash mismatch",
                           "execution timestamps must be valid"]),
        ):
            post = deepcopy(self.post)
            del post[block]
            self.assertEqual(check(self.admission, post), expected)

    def test_success_coverage_requires_specific_positive_checks_only_for_full_linkage(self):
        check = check_repo._check_successful_linkage_coverage
        linked = ["ADMISSION_RECEIPT_LINKED", MATCH]
        for reasons in (linked + ["NO_POLICY_VIOLATIONS"], linked):
            if reasons == linked:
                del self.post["result"]["policy_violations"]
            self.assertEqual(runner.actual_linkage_reason_codes(self.case, self.admission, self.post), reasons)
            self.case["expected"]["reason_codes"] = reasons
            check(self.case, self.admission)
            for kind in ("transaction_id", "runtime", "admission_time_window", "effective_constraints",
                         "admission_digest", "effective_request_hash"):
                for mutation in ("omitted", "negative"):
                    with self.subTest(reasons=reasons, kind=kind, mutation=mutation):
                        case = deepcopy(self.case)
                        if mutation == "omitted":
                            omit(case, kind)
                        else:
                            item = selected(case, kind)
                            item["expect_valid" if "expect_valid" in item else "expect_match"] = False
                        with self.assertRaisesRegex(RuntimeError, kind):
                            check(case, self.admission)
        self.load_case("rcl-006-occurrence-action-linkage-mismatch")
        self.assertEqual(self.case["expected"]["post_execution_outcome"], "success")
        omit(self.case, "runtime")
        check(self.case, self.admission)
        self.load_case("rcl-008-full-pipeline-acceptance-control")
        check(self.case, self.admission)
        self.admission["request"]["constraints"] = {"target_resource": "urn:resource"}
        check(self.case, self.admission)
        self.admission["request"]["constraints"]["max_amount"] = {"currency": "USD", "value": "25.00"}
        with self.assertRaisesRegex(RuntimeError, "effective_constraints"):
            check(self.case, self.admission)

    def copied_linkage_repository(self):
        for directory in ("conformance", "examples"):
            check_repo.copy_fixture_tree(ROOT / directory, self.folder / directory)
        return patch.object(check_repo, "ROOT", self.folder)

    def test_repository_linkage_coverage_checks_both_shipped_corpora(self):
        with self.copied_linkage_repository():
            check_repo.check_post_execution_linkage_kind_coverage()
            for family, name, kind in (
                ("al2-vate-v0.3", SUCCESS, "runtime"),
                ("request-binding-v1", "allow", "runtime"),
                ("request-binding-v1", "attenuate", "effective_constraints"),
                ("request-binding-v1", "allow", None),
            ):
                with self.subTest(family=family, name=name, kind=kind), ExitStack() as cleanup:
                    path = self.folder / "conformance" / family / "cases" / f"{name}.json"
                    cleanup.callback(path.write_bytes, path.read_bytes())
                    case = read(path)
                    if kind is None:
                        del case["linkage_checks"]
                    else:
                        omit(case, kind)
                    write(path, case)
                    diagnostic = f"{case['case_id']}: missing positive linkage checks: .*{kind or 'runtime'}"
                    with self.assertRaisesRegex(RuntimeError, diagnostic):
                        check_repo.check_post_execution_linkage_kind_coverage()

    def test_repository_direct_digest_match_takes_precedence_over_reported_mismatch(self):
        self.load_case("post-execution-admission-digest-mismatch")
        selected(self.case, "admission_digest")["expect_match"] = True
        del self.case["artifact_reference_checks"]
        self.post["admission"]["digest"] = runner.digest_descriptor(self.admission)
        with self.copied_linkage_repository():
            write(self.folder / "conformance/al2-vate-v0.3/cases" / self.case_path.name, self.case)
            write(self.folder / self.case["artifacts"]["post_execution_receipt"], self.post)
            check_repo.check_post_execution_linkage_kind_coverage()

    def test_repository_linkage_coverage_accepts_alternate_digest_mismatch_declarations(self):
        conformance = check_repo.load_vate_conformance_module()
        with self.copied_linkage_repository(), patch.object(conformance, "ROOT", self.folder):
            cases = self.folder / "conformance/al2-vate-v0.3/cases"
            case = read(cases / "post-execution-admission-digest-mismatch.json")
            omit(case, "admission_digest")
            del case["artifact_reference_checks"]
            case["case_id"] = "legacy-policy-only"
            write(cases / "legacy-policy-only.json", case)
            check_repo.check_post_execution_linkage_kind_coverage()

            path = cases / "rcl-006-occurrence-action-linkage-mismatch.json"
            case = read(path)
            omit(case, "admission_digest")
            ref = next(c for c in case["artifact_reference_checks"] if c["artifact"] == "admission_receipt")
            ref["expect_match"] = False
            # This relative source exists only under the copied runner ROOT.
            artifacts = case["artifacts"]
            write(self.folder / "local-admission.json", read(self.folder / artifacts["admission_receipt"]))
            artifacts["admission_receipt"] = "local-admission.json"
            post_path = self.folder / artifacts["post_execution_receipt"]
            post = read(post_path)
            post["admission"]["digest"]["value"] = "0" * 64
            write(post_path, post)
            write(path, case)
            check_repo.check_post_execution_linkage_kind_coverage()
            ref["artifact"] = "other_action"
            write(path, case)
            with self.assertRaisesRegex(RuntimeError, f"{case['case_id']}: admission digest must match"):
                check_repo.check_post_execution_linkage_kind_coverage()

    def test_repository_requires_explicit_linkage_kinds_in_each_corpus(self):
        with self.copied_linkage_repository():
            for family in ("al2-vate-v0.3", "request-binding-v1"):
                with self.subTest(family=family), ExitStack() as cleanup:
                    for path in (self.folder / "conformance" / family / "cases").glob("*.json"):
                        case = read(path)
                        if "linkage_checks" in case:
                            cleanup.callback(path.write_bytes, path.read_bytes())
                            omit(case, "admission_receipt_id", "admission_decision")
                            write(path, case)
                    with self.assertRaisesRegex(RuntimeError, f"{family}.*admission_decision.*admission_receipt_id"):
                        check_repo.check_post_execution_linkage_kind_coverage()

    def test_repository_linkage_coverage_compares_only_digest_identity(self):
        with self.copied_linkage_repository():
            path = self.folder / self.case["artifacts"]["post_execution_receipt"]
            post = read(path)
            post["admission"]["digest"]["x_note"] = "ok"
            write(path, post)
            check_repo.check_post_execution_linkage_kind_coverage()
            post["admission"]["digest"]["value"] = "0" * 64
            write(path, post)
            with self.assertRaisesRegex(RuntimeError, f"{SUCCESS}: admission digest must match"):
                check_repo.check_post_execution_linkage_kind_coverage()

    def test_linkage_coverage_handles_incomplete_case_and_check_fields(self):
        check = check_repo._check_successful_linkage_coverage
        check({"category": "linkage"}, self.admission)
        check(dict(self.case, expected={}), self.admission)
        omit(self.case, "runtime")
        self.case["linkage_checks"].extend([None, {}, {"kind": [], "expect_match": True}])
        with self.assertRaisesRegex(RuntimeError, "runtime"):
            check(self.case, self.admission)

    def test_gate_and_limits_are_distinct_from_hash_equality(self):
        self.post["result"]["side_effects"][0]["amount"]["value"] = "120.00"
        self.assertEqual(runner.actual_linkage_reason_codes(self.case, self.admission, self.post),
                         ["POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED"])
        omit(self.case, "effective_constraints")
        self.assertIn(MATCH, runner.actual_linkage_reason_codes(self.case, self.admission, self.post))
        del self.post["result"]["policy_violations"]
        self.assertNotIn("NO_POLICY_VIOLATIONS",
                         runner.actual_linkage_reason_codes(self.case, self.admission, self.post))
        self.admission["attenuation"]["require_new_permit"] = True
        self.post["admission"]["digest"] = runner.digest_descriptor(self.admission)
        self.assertNotIn(MATCH, runner.actual_linkage_reason_codes(self.case, self.admission, self.post))

    def test_bad_hashes_do_not_make_valid_negative_or_positive_evidence(self):
        for name in (SUCCESS, "post-execution-ap2-hnp-linkage-success"):
            self.load_case(name)
            for bad in ("bad", "sha-256:" + "A" * 64, True, None, 7):
                source, key = ((self.admission["attenuation"], HASH) if "attenuation" in self.admission
                               else (self.admission["request"], "input_hash"))
                source[key] = bad
                self.post["admission"]["digest"] = runner.digest_descriptor(self.admission)
                for right in (bad, "sha-256:" + "1" * 64):
                    self.post["execution"][HASH] = right
                    for expected in (False, True):
                        selected(self.case, HASH)["expect_match"] = expected
                        errors = runner.evaluate_linkage_checks(self.case, self.admission, self.post)
                        self.assertIn("comparison unavailable", str(errors))
                        self.assertNotIn(MATCH, runner.actual_linkage_reason_codes(self.case, self.admission, self.post))

    def test_invalid_basis_preserves_prior_files_and_does_not_read_submission(self):
        selected(self.case, "admission_receipt_id")["expect_match"] = False
        self.install()
        self.sut_path.unlink()
        self.sut_path = self.folder / "absent-submission/sut.json"
        self.index.write_text("previous index")
        self.impl.write_text("previous report")
        self.cli("index", "--out", self.index, success=False)
        self.assertEqual(self.index.read_text(), "previous index")
        for i in range(2):
            warning = self.cli("compare", "--sut-results", self.sut_path, "--report", self.report,
                               "--implementation-report", self.impl, success=False)
            report = read(self.report)
            self.assertNotIn("sut_results", str(report["fatal_errors"]))
            self.assertIn("--implementation-report", warning)
            if not i:
                self.assertEqual(self.impl.read_text(), "previous report")
                self.impl.unlink()
                self.report.unlink()
            else:
                self.assertFalse(self.impl.exists())
        self.report.write_bytes(b"previous conformance report")
        warning = self.cli("compare", "--sut-results", self.sut_path, "--report", self.report,
                           "--implementation-report", self.impl, success=False)
        self.assertIn("new --report", warning)
        self.assertEqual(json.loads(warning.splitlines()[-1])["summary"]["total"], 0)
        self.assertEqual(self.report.read_bytes(), b"previous conformance report")
        self.assertFalse(self.impl.exists())

    def test_damaged_check_alias_requires_a_new_verification_destination(self):
        self.case["artifacts"]["purchase_admission"] = self.case["artifacts"]["admission_receipt"]
        selected(self.case, "admission_digest")["artifact"] = "purchase_admission"
        self.install()
        self.cli("index", "--out", self.index, success=True)
        self.cli("run", "--report", self.report, "--implementation-report", self.impl,
                 "--conformance-report-uri", self.report, success=True)
        args = ("--conformance-report", self.report, "--implementation-report", self.impl, "--report")
        dest = self.folder / "prior.json"
        self.cli("verify-bundle", *args, dest, success=True)
        saved = dest.read_bytes()
        reports = [path.read_bytes() for path in (self.report, self.impl)]
        for value in ("", None, 7, ".", "..", str(self.folder),
                      str(self.folder) + "/.", str(self.folder) + "/.."):
            with self.subTest(value=value):
                self.case["artifacts"]["purchase_admission"] = value
                write(self.case_path, self.case)
                fresh = self.folder / "diagnostic.json"
                self.cli("verify-bundle", *args, fresh, success=False)
                self.assertEqual(read(fresh)["status"], "fail")
                fresh.unlink()
                dest.write_bytes(saved)
                self.cli("verify-bundle", *args, dest, success=False)
                self.assertEqual([path.read_bytes() for path in (self.report, self.impl)], reports)
                self.assertEqual(dest.read_bytes(), saved)

    def test_rejected_case_cannot_lose_its_input_to_a_diagnostic(self):
        self.save_fixture("admission_receipt", self.admission)
        report = self.compare()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(report)
        source = Path(self.case["artifacts"]["admission_receipt"])
        alias = self.folder / "alias"
        os.link(source, alias)
        before = source.read_bytes()
        del self.case["expected"]["reason_codes"]
        for invalid in (self.case, None):
            if invalid is None:
                self.case_path.write_text("{")
            else:
                write(self.case_path, invalid)
            for output in (source, alias):
                self.cli("run", "--report", output, success=False)
                self.assertEqual(source.read_bytes(), before)
                self.cli("verify-bundle", "--report", output, "--conformance-report", self.report,
                         "--implementation-report", self.impl, "--sut-results", self.sut_path, success=False)
                self.assertEqual(source.read_bytes(), before)

    def test_archived_manifest_preserves_former_inputs_after_reindexing(self):
        original = self.case["artifacts"]["admission_receipt"]
        self.save_fixture("admission_receipt", self.admission)
        source = Path(self.case["artifacts"]["admission_receipt"])
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(runner.run_corpus(self.corpus))
        saved = [p.read_bytes() for p in (self.case_path, self.index, source)]
        args = ("--conformance-report", self.report, "--implementation-report", self.impl)
        self.cli("verify-bundle", *args, "--report", self.folder / "before.json", success=True)
        self.case["artifacts"]["admission_receipt"] = original
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.assertNotIn(str(source), [x["path"] for x in read(self.index)["manifest"]])
        for present in (True, False):
            if not present:
                source.unlink()
            self.cli("verify-bundle", *args, "--report", source, success=False)
            self.assertEqual(source.read_bytes() if source.exists() else None, saved[2] if present else None)
        fresh = self.folder / "separate.json"
        self.cli("verify-bundle", *args, "--report", fresh, success=False)
        self.assertEqual(read(fresh)["status"], "fail")
        for path, content in zip((self.case_path, self.index, source), saved):
            path.write_bytes(content)
        self.cli("verify-bundle", *args, "--report", self.folder / "after.json", success=True)

    def test_partial_archived_list_reserves_known_names_and_preserves_existing_reports(self):
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(runner.run_corpus(self.corpus))
        missing = self.folder / "former.json"
        existing = self.folder / "old-report.json"
        fresh = self.folder / "new-report.json"
        existing.write_bytes(b"previous report")
        impl = read(self.impl)
        impl["corpus"]["manifest"] = [{}, {"path": str(missing), "sha256": "0" * 64}]
        write(self.impl, impl)
        args = ("--conformance-report", self.report, "--implementation-report", self.impl)
        for path in (missing, existing, fresh):
            self.cli("verify-bundle", *args, "--report", path, success=False)
        self.assertFalse(missing.exists())
        self.assertEqual(existing.read_bytes(), b"previous report")
        self.assertEqual(read(fresh)["status"], "fail")

    def test_unreadable_index_blocks_overwrite_but_allows_fresh_report_and_index_repair(self):
        self.install()
        index = runner.make_corpus_index(self.corpus)
        previous = self.folder / "previous.json"
        previous.write_bytes(b"saved bytes")
        for broken in ("{", "{}", '{"manifest":[{}]}', json.dumps(dict(index, manifest=index["manifest"][1:]))):
            with self.subTest(broken=broken[:20]):
                self.index.write_text(broken)
                self.cli("run", "--report", previous, success=False)
                self.assertEqual(previous.read_bytes(), b"saved bytes")
                self.cli("index", "--out", previous, success=False)
                self.assertEqual(previous.read_bytes(), b"saved bytes")
        self.cli("run", "--report", self.folder / "new.json", success=True)
        self.cli("index", "--out", self.index, success=True)
        self.assertEqual(read(self.index), index)

    def test_rejected_case_reports_input_errors_separately_from_title_errors(self):
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(runner.run_corpus(self.corpus))
        self.case["title"] = ""
        for broken_inputs in (False, True):
            if broken_inputs:
                self.case["sut_inputs"] = []
            write(self.case_path, self.case)
            comparison = runner.compare_sut_results(self.corpus, self.sut_path)
            self.assertEqual("sut_inputs: expected non-empty array" in str(comparison["fatal_errors"]), broken_inputs)
            report = runner.verify_report_bundle(self.corpus, self.report, self.impl, None)
            self.assertEqual(report["status"], "fail")
            errors = [c["actual"] for c in report["checks"] if c["name"].startswith("corpus.sut_inputs[")]
            self.assertEqual(len(errors), int(broken_inputs))
            if broken_inputs:
                self.assertIn("sut_inputs: expected non-empty array", errors[0])

    def test_missing_legacy_artifacts_do_not_hide_other_reference_diagnostics(self):
        self.install()
        other = read(AL2 / "cases/deny-empty-evidence-refs.json")
        path = self.corpus / "cases/other.json"
        del other["artifacts"]
        for with_inputs in (False, True):
            if with_inputs:
                other["sut_inputs"] = []
            write(path, other)
            report = runner.run_corpus(self.corpus)
            self.assertIn("artifacts: required", str(report["fatal_errors"]))
            self.assertEqual([c["case_id"] for c in report["cases"]], [] if with_inputs else [SUCCESS])
            self.assertNotIn("sut_results", runner.compare_sut_results(self.corpus, self.sut_path))
            with self.assertRaisesRegex(RuntimeError, "artifacts"):
                runner.make_corpus_index(self.corpus)

    def test_json_depth_counts_containers_and_preserves_nested_implementation_data(self):
        # Brackets and escaped quotes in strings never consume nesting depth.
        text = json.dumps('"]["\\' * 1024)
        depth = runner.MAX_JSON_DEPTH
        value = "[" * depth + text + "]" * depth
        for raw in (value, value.encode()):
            self.assertTrue(runner.json_value_equal(runner.strict_json_loads(raw), json.loads(value)))
        with self.assertRaisesRegex(ValueError, "nesting"):
            runner.strict_json_loads('{"extra":' + value + "}")
        self.sut["implementation"]["extra"] = json.loads("[" * (depth - 2) + "0" + "]" * (depth - 2))
        report = self.compare()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.assertEqual(report["summary"]["passed"], 1)
        self.save_reports(report)
        self.assertEqual([name for name, item in self.bundle_checks().items() if not item["pass"]], [])
        saved = self.folder / "verification.json"
        for _ in range(2):
            self.cli("verify-bundle", "--sut-results", self.sut_path, "--report", saved,
                     "--conformance-report", self.report, "--implementation-report", self.impl, success=True)
            self.assertEqual(json.loads(saved.read_text())["status"], "pass")

    def test_index_and_verification_can_be_read_and_replaced_at_the_input_limit(self):
        # The case fits the input limit. The index embeds it under cases[].
        nested = 0
        for _ in range(runner.MAX_JSON_DEPTH - 2):
            nested = {"item": nested}
        self.case["artifacts"]["mutation"] = nested
        self.install()
        self.cli("index", "--out", self.index, success=True)
        archived = self.folder / "archived.json"
        shutil.copyfile(self.index, archived)
        saved = self.folder / "verify.json"
        for command in ("run", "compare"):
            with self.subTest(command=command):
                extra = ["--sut-results", self.sut_path] if command == "compare" else []
                self.cli(command, "--report", self.report, "--implementation-report", self.impl,
                         *extra, success=True)
                self.cli("verify-bundle", "--conformance-report", self.report,
                         "--implementation-report", self.impl, "--report", saved, *extra, success=True)
                self.assertEqual(read(saved)["status"], "pass")
        self.cli("index", "--out", archived, success=True)
        self.assertEqual(archived.read_bytes(), self.index.read_bytes())

        # A failed verification may itself quote the deepest index field.
        index = json.loads(self.index.read_bytes())
        for marker in ("first", "second"):
            index["root"] = {marker: {"x": {"x": nested}}}
            write(self.index, index)
            self.cli("verify-bundle", "--conformance-report", self.report,
                     "--implementation-report", self.impl, "--report", saved,
                     "--sut-results", self.sut_path, success=False)
            failed = [c for c in json.loads(saved.read_bytes())["checks"] if not c["pass"]]
            self.assertEqual([c["name"] for c in failed], ["corpus_index.identity"])
            self.assertIn(marker, failed[0]["actual"]["root"])

    def test_incompatible_submission_stops_scoring_before_issuing_grades(self):
        self.install()
        for key, value in (("version", "vate-sut-results-2026-07"), ("profile", "other"),
                           ("corpus", []), ("corpus.profile", "other"),
                           ("corpus.digest", runner.digest_descriptor([])),
                           ("artifact_mode", "generated_receipts")):
            with self.subTest(key=key):
                submitted = deepcopy(self.sut)
                target = submitted["corpus"] if "." in key else submitted
                target[key.split(".")[-1]] = value
                write(self.sut_path, submitted)
                report = runner.compare_sut_results(self.corpus, self.sut_path)
                self.assertEqual(report["cases"], [])
                self.assertNotIn("sut_results", report)
                self.assertIn("sut_results." + key, str(report["fatal_errors"]))
                self.assertEqual(runner.conformance_report_contract_failures(report), [])
        # A row-level mistake still belongs to that submission alone.
        self.row["artifact_mode"] = "generated_receipts"
        report = self.compare()
        self.assertEqual(report["summary"]["failed"], 1)
        self.assertIn("artifact_mode", str(report["cases"][0]["failures"]))

    def test_an_unreadable_submission_is_not_a_list_of_missing_results(self):
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(self.compare())
        old = self.impl.read_bytes()
        data = self.sut_path.read_bytes()
        depth = runner.MAX_JSON_DEPTH
        nested = b'{"x-note":' + b"[" * depth + b"0" + b"]" * depth + b"," + data[1:]
        for raw, reason in ((nested, "nesting"), (b"{", "strict JSON"), (b"[]", "expected object"),
                            (b'{"results":{}}', "expected array"), (None, "FileNotFoundError")):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as outside:
                if raw is None:
                    self.sut_path.unlink()
                else:
                    self.sut_path.write_bytes(raw)
                output = Path(outside) / "diagnostic.json"
                warning = self.cli("compare", "--sut-results", self.sut_path, "--report", output,
                                   "--implementation-report", self.impl, success=False)
                self.assertIn("stopped before scoring", warning)
                report = read(output)
                self.assertEqual(report["summary"], dict(total=0, passed=0, failed=0, skipped=0))
                self.assertEqual(report["cases"], [])
                self.assertNotIn("sut_results", report)
                self.assertIn(reason, str(report["fatal_errors"]))
                self.assertEqual(self.impl.read_bytes(), old)
                self.assertFalse(runner.conformance_report_contract_failures(report))
        self.sut["results"] = []
        result = self.compare()
        self.assertEqual(result["cases"][0]["failures"], ["sut result missing"])
        self.assertEqual(result["sut_results"]["digest"], runner.digest_descriptor(self.sut))

    def test_unreadable_submission_cannot_verify_against_a_placeholder_digest(self):
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        report = self.compare()
        report["sut_results"]["digest"] = runner.digest_descriptor({})
        self.save_reports(report)
        self.sut_path.write_bytes(b"{")
        bundle = runner.verify_report_bundle(self.corpus, self.report, self.impl, self.sut_path)
        checks = {c["name"]: c for c in bundle["checks"]}
        self.assertFalse(checks["sut_results.json"]["pass"])
        self.assertNotIn("sut_results", bundle["artifacts"])
        self.assertFalse(checks["conformance_report.sut_results.digest"]["pass"])
        self.assertNotIn("expected", checks["conformance_report.sut_results.digest"])
        self.assertNotIn("conformance_report.cases.sut_actual_projection", checks)

        # A readable object still has a digest. A missing result array
        # cannot confirm a saved count of zero skipped cases.
        damaged = dict(self.sut, results={})
        write(self.sut_path, damaged)
        checks = self.bundle_checks()
        self.assertEqual(checks["conformance_report.sut_results.digest"]["expected"],
                         runner.digest_descriptor(damaged))
        self.assertIn("expected array", str(checks["sut_results.results.structure"]["actual"]))
        self.assertFalse(checks["conformance_report.summary.skipped"]["pass"])
        self.assertNotIn("expected", checks["conformance_report.summary.skipped"])

    def test_overdeep_input_keeps_a_diagnostic_at_each_entry_point(self):
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(self.compare())
        deep = "[" * 1600 + "0" + "]" * 1600
        for path, command in ((self.case_path, "run"), (self.sut_path, "compare"),
                              (self.report, "verify-bundle")):
            original = path.read_bytes()
            try:
                path.write_bytes(b'{"extra":' + deep.encode() + b',' + original[1:])
                with tempfile.TemporaryDirectory() as outside:
                    output = Path(outside) / "new.json"
                    args = [] if command == "run" else ["--sut-results", self.sut_path]
                    if command == "verify-bundle":
                        args.extend(["--conformance-report", self.report, "--implementation-report", self.impl])
                    self.cli(command, "--report", output, *args, success=False)
                    self.assertIn("nesting", output.read_text())
                    if command == "compare":
                        before = self.report.read_bytes()
                        warning = self.cli(command, "--report", self.report, *args, success=False)
                        self.assertIn("outside the input directories", warning)
                        self.assertEqual(self.report.read_bytes(), before)
            finally:
                path.write_bytes(original)
        ref = self.row["generated_artifacts"]["post_execution_receipt"]
        path = self.folder / ref["local_path"]
        path.write_bytes(b'{"extra":' + deep.encode() + b',' + path.read_bytes()[1:])
        ref["digest"]["value"] = runner.sha256_file(path)
        result = self.compare()
        self.assertEqual(result["summary"]["total"], 0)
        self.assertIn("nesting", str(result["fatal_errors"]))
        self.case["artifacts"]["post_execution_receipt"] = str(path)
        write(self.case_path, self.case)
        run = runner.run_corpus(self.corpus)
        self.assertIn("nesting", str(run["cases"][0]["failures"]))

    def test_only_the_fixture_can_fail_when_a_selected_source_cannot_be_read(self):
        alias = self.folder / "selected.json"
        write(alias, self.admission)
        self.case["artifacts"]["alias"] = str(alias)
        selected(self.case, "admission_digest")["artifact"] = "alias"
        self.install()
        self.save_reports(self.compare())
        write(self.index, runner.make_corpus_index(self.corpus))
        for role, phase, diagnostic in (
            ("alias", "prepare_fixture_bases", "admission digest source"),
            ("admission_receipt", "case_expectations", "admission_receipt"),
            ("post_execution_receipt", "case_expectations", "post_execution_receipt"),
        ):
            target = runner.resolve_artifact_path(self.case, role)
            original = getattr(runner, phase)
            opener = Path.open
            reads = []

            def interrupt_once(path, *args, **kwargs):
                if path == target and not reads:
                    reads.append(path)
                    raise OSError(errno.EIO, os.strerror(errno.EIO), str(target))
                return opener(path, *args, **kwargs)

            def evaluate(*args, **kwargs):
                with patch.object(Path, "open", interrupt_once):
                    return original(*args, **kwargs)

            with self.subTest(role=role):
                with patch.object(runner, phase, wraps=evaluate) as evaluation:
                    stable = runner.compare_sut_results(self.corpus, self.sut_path)
                evaluation.assert_called_once()
                self.assertEqual(stable["summary"]["passed"], 1)
                self.assertEqual(reads, [])
                with patch.object(Path, "open", interrupt_once):
                    report = runner.compare_sut_results(self.corpus, self.sut_path)
                self.assertEqual(reads, [target])
                self.assertNotIn("sut_results", report)
                self.assertEqual(report["summary"]["total"], 0)
                self.assertIn("corpus.linkage." + SUCCESS, str(report["fatal_errors"]))
                self.assertIn(runner.display_path(target), str(report["fatal_errors"]))
                reads.clear()
                with patch.object(Path, "open", interrupt_once):
                    checks = self.bundle_checks()
                self.assertEqual(reads, [target])
                self.assertFalse(checks["corpus.linkage." + SUCCESS]["pass"])
                submitted = checks["sut_results.generated_artifacts." + SUCCESS]
                self.assertTrue(submitted["pass"], submitted)
                self.assertIn("not assessed", submitted["details"])
        self.assertEqual(runner.compare_sut_results(self.corpus, self.sut_path)["summary"]["passed"], 1)

    def test_generated_pair_uses_the_checked_receipts_and_selector_without_reopening_them(self):
        alias = self.folder / "selected.json"
        write(alias, self.admission)
        self.case["artifacts"]["alias"] = str(alias)
        selected(self.case, "admission_digest")["artifact"] = "alias"
        sources = {runner.resolve_artifact_path(self.case, role)
                   for role in ("alias", "admission_receipt", "post_execution_receipt")}
        original = runner.generated_sut_artifact_failures
        opener = Path.open
        unexpected = []

        def unavailable(path, *args, **kwargs):
            if path in sources:
                unexpected.append(path)
                raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
            return opener(path, *args, **kwargs)

        def grade(*args, **kwargs):
            with patch.object(Path, "open", unavailable):
                return original(*args, **kwargs)

        for category in ("linkage", "positive"):
            if category == "positive":
                self.use_admission_case()
            self.save_reports(self.compare())
            write(self.index, runner.make_corpus_index(self.corpus))
            with self.subTest(category=category), patch.object(
                    runner, "generated_sut_artifact_failures", wraps=grade) as grading:
                report = runner.compare_sut_results(self.corpus, self.sut_path)
                grading.assert_called_once()
                grading.reset_mock()
                checks = self.bundle_checks()
                grading.assert_called_once()
                self.assertEqual(unexpected, [])
                self.assertEqual(report["summary"]["passed"], 1, report)
                self.assertEqual([k for k, c in checks.items() if not c["pass"]], [])

    def test_local_read_errors_do_not_grade_the_submission(self):
        self.save_reports(self.compare())
        write(self.index, runner.make_corpus_index(self.corpus))
        for role, ref in self.row["generated_artifacts"].items():
            target = self.folder / ref["local_path"]
            for method, code in (("stat", errno.EACCES), ("open", errno.EIO), ("open", errno.EMFILE)):
                original = getattr(Path, method)

                def unavailable(path, *args, **kwargs):
                    if path == target:
                        raise OSError(code, os.strerror(code), str(path))
                    return original(path, *args, **kwargs)

                with self.subTest(role=role, method=method, code=code), patch.object(Path, method, unavailable):
                    report = runner.compare_sut_results(self.corpus, self.sut_path)
                    self.assertEqual(report["summary"]["total"], 0)
                    self.assertNotIn("sut_results", report)
                    self.assertIn(role, str(report["fatal_errors"]))
                    self.assertIn(os.strerror(code), str(report["fatal_errors"]))
                    check = self.bundle_checks()["sut_results.generated_artifacts." + SUCCESS]
                    self.assertFalse(check["pass"])
                    self.assertIn(role, check["details"])
            content = target.read_bytes()
            target.unlink()
            missing = runner.compare_sut_results(self.corpus, self.sut_path)
            self.assertEqual(missing["summary"]["failed"], 1)
            self.assertIn("generated artifact file not found", str(missing["cases"][0]["failures"]))
            target.write_bytes(content)
            self.assertEqual(runner.compare_sut_results(self.corpus, self.sut_path)["summary"]["passed"], 1)

    def test_generated_receipt_limit_stops_scoring_but_keeps_independent_bundle_checks(self):
        refs = self.row["generated_artifacts"]
        paths = {name: self.folder / ref["local_path"] for name, ref in refs.items()}
        originals = {name: read(path) for name, path in paths.items()}
        for role in ("admission_receipt", "post_execution_receipt"):
            for depth in (runner.MAX_JSON_DEPTH, runner.MAX_JSON_DEPTH + 1):
                with self.subTest(role=role, depth=depth):
                    pair = deepcopy(originals)
                    pair[role]["x-note"] = json.loads("[" * (depth - 1) + "0" + "]" * (depth - 1))
                    pair["post_execution_receipt"]["admission"]["digest"] = runner.digest_descriptor(
                        pair["admission_receipt"])
                    for name, path in paths.items():
                        path.write_text(json.dumps(pair[name]))
                        refs[name]["digest"]["value"] = runner.sha256_file(path)
                    report = self.compare()
                    if depth == runner.MAX_JSON_DEPTH:
                        self.assertEqual(report["summary"]["passed"], 1, report["cases"][0]["failures"])
                        write(self.index, runner.make_corpus_index(self.corpus))
                        self.save_reports(report)
                        continue
                    self.assertEqual(report["cases"], [])
                    self.assertNotIn("sut_results", report)
                    self.assertIn(f"generated_artifacts.{role}", str(report["fatal_errors"]))
                    self.assertIn("runner input limit", str(report["fatal_errors"]))
                    other = next(name for name in refs if name != role)
                    paths[other].write_text("{}")
                    check = self.bundle_checks()["sut_results.generated_artifacts." + self.case["case_id"]]
                    self.assertFalse(check["pass"])
                    self.assertIn("runner input limit", check["details"])
                    self.assertIn(f"{other}.digest.value", check["details"])

    def test_index_repair_only_exempts_the_regular_index_itself(self):
        self.install()
        valid = runner.make_corpus_index(self.corpus)
        archived = self.folder / "saved-index.json"
        self.index.symlink_to(archived)
        self.cli("index", "--out", archived, success=False)
        self.assertFalse(archived.exists())
        write(archived, valid)
        before = archived.read_bytes()
        self.cli("index", "--out", archived, success=False)
        self.assertEqual(archived.read_bytes(), before)
        self.index.unlink()
        for path in (self.index, self.corpus):
            damaged = deepcopy(valid)
            damaged["manifest"].append({"path": str(path), "sha256": "0" * 64})
            write(self.index, damaged)
            self.cli("index", "--out", self.index, success=True)
            self.assertEqual(read(self.index), valid)

    def test_cyclic_input_or_directory_does_not_block_an_independent_diagnostic(self):
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(runner.run_corpus(self.corpus))
        submission = self.folder / "submission/absent.json"
        for kind in ("link", "directory", "case-link"):
            with self.subTest(kind=kind):
                link = self.corpus / ("cases/loop.json" if kind == "case-link" else "loop.json")
                if kind == "directory":
                    damaged = deepcopy(self.case)
                    damaged["artifacts"]["admission_receipt"] = str(self.folder)
                    write(self.case_path, damaged)
                else:
                    link.symlink_to(link.name)
                for command, args in (("run", []), ("compare", ["--sut-results", submission]),
                                      ("verify-bundle", ["--conformance-report", self.report,
                                                         "--implementation-report", self.impl])):
                    report = self.folder / "out" / f"{kind}-{command}.json"
                    self.cli(command, *args, "--report", report, success=False)
                    diagnostic = read(report)
                    if command == "verify-bundle":
                        self.assertEqual(diagnostic["status"], "fail")
                    else:
                        self.assertTrue(diagnostic["fatal_errors"])
                link.unlink(missing_ok=True)
                self.install()

    def test_invalid_read_selector_still_reserves_a_declared_relative_name(self):
        ref = self.row["generated_artifacts"]["post_execution_receipt"]
        ref["uri"] = ref["local_path"]
        original = self.folder / ref["local_path"]
        copy = self.folder / "copy"
        copy.mkdir()
        output = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, output)
        for index, damaged in enumerate((".", str(original), "", 7, None, "bad\x00name", "\ud800", ["invalid"])):
            with self.subTest(damaged=repr(damaged)):
                ref["local_path"] = damaged
                self.install()
                write(self.index, runner.make_corpus_index(self.corpus))
                report = output / f"report-{index}.json"
                impl = output / f"impl-{index}.json"
                self.cli("compare", "--report", report, "--implementation-report", impl,
                         "--sut-results", self.sut_path, success=False)
                self.assertEqual(read(report)["summary"]["failed"], 1)
                copied = copy / "submission.json"
                shutil.copyfile(self.sut_path, copied)
                original.unlink(missing_ok=True)
                for path in (original, copy / original.name):
                    for empty in (False, True):
                        if empty:
                            path.touch()
                        args = argparse.Namespace(command="verify-bundle", corpus_root=self.corpus,
                                                  sut_results=copied, report=path, conformance_report=report,
                                                  implementation_report=impl)
                        self.assertIsNotNone(runner.report_path_error(args))
                        self.assertEqual(path.exists(), empty)
                        if empty:
                            self.assertEqual(path.stat().st_size, 0)
                            path.unlink()
                warning = self.cli("compare", "--report", original, "--sut-results", self.sut_path,
                                   success=False)
                self.assertFalse(original.exists())
                self.assertIn("Comparison completed", warning)

    def test_unusable_receipt_names_require_a_fresh_external_report(self):
        ref = self.row["generated_artifacts"]["post_execution_receipt"]
        name = self.folder / ref["local_path"]
        name.unlink()
        with tempfile.TemporaryDirectory() as external:
            outside = Path(external) / "report.json"
            for local, uri in ((None, ""), ([name.name], "https://example.invalid/post"),
                               ("bad\x00name", None), ("../post.json", ["unknown"])):
                with self.subTest(local=local, uri=uri):
                    ref.update(local_path=local, uri=uri)
                    self.install()
                    for empty in (False, True):
                        if empty:
                            name.touch()
                        warning = self.cli("compare", "--report", name,
                                           "--sut-results", self.sut_path, success=False)
                        self.assertIn("Comparison completed", warning)
                        self.assertEqual(name.exists(), empty)
                        if empty:
                            self.assertEqual(name.stat().st_size, 0)
                            name.unlink()
                    self.cli("compare", "--report", outside, "--sut-results", self.sut_path, success=False)
                    self.assertEqual(read(outside)["summary"]["failed"], 1)
                    outside.unlink()

    def test_unlocated_receipt_protects_original_and_copy_even_with_a_directory_or_uri(self):
        ref = self.row["generated_artifacts"]["post_execution_receipt"]
        target = self.folder / ref["local_path"]
        target.unlink()
        copy = self.folder / "copy"
        copy.mkdir()
        copied = copy / "sut.json"
        with tempfile.TemporaryDirectory() as outside:
            for index, (uri, local) in enumerate((
                ("https://example.invalid/post", "."), (".", None),
                ("urn:vate:receipt:r1", ""), ("did:example:r1", None),
            )):
                with self.subTest(uri=uri, local=local):
                    ref["uri"] = uri
                    ref.pop("local_path", None)
                    if local is not None:
                        ref["local_path"] = local
                    self.install()
                    shutil.copyfile(self.sut_path, copied)
                    report = Path(outside) / f"report-{index}.json"
                    impl = Path(outside) / f"impl-{index}.json"
                    self.cli("compare", "--sut-results", self.sut_path, "--report", report,
                             "--implementation-report", impl, success=False)
                    self.assertEqual(read(report)["summary"]["failed"], 1)
                    for dest in (target, copy / target.name):
                        args = argparse.Namespace(command="verify-bundle", corpus_root=self.corpus,
                                                  sut_results=copied, report=dest, conformance_report=report,
                                                  implementation_report=impl)
                        self.assertIn("cannot identify", runner.report_path_error(args))
                        self.assertFalse(dest.exists())
                    target.touch()
                    self.cli("compare", "--sut-results", self.sut_path, "--report", target, success=False)
                    self.assertEqual(target.stat().st_size, 0)
                    target.unlink()

    def test_literal_uri_filename_and_explicit_local_name_allow_separate_reports(self):
        ref = self.row["generated_artifacts"]["post_execution_receipt"]
        original = self.folder / ref["local_path"]
        ref["uri"] = "urn:vate:receipt:r1"
        self.install()
        self.cli("compare", "--sut-results", self.sut_path, "--report", self.report, success=True)
        if os.name != "nt":
            ref.pop("local_path")
            original.rename(self.folder / ref["uri"])
            self.install()
            self.cli("compare", "--sut-results", self.sut_path, "--report", self.report, success=True)

    def test_case_definitions_must_belong_to_the_manifest(self):
        self.install()
        cases = self.case_path.parent
        shared = self.folder / "shared"
        cases.rename(shared)
        definition = shared / self.case_path.name
        # An individual file link is covered by the normal JSON scan.
        cases.mkdir()
        self.case_path.symlink_to(definition)
        self.install()
        index = runner.make_corpus_index(self.corpus)
        write(self.index, index)
        self.save_reports(self.compare())
        self.assertTrue(all(c["pass"] for c in self.bundle_checks().values()))

        # The same target reached only through a directory link is invisible
        # to the scan. Even a submission naming that partial digest must stop.
        self.case_path.unlink()
        cases.rmdir()
        cases.symlink_to(shared, target_is_directory=True)
        self.install()
        with self.assertRaisesRegex(RuntimeError, "case definition.*manifest"):
            runner.make_corpus_index(self.corpus)
        self.assertIn("case definition", str(runner.run_corpus(self.corpus)["fatal_errors"]))
        result = runner.compare_sut_results(self.corpus, self.sut_path)
        self.assertNotIn("sut_results", result)
        self.assertEqual(result["summary"]["total"], 0)
        self.assertIn("case definition", str(result["fatal_errors"]))
        self.assertTrue(any(not c["pass"] and "case definition" in str(c.get("actual"))
                            for name, c in self.bundle_checks().items() if name.startswith("corpus.manifest")))
        self.cli("index", "--out", self.index, success=False)
        self.assertEqual(read(self.index), index)
        # A new JSON report in the linked directory would become another case.
        new_case = shared / "diagnostic.json"
        self.cli("run", "--report", new_case, success=False)
        self.assertFalse(new_case.exists())
        fresh = self.folder / "run-diagnostic.json"
        original = self.impl.read_bytes()
        self.cli("run", "--report", fresh, "--implementation-report", self.impl, success=False)
        self.assertIn("case definition", str(read(fresh)["fatal_errors"]))
        self.assertEqual(self.impl.read_bytes(), original)

        # A linked directory also works if its files are independently scanned.
        cases.unlink()
        local = self.corpus / "shared"
        shared.rename(local)
        cases.symlink_to(local, target_is_directory=True)
        initial = runner.make_corpus_index(self.corpus)
        self.case["title"] += " (revised)"
        self.install()
        self.assertNotEqual(initial["digest"], runner.make_corpus_index(self.corpus)["digest"])
        self.assertEqual(self.compare()["summary"]["passed"], 1)

    def test_a_link_cannot_choose_between_two_definitions_of_one_case(self):
        self.install()
        cases = self.case_path.parent
        first = self.corpus / "first"
        second = self.corpus / "second"
        cases.rename(first)
        second.mkdir()
        alternative = second / "alternative.json"
        cases.symlink_to(first, target_is_directory=True)
        # A receipt with a case_id is not an alternative case definition.
        write(self.corpus / "annotation.json", {"case_id": self.case["case_id"]})
        write(alternative, self.case)
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(self.compare())
        self.assertTrue(all(c["pass"] for c in self.bundle_checks().values()))

        other = read(alternative)
        other["expected"]["checks"].pop()
        write(alternative, other)
        digest = runner.corpus_manifest(self.corpus)[1]
        for directory in (first, second):
            cases.unlink()
            cases.symlink_to(directory, target_is_directory=True)
            self.assertEqual(digest, runner.corpus_manifest(self.corpus)[1])
            with self.assertRaisesRegex(RuntimeError, "ambiguous linked case"):
                runner.make_corpus_index(self.corpus)
            report = runner.compare_sut_results(self.corpus, self.sut_path)
            self.assertEqual(report["summary"]["total"], 0)
            self.assertIn("ambiguous linked case", str(report["fatal_errors"]))
            self.assertTrue(any(not check["pass"] and "ambiguous linked case" in str(check.get("actual"))
                                for name, check in self.bundle_checks().items() if name.startswith("corpus.manifest")))

        cases.unlink()
        cases.mkdir()
        self.case_path.symlink_to(first / self.case_path.name)
        with self.assertRaisesRegex(RuntimeError, "ambiguous linked case"):
            runner.make_corpus_index(self.corpus)
        # A separate case with its own ID remains available in a shared pool.
        other["case_id"] += "-another"
        write(alternative, other)
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(self.compare())
        self.assertTrue(all(c["pass"] for c in self.bundle_checks().values()))

    def test_a_different_case_read_cannot_supply_the_manifest_digest(self):
        self.install()
        digest = runner.sha256_file
        changed = hashlib.sha256(self.case_path.read_bytes() + b" ").hexdigest()

        def inconsistent(path):
            return changed if path == self.case_path else digest(path)

        with patch.object(runner, "sha256_file", inconsistent):
            with self.assertRaisesRegex(RuntimeError, "case definition changed"):
                runner.make_corpus_index(self.corpus)
            report = runner.compare_sut_results(self.corpus, self.sut_path)
            self.assertIn("case definition changed", str(report["fatal_errors"]))
            self.assertNotIn("sut_results", report)

    def test_reports_use_the_manifest_checked_before_publication(self):
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        target = runner.resolve_artifact_path(self.case, "admission_receipt").resolve()
        original = runner.sha256_file
        for command in ("run", "compare"):
            source = [] if command == "run" else ["--sut-results", str(self.sut_path)]
            args = ["runner", command, "--corpus-root", str(self.corpus), *source,
                    "--report", str(self.report), "--implementation-report", str(self.impl)]
            reads = 0

            def lose_access(path):
                nonlocal reads
                if path == target:
                    reads += 1
                    if reads > 1:
                        raise OSError(errno.EIO, "read after scoring")
                return original(path)

            with self.subTest(command=command), patch.object(sys, "argv", args), \
                    patch.object(runner, "sha256_file", lose_access):
                self.assertEqual(runner.main(), 0)
                report, impl = read(self.report), read(self.impl)
                self.assertEqual(impl["corpus"]["manifest"], read(self.index)["manifest"])
                self.assertEqual(impl["corpus"]["digest"], report["corpus"]["digest"])
                self.assertEqual(impl["corpus"]["artifact_count"], report["corpus"]["artifact_count"])
                self.assertEqual(reads, 1)
            bundle = runner.verify_report_bundle(self.corpus, self.report, self.impl,
                                                 self.sut_path if source else None)
            self.assertEqual(bundle["status"], "pass", bundle)

            # If collection itself fails, preserve the last good pair.
            before = [p.read_bytes() for p in (self.report, self.impl)]
            with patch.object(sys, "argv", args), patch.object(runner, "sha256_file", lose_access), \
                    redirect_stderr(StringIO()) as errors:
                self.assertEqual(runner.main(), 1)
            self.assertIn("manifest", errors.getvalue())
            self.assertEqual(before, [p.read_bytes() for p in (self.report, self.impl)])

    def test_separate_implementation_report_rejects_a_different_or_incomplete_manifest(self):
        report = self.compare()
        args = argparse.Namespace(corpus_root=str(self.corpus), report=str(self.report),
                                  conformance_report_uri=str(self.report))
        write(self.corpus / "appendix.json", {"revision": 2})
        with self.assertRaisesRegex(ValueError, "manifest"):
            runner.make_implementation_report(args, report)
        (self.corpus / "appendix.json").unlink()
        with patch.object(runner, "sha256_file", side_effect=PermissionError("restricted")):
            with self.assertRaisesRegex(ValueError, "manifest"):
                runner.make_implementation_report(args, report)
        self.assertEqual(runner.make_implementation_report(args, report)["status"], "pass")

    def test_run_acquisition_failures_preserve_reports_and_allow_new_diagnostic(self):
        self.case["artifacts"]["alias"] = self.case["artifacts"]["admission_receipt"]
        selected(self.case, "admission_digest")["artifact"] = "alias"
        self.case["sut_inputs"] = [{"artifact": "alias", "role": "admission_receipt",
                                   "media_type": "application/json"}]
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        scenarios = [
            ("load_fixture_inputs", "admission_receipt", "open", errno.EIO),
            ("load_fixture_inputs", "post_execution_receipt", "stat", errno.EACCES),
            ("load_fixture_inputs", "admission_receipt", "open", errno.ENOENT),
            ("checked_linkage_kind", "alias", "open", errno.EIO),
            ("required_sut_artifacts", "alias", "open", errno.EIO),
            ("_evaluate_fixture", "a2a_metadata", "open", errno.EIO),
            ("evaluate_artifact_reference_checks", "admission_receipt", "open", errno.EIO),
        ]
        for index, (phase, role, method, code) in enumerate(scenarios):
            with self.subTest(phase=phase, role=role, code=code):
                self.assertEqual(self.run_main()[0], 0)
                before = [path.read_bytes() for path in (self.report, self.impl)]
                target = runner.resolve_artifact_path(self.case, role)
                evaluate = getattr(runner, phase)
                operation = getattr(Path, method)
                hits = []

                def fail_once(path, *args, **kwargs):
                    if path == target and not hits:
                        hits.append(path)
                        raise OSError(code, os.strerror(code), str(path))
                    return operation(path, *args, **kwargs)

                def interrupted(*args, **kwargs):
                    with patch.object(Path, method, fail_once):
                        return evaluate(*args, **kwargs)

                with patch.object(runner, phase, side_effect=interrupted) as entered:
                    self.assertEqual(self.run_main()[0], 0)
                entered.assert_called()
                self.assertEqual(hits, [])
                before = [path.read_bytes() for path in (self.report, self.impl)]
                acquire = runner._CorpusSnapshot.__init__
                original_resolve, original_stat = Path.resolve, Path.stat

                def resolve_normally(path, *args, **kwargs):
                    # Python 3.12 can probe stat() inside resolve() and suppress
                    # EACCES. Reserve the one-shot fault for manifest inspection.
                    with patch.object(Path, "stat", original_stat):
                        return original_resolve(path, *args, **kwargs)

                def interrupted_acquisition(*args, **kwargs):
                    with ExitStack() as patches:
                        if method == "stat":
                            patches.enter_context(patch.object(Path, "resolve", resolve_normally))
                        patches.enter_context(patch.object(Path, method, fail_once))
                        return acquire(*args, **kwargs)

                with patch.object(runner._CorpusSnapshot, "__init__", interrupted_acquisition):
                    status, message = self.run_main()
                    self.assertEqual(status, 1, message)
                    self.assertEqual(hits, [target])
                    self.assertIn("No implementation report issued", message)
                    self.assertEqual(before, [path.read_bytes() for path in (self.report, self.impl)])
                    hits.clear()
                    diagnostic = self.folder / f"run-diagnostic-{index}.json"
                    self.assertEqual(self.run_main(diagnostic)[0], 1)
                    self.assertEqual(hits, [target])
                    report = read(diagnostic)
                    errors = report["fatal_errors"]
                    self.assertIn(runner.display_path(target), str(errors))
                    if method == "stat":
                        self.assertEqual(report["summary"]["passed"], 0)
                        self.assertTrue(any(
                            runner.display_path(target) in error and "cannot inspect corpus file" in error
                            and errno.errorcode[code] in error for error in errors
                        ), errors)
                    self.assertEqual(runner.conformance_report_contract_failures(report), [])
                    self.assertEqual(before, [path.read_bytes() for path in (self.report, self.impl)])
                self.assertEqual(runner.verify_report_bundle(
                    self.corpus, self.report, self.impl, None)["status"], "pass")
                self.assertEqual(self.run_main()[0], 0)
                self.assertNotIn("fatal_errors", read(self.report))

    def test_run_binding_read_failures_preserve_reports_without_reopening_for_diagnosis(self):
        self.corpus = ROOT / "conformance/request-binding-v1"
        case = read(self.corpus / "cases/attenuate.json")
        adapter = runner.request_binding_support()
        manifest = runner.resolve_artifact_path(case, "request_binding_manifest")
        member = manifest.parent / next(adapter.manifest_entries(manifest))["path"]
        targets = [runner.resolve_artifact_path(case, role) for role in (
            "admission_request", "admission_receipt", "request_binding_manifest")] + [member]
        evaluate, read_raw = runner.evaluate_request_binding, adapter.read_raw
        for target in targets:
            with self.subTest(target=target.name):
                self.assertEqual(self.run_main()[0], 0)
                before = [path.read_bytes() for path in (self.report, self.impl)]
                hits = []

                def fail_once(path):
                    if path == target and not hits:
                        hits.append(path)
                        raise OSError(errno.EIO, os.strerror(errno.EIO), str(path))
                    return read_raw(path)

                def interrupted(*args, **kwargs):
                    with patch.object(adapter, "read_raw", fail_once):
                        return evaluate(*args, **kwargs)

                with patch.object(runner, "evaluate_request_binding", side_effect=interrupted) as entered:
                    status, message = self.run_main()
                self.assertEqual(status, 0)
                entered.assert_called()
                self.assertEqual(hits, [])
                before = [path.read_bytes() for path in (self.report, self.impl)]
                opener = Path.open

                def fail_open(path, *args, **kwargs):
                    if path == target and not hits:
                        hits.append(path)
                        raise OSError(errno.EIO, os.strerror(errno.EIO), str(path))
                    return opener(path, *args, **kwargs)

                with patch.object(adapter, "read_raw", fail_once), patch.object(Path, "open", fail_open):
                    try:
                        status, message = self.run_main()
                    except SystemExit as exc:
                        status, message = 1, str(exc)
                self.assertEqual(status, 1)
                self.assertEqual(hits, [target])
                self.assertTrue("No implementation report issued" in message
                                or "cannot identify all inputs" in message, message)
                self.assertEqual(before, [path.read_bytes() for path in (self.report, self.impl)])
                self.assertEqual(runner.verify_report_bundle(
                    self.corpus, self.report, self.impl, None)["status"], "pass")
                self.assertEqual(self.run_main()[0], 0)

    def test_run_input_contract_failure_preserves_reports_and_only_issues_new_diagnostic(self):
        name = "allow-status-fresh-at-boundary"
        self.case = read(AL2 / "cases" / (name + ".json"))
        self.case_path = self.corpus / "cases" / (name + ".json")
        self.install()
        self.cli("index", "--out", self.index, success=True)
        args = ("--report", self.report, "--implementation-report", self.impl,
                "--conformance-report-uri", self.report)
        self.cli("run", *args, success=True)
        self.assertEqual(read(self.report)["summary"], dict(total=1, passed=1, failed=0, skipped=0))
        original = deepcopy(self.case)
        saved = [path.read_bytes() for path in (self.report, self.impl)]
        for fault in ("missing-list", "empty-role", "unknown-role", "missing-role",
                      "empty-media-type", "missing-media-type"):
            self.case = deepcopy(original)
            item = self.case["sut_inputs"][0]
            if fault == "missing-list":
                del self.case["sut_inputs"]
            elif fault == "empty-role":
                item["role"] = ""
            elif fault == "unknown-role":
                item["role"] = "other"
            elif fault == "missing-role":
                del item["role"]
            elif fault == "empty-media-type":
                item["media_type"] = ""
            else:
                del item["media_type"]
            write(self.case_path, self.case)
            with self.subTest(fault=fault, destination="existing"):
                for path, content in zip((self.report, self.impl), saved):
                    path.write_bytes(content)
                message = self.cli("run", *args, success=False)
                self.assertEqual([path.read_bytes() for path in (self.report, self.impl)], saved)
                self.assertIn("No implementation report issued", message)
            with self.subTest(fault=fault, destination="new"):
                report = self.folder / (fault + "-report.json")
                implementation = self.folder / (fault + "-implementation.json")
                self.cli("run", "--report", report, "--implementation-report", implementation,
                         "--conformance-report-uri", report, success=False)
                diagnostic = read(report)
                self.assertTrue(diagnostic["fatal_errors"])
                self.assertEqual(diagnostic["cases"], [])
                self.assertEqual(diagnostic["summary"], dict(total=0, passed=0, failed=0, skipped=0))
                self.assertFalse(implementation.exists())
        for path, content in zip((self.report, self.impl), saved):
            path.write_bytes(content)
        write(self.case_path, original)
        self.assertEqual(runner.verify_report_bundle(
            self.corpus, self.report, self.impl, None)["status"], "pass")

    def test_run_can_replace_a_valid_pair_with_a_legitimate_failed_result(self):
        self.install()
        args = ("--report", self.report, "--implementation-report", self.impl,
                "--conformance-report-uri", self.report)
        self.cli("run", *args, success=True)
        # The bytes are readable, but the case expects an absent field which
        # the fixture contains. This is a recordable reference-run failure.
        self.case["expected"]["checks"][0]["expected"] = "absent"
        self.install()
        self.cli("run", *args, success=False)
        report = read(self.report)
        self.assertNotIn("fatal_errors", report)
        self.assertEqual(report["summary"], dict(total=1, passed=0, failed=1, skipped=0))
        self.assertEqual(read(self.impl)["status"], "fail")
        self.case["expected"]["checks"][0]["expected"] = "present"
        self.install()
        self.cli("run", *args, success=True)
        self.assertEqual(read(self.impl)["status"], "pass")

    def test_run_records_an_unmet_binding_requirement_as_a_legitimate_failure(self):
        original = ROOT / "conformance/request-binding-v1"
        self.corpus = self.folder / "purchase"
        shutil.copytree(original, self.corpus)
        for path in (self.corpus / "cases").glob("*.json"):
            case = read(path)
            case["artifacts"] = {role: str(self.corpus / (ROOT / source).relative_to(original))
                                 for role, source in case["artifacts"].items()}
            write(path, case)
        write(self.corpus / "corpus.json", runner.make_corpus_index(self.corpus))
        self.assertEqual(self.run_main()[0], 0)
        receipt_path = self.corpus / "fixtures/attenuate/admission-receipt.json"
        receipt = read(receipt_path)
        del receipt["request_binding"]["effective_ref"]
        write(receipt_path, receipt)
        post_path = self.corpus / "fixtures/attenuate/post-execution.json"
        post = read(post_path)
        post["admission"]["digest"] = runner.digest_descriptor(receipt)
        write(post_path, post)
        write(self.corpus / "corpus.json", runner.make_corpus_index(self.corpus))
        status, message = self.run_main()
        self.assertEqual(status, 1, message)
        self.assertNotIn("No implementation report issued", message)
        report = read(self.report)
        self.assertNotIn("fatal_errors", report)
        self.assertEqual(report["summary"]["failed"], 1)
        case = next(row for row in report["cases"] if row["case_id"] == "request-binding-attenuate")
        self.assertIn("EFFECTIVE_REFERENCE_NOT_SUPPLIED", str(case["failures"]))
        self.assertEqual(read(self.impl)["status"], "fail")

    def test_run_read_collection_is_restored_after_exception_and_nested_run(self):
        self.install()
        snapshot = runner._CorpusSnapshot(self.corpus)
        target = runner.resolve_artifact_path(self.case, "admission_receipt")
        evaluate, opener = runner.evaluate_loaded_case, Path.open
        outer_errors, inner_errors = [], []
        inner_reports = []

        def unavailable(path, *args, **kwargs):
            if path == target:
                raise OSError(errno.EIO, os.strerror(errno.EIO), str(path))
            return opener(path, *args, **kwargs)

        def nested(case, **kwargs):
            with patch.object(runner, "evaluate_loaded_case", evaluate), patch.object(Path, "open", unavailable):
                inner_reports.append(runner._run_corpus(snapshot, read_errors=inner_errors))
            return evaluate(case, **kwargs)

        with patch.object(runner, "evaluate_loaded_case", nested):
            outer = runner._run_corpus(snapshot, read_errors=outer_errors)
        self.assertTrue(inner_errors)
        self.assertIn("fatal_errors", inner_reports[0])
        self.assertEqual(outer_errors, [])
        self.assertNotIn("fatal_errors", outer)
        self.assertEqual(outer["summary"]["passed"], 1)
        self.assertIsNone(runner._RUN_READ_ERRORS.get())

        with patch.object(runner, "evaluate_loaded_case", side_effect=RuntimeError("interrupted evaluation")):
            with self.assertRaisesRegex(RuntimeError, "interrupted evaluation"):
                runner._run_corpus(snapshot)
        self.assertIsNone(runner._RUN_READ_ERRORS.get())
        self.assertEqual(self.compare()["summary"]["passed"], 1)
        self.assertEqual(self.run_main()[0], 0)

    def test_incomplete_directory_scan_cannot_define_a_new_corpus(self):
        extra = self.corpus / "extra"
        write(extra / "appendix.json", {"revision": 1})
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        saved = self.index.read_bytes()
        self.save_reports(self.compare())
        scan = os.scandir

        def limited(path):
            if path == extra:
                raise PermissionError("restricted")
            return scan(path)

        with patch.object(os, "scandir", limited):
            with self.assertRaisesRegex(RuntimeError, "extra"):
                runner.make_corpus_index(self.corpus)
            self.assertIn("extra", str(runner.run_corpus(self.corpus)["fatal_errors"]))
            result = runner.compare_sut_results(self.corpus, self.sut_path)
            self.assertEqual(result["summary"]["total"], 0)
            self.assertNotIn("sut_results", result)
            self.assertIn("extra", str(result["fatal_errors"]))
            self.assertTrue(any(not check["pass"] and name.startswith("corpus.manifest")
                                for name, check in self.bundle_checks().items()))
        self.assertEqual(self.index.read_bytes(), saved)
        self.assertEqual(runner.make_corpus_index(self.corpus), read(self.index))

    def test_unselected_json_links_cannot_disappear_from_the_manifest(self):
        self.install()
        index = runner.make_corpus_index(self.corpus)
        write(self.index, index)
        self.save_reports(self.compare())
        alias = self.corpus / "more" / "also.json"
        alias.parent.mkdir()
        alias.symlink_to("../corpus.json")
        for exists in (True, False):
            with self.subTest(index_exists=exists):
                if not exists:
                    self.index.unlink()
                with self.assertRaisesRegex(RuntimeError, "also.json.*self-referential"):
                    runner.make_corpus_index(self.corpus)
                self.assertIn("also.json", str(runner.run_corpus(self.corpus)["fatal_errors"]))
                comparison = runner.compare_sut_results(self.corpus, self.sut_path)
                self.assertNotIn("sut_results", comparison)
                self.assertIn("also.json", str(comparison["fatal_errors"]))
                if exists:
                    self.assertTrue(any(not c["pass"] and "also.json" in str(c)
                                        for c in self.bundle_checks().values()))
                    self.assertEqual(read(self.index), index)
        alias.unlink()
        write(alias, index)
        self.assertNotEqual(runner.make_corpus_index(self.corpus)["digest"], index["digest"])

    def test_declared_request_must_be_read_to_check_its_evidence_vocabulary(self):
        case = read(AL2 / "cases/allow-mcp-oauth-token-authority-bound.json")
        case.pop("pairing")
        request = runner.load_artifact(case, "admission_request")
        source = self.folder / "request.json"
        case["artifacts"]["admission_request"] = str(source)
        write(self.case_path, case)
        write(source, request)
        self.assertEqual(runner.run_corpus(self.corpus)["summary"]["passed"], 1)
        request["evidence_refs"][0].pop("protocol_hint", None)
        write(source, request)
        self.assertEqual(runner.run_corpus(self.corpus)["summary"]["passed"], 1)
        request["evidence_refs"][0]["protocol_hint"] = None
        write(source, request)
        self.assertIn("protocol_hint", str(runner.run_corpus(self.corpus)["cases"][0]["failures"]))
        request["evidence_refs"][0]["protocol_hint"] = "x402"
        request["x-note"] = json.loads("[" * 799 + "0" + "]" * 799)
        source.write_text(json.dumps(request))
        result = runner.run_corpus(self.corpus)["cases"][0]
        self.assertFalse(result["pass"])
        self.assertIn("protocol_hint is not allowed", str(result["failures"]))
        request["x-note"] = [request["x-note"]]
        for raw, reason in ((json.dumps(request).encode(), "nesting"),
                            (b"[]", "object"), (b"{", "JSON")):
            with self.subTest(reason=reason):
                source.write_bytes(raw)
                result = runner.run_corpus(self.corpus)["cases"][0]
                self.assertFalse(result["pass"])
                self.assertIn("admission_request", str(result["failures"]))
                self.assertIn(reason, str(result["failures"]))
        del case["artifacts"]["admission_request"]
        write(self.case_path, case)
        self.assertEqual(runner.run_corpus(self.corpus)["summary"]["passed"], 1)

    def test_a_file_alias_cannot_turn_the_index_into_case_evidence(self):
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        saved = self.index.read_bytes()
        alias = self.folder / "other.json"
        alias.hardlink_to(self.index)
        aliases = [alias]
        case_alias = self.corpus / "Corpus.json"
        if case_alias.exists() and case_alias.samefile(self.index):
            aliases.append(case_alias)
        for path in aliases:
            with self.subTest(path=path):
                self.case["artifacts"]["a2a_metadata"] = str(path)
                self.install()
                self.assertIn("self-referential digest", str(runner.corpus_manifest(self.corpus)[2]))
                outside = self.folder / "outside.json"
                self.cli("index", "--out", outside, success=False)
                self.assertFalse(outside.exists())
                self.assertIn("self-referential digest", str(runner.run_corpus(self.corpus)["fatal_errors"]))
                self.assertNotIn("sut_results", runner.compare_sut_results(self.corpus, self.sut_path))
                self.assertEqual(self.index.read_bytes(), saved)
        alias.unlink()
        alias.write_bytes(saved)
        self.case["artifacts"]["a2a_metadata"] = str(alias)
        self.install()
        self.assertFalse(runner.corpus_manifest(self.corpus)[2])

    def test_index_symlink_cannot_exclude_another_json_file(self):
        extra = self.corpus / "extra.json"
        write(extra, {"revision": 1})
        self.install()
        self.index.symlink_to(extra.name)
        with self.assertRaisesRegex(RuntimeError, "index.*symbolic link"):
            runner.make_corpus_index(self.corpus)
        self.assertIn("symbolic link", str(runner.run_corpus(self.corpus)["fatal_errors"]))
        self.assertEqual(runner.compare_sut_results(self.corpus, self.sut_path)["cases"], [])
        self.assertEqual(read(extra), {"revision": 1})

    def test_unreadable_corpus_receipt_allows_an_external_diagnostic(self):
        self.install()
        path = runner.resolve_artifact_path(self.case, "admission_receipt")
        blocked = self.folder / "restricted"
        blocked.mkdir()
        target = blocked / "admission.json"
        shutil.copyfile(path, target)
        self.case["artifacts"]["admission_receipt"] = str(target)
        self.install()
        with tempfile.TemporaryDirectory() as separate:
            output = Path(separate) / "diagnostic.json"
            try:
                blocked.chmod(0)
                if os.access(target, os.R_OK):
                    self.skipTest("cannot restrict file access for this user")
                self.cli("compare", "--report", output, "--sut-results", self.sut_path, success=False)
                diagnostic = read(output)
                self.assertEqual(diagnostic["summary"]["total"], 0)
                self.assertTrue(diagnostic["fatal_errors"])
            finally:
                blocked.chmod(0o700)

    def test_cyclic_index_and_invalid_names_leave_a_fresh_diagnostic(self):
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(runner.run_corpus(self.corpus))
        output = tempfile.TemporaryDirectory()
        self.addCleanup(output.cleanup)
        for field in ("index", "admission_receipt", "extra"):
            with self.subTest(field=field):
                if field == "index":
                    self.index.unlink()
                    self.index.symlink_to(self.index.name)
                else:
                    case = deepcopy(self.case)
                    case["artifacts"][field] = "bad\x00name"
                    write(self.case_path, case)
                for command, options in (("run", []), ("compare", ["--sut-results", self.sut_path]),
                                         ("verify-bundle", ["--conformance-report", self.report,
                                                            "--implementation-report", self.impl])):
                    destination = Path(output.name) / (field + command + ".json")
                    self.cli(command, *options, "--report", destination, success=False)
                    if command == "verify-bundle":
                        self.assertEqual(read(destination)["status"], "fail")
                    else:
                        self.assertTrue(read(destination)["fatal_errors"])
                        if command == "compare":
                            self.assertEqual(read(destination)["summary"]["total"], 0)
                if field == "index":
                    self.assertTrue(self.index.is_symlink())
                    self.index.unlink()
                    write(self.index, runner.make_corpus_index(self.corpus))

    def test_report_replacement_requires_the_same_kind_or_an_empty_file(self):
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.report.touch()
        self.impl.touch()
        args = ("--report", self.report, "--implementation-report", self.impl)
        self.cli("run", *args, success=True)
        self.cli("compare", *args, "--sut-results", self.sut_path, success=True)
        self.assertIn("sut_results", read(self.report))
        previous = self.report.read_bytes()
        for value in (self.sut, self.admission, read(self.report), {"unrelated": True}):
            write(self.impl, value)
            before = self.impl.read_bytes()
            self.cli("run", *args, success=False)
            self.assertEqual(self.report.read_bytes(), previous)
            self.assertEqual(self.impl.read_bytes(), before)
        self.impl.write_bytes(b"old data")
        self.cli("index", "--out", self.impl, success=False)
        self.assertEqual(self.impl.read_bytes(), b"old data")

    def test_missing_json_symlink_target_is_an_input_before_output_creation(self):
        self.install()
        missing = self.folder / "missing.json"
        (self.corpus / "external.json").symlink_to(missing)
        self.cli("run", "--report", missing, success=False)
        self.assertFalse(missing.exists())
        error = self.cli("compare", "--sut-results", self.folder / "other/absent.json",
                         "--report", missing, success=False)
        self.assertFalse(missing.exists())
        self.assertEqual(json.loads(error.splitlines()[-1])["summary"]["total"], 0)

    def test_missing_case_cannot_release_an_indexed_path(self):
        self.save_fixture("admission_receipt", self.admission)
        self.install()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.case_path.unlink()
        source = Path(self.case["artifacts"]["admission_receipt"])
        source.unlink()
        self.cli("run", "--report", source, success=False)
        self.assertFalse(source.exists())

    def test_stopped_comparison_cannot_create_an_unread_submission_input(self):
        self.install()
        ref = self.row["generated_artifacts"]["post_execution_receipt"]
        target = self.folder / ref["local_path"]
        target.unlink()
        self.case_path.write_text("{")
        self.sut_path.write_text("this must not be parsed")
        warning = self.cli("compare", "--report", target, "--sut-results", self.sut_path, success=False)
        self.assertFalse(target.exists())
        self.assertIn("Comparison stopped before scoring", warning)
        diagnostic = json.loads(warning.splitlines()[-1])
        self.assertNotIn("sut_results", diagnostic)
        self.assertIn("corpus case", str(diagnostic["fatal_errors"]))
        self.sut_path.unlink()
        warning = self.cli("compare", "--report", target, "--sut-results", self.sut_path, success=False)
        self.assertFalse(target.exists())
        self.assertEqual(json.loads(warning.splitlines()[-1])["summary"]["total"], 0)

    def test_diagnostic_never_claims_the_implementation_report_path(self):
        self.case_path.write_text("{")
        for path in (self.impl, self.impl / "child", self.folder / "new"):
            with self.subTest(path=path):
                other = path / "child" if path.name == "new" else self.impl
                warning = self.cli("compare", "--sut-results", self.folder / "in/sut.json",
                                   "--report", path, "--implementation-report", other, success=False)
                self.assertFalse(path.exists())
                self.assertFalse(other.exists())
                self.assertEqual(json.loads(warning.splitlines()[-1])["summary"]["total"], 0)

    def test_index_preserves_previous_non_json_inputs_even_after_case_removal(self):
        self.install()
        extra = deepcopy(self.case)
        extra["case_id"] = "removed"
        raw = self.corpus / "receipt.bin"
        write(raw, self.admission)
        extra["artifacts"]["admission_receipt"] = str(raw)
        case = self.corpus / "cases/removed.json"
        write(case, extra)
        self.cli("index", "--out", self.index, success=True)
        case.unlink()
        self.cli("index", "--out", raw, success=False)
        self.assertEqual(read(raw), self.admission)
        raw.unlink()
        self.cli("index", "--out", raw, success=False)
        self.assertFalse(raw.exists())
        self.cli("index", "--out", self.index, success=True)

    def test_new_reports_must_be_distinct_on_the_destination_filesystem(self):
        self.install()
        for first, second in (("result.json", "RESULT.JSON"), ("café.json", "cafe\u0301.json")):
            a, b = self.folder / first, self.folder / second
            a.touch()
            aliases = b.exists()
            a.unlink()
            if aliases:
                self.cli("run", "--report", a, "--implementation-report", b, success=False)
                self.assertFalse(a.exists())

    def test_second_destination_failure_leaves_the_previous_bundle_intact(self):
        report = self.compare()
        write(self.index, runner.make_corpus_index(self.corpus))
        self.save_reports(report)
        previous = [self.report.read_bytes(), self.impl.read_bytes()]
        blocked = self.folder / "file"
        blocked.write_bytes(b"not a directory")
        self.cli("run", "--report", self.report, "--implementation-report", blocked / "impl.json",
                 success=False)
        self.assertEqual([self.report.read_bytes(), self.impl.read_bytes()], previous)
        self.assertTrue(all(item["pass"] for item in self.bundle_checks().values()))

    def test_failed_second_replacement_restores_existing_or_removes_new_first_report(self):
        self.impl.write_bytes(b"old implementation")
        replace = os.replace

        def fail_second(source, destination):
            if Path(destination) == self.impl:
                raise OSError("second destination unavailable")
            replace(source, destination)

        for old in (None, b"old report"):
            with self.subTest(old=old), patch.object(os, "replace", side_effect=fail_second):
                if old is not None:
                    self.report.write_bytes(old)
                with self.assertRaisesRegex(OSError, "second destination"):
                    runner.publish_reports([(self.report, {"x": 1}), (self.impl, {"y": 2})])
                self.assertEqual(self.report.read_bytes() if self.report.exists() else None, old)
                self.assertEqual(self.impl.read_bytes(), b"old implementation")
                self.assertFalse(list(self.folder.glob(".vate-*")))

    def test_report_pair_on_a_filesystem_without_hard_links(self):
        self.report.write_bytes(b"previous")
        with patch.object(os, "link", side_effect=OSError("hard links unavailable")):
            runner.publish_reports([(self.report, {"x": 1}), (self.impl, {"y": 2})])
            self.assertEqual(read(self.report), {"x": 1})
            self.assertEqual(read(self.impl), {"y": 2})
            with self.assertRaises(FileExistsError):
                runner.publish_reports([(self.impl, {"y": 3})], exclusive=True)
            self.assertEqual(read(self.impl), {"y": 2})

    def test_comparison_outputs_must_be_distinct_from_inputs_and_each_other(self):
        self.install()
        generated = self.folder / self.row["generated_artifacts"]["admission_receipt"]["local_path"]
        self.cli("index", "--out", self.case_path, success=False)
        self.assertEqual(read(self.case_path), self.case)
        for target in (self.sut_path, self.case_path, self.report, self.folder / "alias", generated):
            if target.name == "alias":
                os.link(self.sut_path, target)
            inputs = [self.sut_path, self.case_path, generated]
            initial = [path.read_bytes() for path in inputs]
            self.cli("compare", "--report", self.report, "--implementation-report", target,
                     "--sut-results", self.sut_path, success=False)
            self.assertFalse(self.report.exists())
            self.assertEqual(initial, [path.read_bytes() for path in inputs])

    def test_output_cannot_create_a_missing_input_or_change_the_manifest(self):
        self.install()
        ref = self.row["generated_artifacts"]["admission_receipt"]
        missing = self.folder / ref["local_path"]
        missing.unlink()
        for target in (missing, self.corpus / "report.json"):
            self.cli("compare", "--report", target, "--implementation-report", self.impl,
                     "--sut-results", self.sut_path, success=False)
            self.assertFalse(target.exists())
            self.assertFalse(self.impl.exists())
        self.case["artifacts"]["extra"] = str(self.folder / "missing.json")
        self.install()
        self.cli("compare", "--report", self.folder / "missing.json",
                 "--sut-results", self.sut_path, success=False)
        self.assertFalse((self.folder / "missing.json").exists())

    def test_directory_instead_of_receipt_still_reports_the_submission_error(self):
        self.row["generated_artifacts"]["admission_receipt"]["local_path"] = "."
        self.install()
        warning = self.cli("compare", "--report", self.report, "--implementation-report", self.impl,
                           "--sut-results", self.sut_path, success=False)
        self.assertIn("cannot identify", warning)
        self.assertFalse(self.report.exists())
        self.assertFalse(self.impl.exists())
        with tempfile.TemporaryDirectory() as outside:
            output, impl = Path(outside) / "report.json", Path(outside) / "impl.json"
            self.cli("compare", "--report", output, "--implementation-report", impl,
                     "--sut-results", self.sut_path, success=False)
            self.assertEqual(read(impl)["status"], "fail")
            report = read(output)
        self.assertEqual(report["summary"]["failed"], 1)
        self.assertIn("generated_artifacts.admission_receipt: expected a regular file",
                      report["cases"][0]["failures"])


if __name__ == "__main__":
    unittest.main()

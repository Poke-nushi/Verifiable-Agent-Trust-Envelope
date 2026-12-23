"""Ordinary runner/SUT/bundle checks, including digest-consistent attacks."""
from __future__ import annotations

import argparse
import copy
import errno
import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stderr
from io import StringIO
from pathlib import Path
from unittest import mock

import request_binding as b
import runner_binding as adapter

spec = importlib.util.spec_from_file_location("bound_runner_tests", b.ROOT / "scripts/vate_conformance.py")
if spec is None or spec.loader is None:
    raise RuntimeError("runner unavailable")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
CORPUS = b.ROOT / "conformance/request-binding-v1"
EXAMPLES = b.ROOT / "examples/conformance/request-binding"


def read(path):
    return json.loads(path.read_bytes())


def write(path, value):
    path.write_bytes(b.encode(value))


@contextmanager
def fail_acquisition(target, code=errno.EIO, *, unnamed=False):
    """Fail the first physical source open through either real reader.

    Acquisition may first encounter a hard-linked name or a corpus hash read.
    The failure belongs to that file, not to a later semantic helper call.
    """
    identity = target.stat()
    ordinary, strict, inspect = Path.open, os.open, os.stat
    attempts = []

    def match(path):
        try:
            return not isinstance(path, int) and os.path.samestat(inspect(path), identity)
        except OSError:
            return False

    def interrupt(original, path, *args, **kwargs):
        if match(path):
            attempts.append(Path(path))
            if len(attempts) == 1:
                raise OSError(code, os.strerror(code), None if unnamed else str(path))
        return original(path, *args, **kwargs)

    with mock.patch.object(Path, "open", lambda path, *a, **kw: interrupt(ordinary, path, *a, **kw)), \
            mock.patch.object(os, "open", lambda path, *a, **kw: interrupt(strict, path, *a, **kw)):
        yield attempts


class RunnerBindingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.submitted = self.root / "sut"
        shutil.copytree(EXAMPLES, self.submitted)
        self.sut_path = self.submitted / "sut-results-generated.json"
        self.directory = self.submitted / "attenuate"

    def target(self, report):
        return next(case for case in report["cases"] if case["case_id"] == "request-binding-attenuate")

    def update_ref(self, key, filename):
        sut = read(self.sut_path)
        case = next(c for c in sut["results"] if c["case_id"] == "request-binding-attenuate")
        ref = case["request_binding_artifacts"] if key == "manifest" else case["generated_artifacts"][key]
        ref["digest"] = b.digest((self.directory / filename).read_bytes())
        write(self.sut_path, sut)

    def update_receipt(self, mutate):
        path = self.directory / "admission-receipt.json"
        receipt = read(path); mutate(receipt); write(path, receipt)
        self.update_ref("admission_receipt", path.name)
        post_path = self.directory / "post-execution.json"
        post = read(post_path); post["admission"]["digest"] = b.digest(b.encode(receipt)); write(post_path, post)
        self.update_ref("post_execution_receipt", post_path.name)

    def assert_binding_failure(self, text):
        report = runner.compare_sut_results(CORPUS, self.sut_path)
        case = self.target(report)
        self.assertFalse(case["pass"])
        self.assertTrue(case["request_binding"]["failures"])
        self.assertIn(text, " ".join(case["request_binding"]["failures"]))
        return report

    def write_bundle(self, report, corpus=CORPUS):
        report_path, implementation_path = self.root / "conformance.json", self.root / "implementation.json"
        # Let malformed report numbers reach the runner's report validator.
        report_path.write_text(json.dumps(report, sort_keys=True, separators=(",", ":")))
        args = argparse.Namespace(corpus_root=str(corpus), conformance_report_uri=str(report_path), report=str(report_path))
        implementation = runner.make_implementation_report(args, report)
        write(implementation_path, implementation)
        return report_path, implementation_path

    def test_sut_digest_annotations_preserve_binding_and_bundle_checks(self):
        for filename in ("sut-results-fixtures.json", "sut-results-generated.json"):
            with self.subTest(filename=filename):
                path = self.submitted / filename
                sut = read(path)
                for case in sut["results"]:
                    case["request_binding_artifacts"]["digest"]["note"] = "local annotation"
                    for ref in case.get("generated_artifacts", {}).values():
                        ref["digest"]["note"] = "local annotation"
                write(path, sut)
                report = runner.compare_sut_results(CORPUS, path)
                self.assertEqual(report["summary"]["failed"], 0, report)
                report_path, implementation_path = self.write_bundle(report)
                bundle = runner.verify_report_bundle(CORPUS, report_path, implementation_path, path)
                self.assertEqual(bundle["summary"]["failed"], 0, bundle)

    def test_manifest_digest_annotations_do_not_relax_algorithm_or_value(self):
        path = self.directory / "binding-manifest.json"
        expected = b.digest(path.read_bytes())
        for supplied in ({**expected, "alg": "sha-512"}, {**expected, "value": "0" * 64},
                         {"value": expected["value"]}):
            with self.subTest(supplied=supplied):
                supplied["note"] = "annotation does not authorize different bytes"
                with self.assertRaisesRegex(adapter.binding.Invalid, "MANIFEST_DIGEST_MISMATCH"):
                    adapter.load_manifest(path, supplied)

    def test_constraint_basis_matches_core_for_supported_decisions(self):
        for decision in ("allow", "deny", "attenuate"):
            for present in (True, False):
                with self.subTest(decision=decision, present=present):
                    receipt = {"decision": {"outcome": decision}, "request": {}}
                    requested = {"max_amount": {"currency": "USD", "value": "100"}}
                    if present:
                        receipt["request"]["constraints"] = requested
                    selected = requested if present else {}
                    if decision == "attenuate":
                        selected = {"max_amount": {"currency": "USD", "value": "25"}}
                        receipt["attenuation"] = {"effective_constraints": selected}
                    for module in (b.core, runner):
                        self.assertEqual(module.admitted_effective_constraints(receipt), selected)

    def test_constraint_basis_rejects_malformed_receipts_without_fallback(self):
        base = read(self.directory / "admission-receipt.json")
        invalid = [None, [], {}, {"decision": {}, "request": {}},
                   {"decision": {"outcome": []}, "request": {}},
                   {"decision": {"outcome": "allow"}, "request": None}]
        for value in (None, [], True, {}, "bad"):
            receipt = copy.deepcopy(base)
            receipt["attenuation"]["effective_constraints"] = value
            invalid.append(receipt)
            receipt = copy.deepcopy(base)
            receipt["request"]["constraints"] = value
            if value != {}:
                invalid.append(receipt)
        receipt = copy.deepcopy(base)
        del receipt["attenuation"]["effective_constraints"]
        invalid.append(receipt)
        for value in (None, [], {}, True):
            receipt = copy.deepcopy(base)
            receipt["attenuation"] = value
            invalid.append(receipt)
        for decision in ("allow", "deny"):
            receipt = copy.deepcopy(base)
            receipt["decision"]["outcome"] = decision
            invalid.append(receipt)
        for index, receipt in enumerate(invalid):
            with self.subTest(index=index):
                for module in (b.core, runner):
                    with self.assertRaises(ValueError):
                        module.admitted_effective_constraints(receipt)

    def test_runner_linkage_reports_invalid_basis_instead_of_raising(self):
        receipt = read(self.directory / "admission-receipt.json")
        post = read(self.directory / "post-execution.json")
        for value in (None, [], {}, True):
            with self.subTest(value=value):
                receipt["attenuation"]["effective_constraints"] = value
                post["admission"]["digest"] = runner.digest_descriptor(receipt)
                failures = runner.post_execution_side_effect_failures(receipt, post)
                self.assertEqual(len(failures), 1)
                self.assertIn("admission effective constraints invalid", failures[0])
                self.assertIn(failures[0], runner.post_execution_linkage_failures(receipt, post))
                violation, error = runner.linkage_check_violation({}, {"kind": "effective_constraints"}, receipt, post)
                self.assertTrue(violation)
                self.assertIn("requires nonempty effective constraints", error)

    def test_runner_linkage_rejects_selected_legacy_constraints(self):
        for decision in ("allow", "attenuate"):
            for name in ("max_amount_usd", "resource"):
                with self.subTest(decision=decision, name=name):
                    receipt = read(self.submitted / decision / "admission-receipt.json")
                    post = read(self.submitted / decision / "post-execution.json")
                    runner.admitted_effective_constraints(receipt)[name] = None
                    self.assertTrue(any("legacy alias" in message for message in
                                        runner.post_execution_side_effect_failures(receipt, post)))

    def test_non_ascii_timestamp_digits_are_rejected_before_the_datetime_parser(self):
        value = "2026-11-16T12:34:56.123456+09:00"
        for caller, implementation in ((b.core, b.core), (runner, runner._package.json_codec)):
            with self.subTest(caller=caller.__name__), mock.patch.object(
                    implementation, "datetime", wraps=implementation.datetime) as parser:
                self.assertEqual(caller.parse_time(value).isoformat(), value)
                parser.fromisoformat.assert_called_once_with(value)
                parser.reset_mock()
                for digits in ("０１２３４５６７８９", "٠١٢٣٤٥٦٧٨٩"):
                    for index, char in enumerate(value):
                        if char not in "0123456789":
                            continue
                        changed = value[:index] + digits[int(char)] + value[index + 1:]
                        with self.subTest(index=index, value=changed):
                            with self.assertRaises(ValueError):
                                caller.parse_time(changed)
                            parser.fromisoformat.assert_not_called()
        for valid in (value, "2026-11-16t12:34:56.1z", "2026-11-16T12:34:56Z"):
            self.assertEqual(b.core.parse_time(valid), runner.parse_time(valid))

    def assert_receipt_digest_relation(self, receipt, post, *, matches):
        case = {"artifacts": {"admission_receipt": str(self.directory / "admission-receipt.json")}}
        core_result = b.core.VateVerifier(verifier_id="urn:vate:digest-controls").validate_post_execution_linkage(receipt, post)
        self.assertEqual(core_result["outcome"], "success" if matches else "failed")
        failures = runner.post_execution_linkage_failures(receipt, post)
        self.assertEqual("admission digest mismatch" not in failures, matches)
        self.assertEqual(runner.linkage_check_violation(case, {"kind": "admission_digest"}, receipt, post),
                         (not matches, None))
        self.assertEqual(runner.admission_link_relation_state(receipt, post)["digest_match"], matches)

    def test_receipt_digest_annotations_preserve_all_linkage_comparisons(self):
        receipt = read(self.directory / "admission-receipt.json")
        post = read(self.directory / "post-execution.json")
        self.assert_receipt_digest_relation(receipt, post, matches=True)
        post["admission"]["digest"].update(note="retained", extension={"values": [None, True, 1]})
        self.assert_receipt_digest_relation(receipt, post, matches=True)

    def test_receipt_digest_annotations_do_not_relax_algorithm_or_value(self):
        receipt = read(self.directory / "admission-receipt.json")
        expected = runner.digest_descriptor(receipt)
        invalid = (None, [], {}, {"alg": "sha-256"}, {"value": expected["value"]},
                   {**expected, "alg": "sha-512"}, {**expected, "value": "0" * 64},
                   {**expected, "value": expected["value"][:63]},
                   {**expected, "value": expected["value"] + "0"},
                   {**expected, "value": expected["value"].upper()},
                   {**expected, "value": expected["value"] + "\n"},
                   {**expected, "value": True})
        for digest in invalid:
            with self.subTest(digest=digest):
                post = read(self.directory / "post-execution.json")
                post["admission"]["digest"] = copy.deepcopy(digest)
                if isinstance(digest, dict):
                    post["admission"]["digest"]["note"] = "annotation does not authorize different bytes"
                self.assert_receipt_digest_relation(receipt, post, matches=False)

    def test_admission_annotations_remain_in_digest_basis(self):
        path = self.directory / "admission-receipt.json"
        receipt = read(path)
        post = read(self.directory / "post-execution.json")
        receipt["note"] = "part of the hashed admission"
        write(path, receipt)
        self.assert_receipt_digest_relation(receipt, post, matches=False)
        post["admission"]["digest"] = {**runner.digest_descriptor(receipt), "note": "descriptor annotation"}
        self.assert_receipt_digest_relation(receipt, post, matches=True)

    def test_receipt_digest_annotations_preserve_generated_compare_and_bundle(self):
        path = self.directory / "post-execution.json"
        post = read(path)
        post["admission"]["digest"]["note"] = "receipt-internal annotation"
        write(path, post)
        self.update_ref("post_execution_receipt", path.name)
        report = runner.compare_sut_results(CORPUS, self.sut_path)
        self.assertEqual(report["summary"]["failed"], 0, report)
        paths = self.write_bundle(report)
        bundle = runner.verify_report_bundle(CORPUS, *paths, self.sut_path)
        self.assertEqual(bundle["summary"]["failed"], 0, bundle)

    def test_all_modes_and_bundle_recompute(self):
        run = runner.run_corpus(CORPUS)
        self.assertNotIn("fatal_errors", run)
        self.assertEqual(run["summary"], {"total": 4, "passed": 4, "failed": 0, "skipped": 0})
        for filename in ("sut-results-fixtures.json", "sut-results-generated.json"):
            sut_path = self.submitted / filename
            report = runner.compare_sut_results(CORPUS, sut_path)
            self.assertNotIn("fatal_errors", report)
            self.assertEqual(report["summary"]["passed"], 4)
            paths = self.write_bundle(report)
            bundle = runner.verify_report_bundle(CORPUS, *paths, sut_path)
            self.assertEqual(bundle["status"], "pass", bundle["checks"])
            self.assertEqual(len([c for c in bundle["checks"] if c["name"].startswith("request_binding.")]), 6)
            for case in report["cases"]:
                assessment = case["request_binding"]["assessment"]
                self.assertTrue(assessment["binding_requirement_met"])
                self.assertEqual(assessment["decision_allows_immediate_execution"], case["actual_should_execute"])

    def test_coverage_distinguishes_legacy_from_preimage_checks(self):
        legacy = runner.run_corpus(b.ROOT / "conformance/al2-vate-v0.3")
        self.assertEqual(legacy["summary"]["passed"], 76)
        self.assertEqual(legacy["request_binding_coverage"], {
            "required_cases": 0, "satisfied_cases": 0, "not_required_cases": 76, "all_cases_satisfied": False})
        bound = runner.run_corpus(CORPUS)
        self.assertEqual(bound["request_binding_coverage"], {
            "required_cases": 4, "satisfied_cases": 4, "not_required_cases": 0, "all_cases_satisfied": True})
        self.assertEqual(runner.request_binding_coverage([])["all_cases_satisfied"], False)

    def test_unrelated_case_errors_preserve_independent_purchase_checks(self):
        corpus = self.root / "corpus"
        shutil.copytree(CORPUS, corpus)
        index = runner.make_corpus_index(corpus)
        write(corpus / "corpus.json", index)
        path = corpus / "cases/attenuate.json"
        original = path.read_bytes()
        source = self.directory / "original.json"
        content = source.read_bytes()
        key = "request_binding.request-binding-attenuate.recomputed"
        for mode in ("fixtures", "generated"):
            path.write_bytes(original)
            source.write_bytes(content)
            sut = self.submitted / f"sut-results-{mode}.json"
            submission = read(sut)
            submission["corpus"]["digest"] = index["digest"]
            write(sut, submission)
            reports = self.write_bundle(runner.compare_sut_results(corpus, sut), corpus)
            self.assertEqual(runner.verify_report_bundle(corpus, *reports, sut)["status"], "pass")
            for field, value, recoverable in (
                ("title", None, True), ("expected", {"checks": 5}, True),
                ("attenuation_checks", [5], True), ("case_id", None, False),
                ("request_binding", {}, False), ("sut_inputs", [5], False),
            ):
                with self.subTest(mode=mode, field=field):
                    case = json.loads(original)
                    if value is None:
                        del case[field]
                    else:
                        case[field] = value
                    write(path, case)
                    for changed in (False, True):
                        source.write_bytes(content + (b" " if changed else b""))
                        bundle = runner.verify_report_bundle(corpus, *reports, sut)
                        self.assertEqual(bundle["status"], "fail")
                        checks = {row["name"]: row for row in bundle["checks"]}
                        self.assertEqual(key in checks, recoverable)
                        if recoverable:
                            self.assertEqual(checks[key]["pass"], not changed)
                            if changed:
                                self.assertIn("ARTIFACT_DIGEST_MISMATCH", str(checks[key]))

    def test_broken_linkage_selector_does_not_hide_a_changed_purchase(self):
        corpus = self.root / "corpus"
        shutil.copytree(CORPUS, corpus)
        index = runner.make_corpus_index(corpus)
        write(corpus / "corpus.json", index)
        path = corpus / "cases/attenuate.json"
        original = path.read_bytes()
        source = self.directory / "original.json"
        content = source.read_bytes()
        key = "request_binding.request-binding-attenuate.recomputed"
        for mode in ("fixtures", "generated"):
            with self.subTest(mode=mode):
                path.write_bytes(original)
                source.write_bytes(content)
                sut = self.submitted / f"sut-results-{mode}.json"
                submission = read(sut)
                submission["corpus"]["digest"] = index["digest"]
                write(sut, submission)
                reports = self.write_bundle(runner.compare_sut_results(corpus, sut), corpus)
                self.assertEqual(runner.verify_report_bundle(corpus, *reports, sut)["status"], "pass")
                case = read(path)
                del case["linkage_checks"][0]["post_execution_path"]
                write(path, case)
                for changed in (False, True):
                    if changed:
                        source.write_bytes(content + b" ")
                    bundle = runner.verify_report_bundle(corpus, *reports, sut)
                    self.assertEqual(bundle["status"], "fail")
                    checks = {row["name"]: row for row in bundle["checks"]}
                    self.assertFalse(checks["corpus.fixture.request-binding-attenuate"]["pass"])
                    self.assertEqual(checks[key]["pass"], not changed)
                    if changed:
                        self.assertIn("ARTIFACT_DIGEST_MISMATCH", str(checks[key]))
                del case["request_binding"]["required_contract"]
                write(path, case)
                invalid = runner.verify_report_bundle(corpus, *reports, sut)
                self.assertNotIn(key, [row["name"] for row in invalid["checks"]])

    def test_unavailable_binding_is_not_counted_as_satisfied(self):
        self.update_receipt(lambda receipt: receipt.pop("request_binding"))
        report = runner.compare_sut_results(CORPUS, self.sut_path)
        self.assertEqual(report["request_binding_coverage"], {
            "required_cases": 4, "satisfied_cases": 3, "not_required_cases": 0, "all_cases_satisfied": False})

    def test_coverage_tampering_or_deletion_cannot_pass_rehashed_bundle(self):
        original = runner.compare_sut_results(CORPUS, self.sut_path)
        mutations = (
            lambda report: report.pop("request_binding_coverage"),
            lambda report: report["request_binding_coverage"].update(required_cases=True),
            lambda report: report["request_binding_coverage"].update(satisfied_cases=4.0),
            lambda report: report["request_binding_coverage"].update(all_cases_satisfied=1),
            lambda report: self.target(report).update(request_binding_required=False),
            lambda report: self.target(report).pop("request_binding_required"),
        )
        for mutate in mutations:
            report = copy.deepcopy(original)
            mutate(report)
            paths = self.write_bundle(report)
            result = runner.verify_report_bundle(CORPUS, *paths, self.sut_path)
            self.assertEqual(result["status"], "fail", result["checks"])

    def test_missing_sut_manifest_fails_both_modes(self):
        for filename in ("sut-results-fixtures.json", "sut-results-generated.json"):
            self.sut_path = self.submitted / filename
            sut = read(self.sut_path)
            del next(c for c in sut["results"] if c["case_id"] == "request-binding-attenuate")["request_binding_artifacts"]
            write(self.sut_path, sut)
            self.assert_binding_failure("request_binding_artifacts")

    def test_stripped_declaration_and_rehashed_output_fails(self):
        self.update_receipt(lambda r: r.pop("request_binding"))
        report = self.assert_binding_failure("BINDING_NOT_DECLARED")
        self.assertIsNone(self.target(report)["request_binding"]["assessment"]["pass"])

    def test_rehashed_from_mismatch_fails(self):
        self.update_receipt(lambda r: r["attenuation"]["changes"][0].update({"from": "119.00"}))
        self.assert_binding_failure("ATTENUATION_FROM_MISMATCH")

    def test_rehashed_evidence_substitution_fails_compare_and_bundle(self):
        self.update_receipt(lambda r: r["evidence"][0]["digest"].update(value="0" * 64))
        report = self.assert_binding_failure("RECEIPT_EVIDENCE_MISMATCH")
        self.assertEqual(report["request_binding_coverage"]["satisfied_cases"], 3)
        # A submitted pass cannot replace recomputation, even with fresh report
        # and receipt digests and a correctly relinked post receipt.
        assessment = self.target(report)["request_binding"]["assessment"]
        assessment.update(status="checked", **{"pass": True}, binding_requirement_met=True)
        self.target(report)["request_binding"]["failures"] = []
        paths = self.write_bundle(report)
        verified = runner.verify_report_bundle(CORPUS, *paths, self.sut_path)
        self.assertEqual(verified["status"], "fail")
        self.assertTrue(any(c["pass"] is False and c["name"].startswith("request_binding.")
                            for c in verified["checks"]))

    def test_rehashed_widening_fails(self):
        self.update_receipt(lambda r: r["attenuation"]["changes"][0].update({"to": "121.00"}))
        self.assert_binding_failure("CONSTRAINT_NOT_NARROWED")

    def test_manifest_bytes_digest_mismatch_fails(self):
        path = self.directory / "binding-manifest.json"
        path.write_bytes(path.read_bytes() + b"\n")
        self.assert_binding_failure("MANIFEST_DIGEST_MISMATCH")

    def test_original_file_digest_mismatch_fails(self):
        path = self.directory / "original.json"
        path.write_bytes(path.read_bytes() + b"\n")
        self.assert_binding_failure("ARTIFACT_DIGEST_MISMATCH")

    def test_directory_for_manifest_preserves_inputs_and_allows_sibling_reports(self):
        report, implementation = self.write_bundle(runner.compare_sut_results(CORPUS, self.sut_path))
        initial = read(self.sut_path)
        for field in ("local_path", "uri"):
            with self.subTest(field=field):
                sut = copy.deepcopy(initial)
                row = next(x for x in sut["results"] if x["case_id"] == "request-binding-attenuate")
                ref = row["request_binding_artifacts"]
                ref.pop("local_path", None)
                ref[field] = "."
                write(self.sut_path, sut)
                for command in ("compare", "verify-bundle"):
                    args = [sys.executable, "-B", runner.__file__, command, "--corpus-root", CORPUS,
                            "--sut-results", self.sut_path]
                    if command == "verify-bundle":
                        args.extend(["--conformance-report", report, "--implementation-report", implementation])
                    protected = self.submitted / "absent.json"
                    safe = self.root / "reports" / (field + "-" + command + ".json")
                    for dest in (protected, safe):
                        result = subprocess.run([*args, "--report", dest], capture_output=True, text=True, timeout=30)
                        self.assertEqual(result.returncode, 1)
                        self.assertNotIn("Traceback", result.stderr)
                    self.assertFalse(protected.exists())
                    self.assertTrue(safe.is_file(), result.stderr)
                    if command == "compare":
                        self.assertEqual(read(safe)["summary"]["failed"], 1)
                    else:
                        self.assertEqual(read(safe)["status"], "fail")

    def test_unreadable_submission_or_stale_manifest_cannot_release_purchase_inputs(self):
        source = self.directory / "original.json"
        alias = self.root / "another-name"
        os.link(source, alias)
        original = source.read_bytes()
        manifest = self.directory / "binding-manifest.json"
        manifest.write_bytes(manifest.read_bytes() + b" ")
        command = [sys.executable, "-B", runner.__file__, "compare", "--corpus-root", CORPUS,
                   "--sut-results", self.sut_path]

        def rejected(path):
            result = subprocess.run([*command, "--report", path], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("Traceback", result.stderr)

        for target in (source, alias):
            rejected(target)
            self.assertEqual(target.read_bytes(), original)
        source.unlink()
        rejected(source)
        self.assertFalse(source.exists())
        safe = self.root / "new.json"
        rejected(safe)
        self.assertIn("MANIFEST_DIGEST_MISMATCH", str(self.target(read(safe))))
        saved_manifest = self.root / "saved.json"
        manifest.rename(saved_manifest)
        manifest.symlink_to(saved_manifest)
        rejected(source)
        self.assertFalse(source.exists())
        self.sut_path.write_text("{")
        rejected(source)
        self.assertFalse(source.exists())
        rejected(alias)
        self.assertEqual(alias.read_bytes(), original)

    def test_copied_or_omitted_submission_cannot_release_the_original_bundle(self):
        for mode in ("fixtures", "generated"):
            source = self.submitted / f"sut-results-{mode}.json"
            report = runner.compare_sut_results(CORPUS, source)
            self.assertEqual(report["summary"]["passed"], 4)
            con, impl = self.write_bundle(report)
            copy_dir = self.root / mode
            shutil.copytree(self.submitted, copy_dir)
            duplicate = copy_dir / source.name
            command = [sys.executable, "-B", runner.__file__, "verify-bundle", "--corpus-root", CORPUS,
                       "--conformance-report", con, "--implementation-report", impl]
            targets = [source, self.directory / "original.json", self.directory / "binding-manifest.json"]
            if mode == "generated":
                targets += [self.directory / "admission-receipt.json", self.directory / "post-execution.json"]
            for extra in (["--sut-results", duplicate], []):
                for target in targets:
                    with self.subTest(mode=mode, supplied=bool(extra), target=target.name):
                        before = target.read_bytes()
                        args = [*command, *extra, "--report", target]
                        self.assertEqual(subprocess.run(args, capture_output=True).returncode, 1)
                        self.assertEqual(target.read_bytes(), before)
                        target.unlink()
                        self.assertEqual(subprocess.run(args, capture_output=True).returncode, 1)
                        self.assertFalse(target.exists())
                        target.write_bytes(before)
                fresh = self.root / f"verification-{mode}-{bool(extra)}.json"
                result = subprocess.run([*command, *extra, "--report", fresh], capture_output=True)
                self.assertEqual(result.returncode, 0 if extra else 1, result.stderr)
                self.assertEqual(read(fresh)["status"], "pass" if extra else "fail")

    def test_portable_bundle_does_not_require_access_to_original_paths(self):
        report, impl = self.write_bundle(runner.compare_sut_results(CORPUS, self.sut_path))
        copy_dir = self.root / "copy"
        shutil.copytree(self.submitted, copy_dir)
        args = argparse.Namespace(command="verify-bundle", corpus_root=CORPUS,
                                  sut_results=copy_dir / self.sut_path.name, conformance_report=report,
                                  implementation_report=impl, report=self.root / "verification.json")
        original_stat = os.stat
        archive = self.submitted.resolve()

        def inaccessible(path, *a, **kw):
            if not isinstance(path, int) and Path(path).is_relative_to(archive):
                raise PermissionError(path)
            return original_stat(path, *a, **kw)

        with mock.patch.object(os, "stat", inaccessible):
            self.assertIsNone(runner.report_path_error(args))
        args.report = self.directory / "original.json"
        self.assertIsNotNone(runner.report_path_error(args))

    def test_linked_copy_preserves_declared_member_names_in_both_directories(self):
        # The base for relative paths is the directory containing the list,
        # even if the list itself or a receipt in the copy is a symlink.
        external = self.root / "shared.json"
        self.sut_path.rename(external)
        self.sut_path.symlink_to(external)
        report, impl = self.write_bundle(runner.compare_sut_results(CORPUS, self.sut_path))
        other = self.root / "copy"
        shutil.copytree(self.submitted, other)
        submitted = other / self.sut_path.name
        receipt = other / "attenuate/post-execution.json"
        original = self.directory / receipt.name
        for link in ("neither", "submission", "receipt"):
            if link == "submission":
                submitted.unlink()
                submitted.symlink_to(self.sut_path)
            if link == "receipt":
                receipt.rename(receipt.with_name("other.json"))
                receipt.symlink_to("other.json")
            for target in (original, self.directory / "original.json"):
                with self.subTest(link=link, target=target):
                    raw = target.read_bytes()
                    target.unlink()
                    args = [sys.executable, "-B", runner.__file__, "verify-bundle", "--corpus-root", CORPUS,
                            "--conformance-report", report, "--implementation-report", impl,
                            "--sut-results", submitted, "--report"]
                    independent = self.root / "separate.json"
                    proc = subprocess.run([*args, independent], capture_output=True)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(read(independent)["status"], "pass")
                    for before in (None, b""):
                        if before is not None:
                            target.write_bytes(before)
                        self.assertEqual(subprocess.run([*args, target], capture_output=True).returncode, 1)
                        self.assertEqual(target.read_bytes() if target.exists() else None, before)
                    target.write_bytes(raw)

    def test_damaged_generated_list_still_allows_an_independent_diagnostic(self):
        sut = read(self.sut_path)
        row = next(r for r in sut["results"] if r["case_id"] == "request-binding-attenuate")
        receipts = row["generated_artifacts"]
        missing = self.directory / "post-execution.json"
        for i, broken in enumerate(("invalid", [receipts], dict(receipts, post_execution_receipt=None))):
            with self.subTest(broken=i):
                missing.unlink(missing_ok=True)
                row["generated_artifacts"] = broken
                write(self.sut_path, sut)
                args = [sys.executable, "-B", runner.__file__, "compare", "--corpus-root", CORPUS,
                        "--sut-results", self.sut_path, "--report"]
                fresh = self.root / f"separate-{i}.json"
                for dest in (missing, fresh):
                    proc = subprocess.run([*args, dest], capture_output=True, text=True)
                    self.assertEqual(proc.returncode, 1)
                    self.assertNotIn("Traceback", proc.stderr)
                self.assertFalse(missing.exists())
                self.assertEqual(read(fresh)["summary"]["failed"], 1)

    def test_incomplete_receipt_names_protect_original_and_copy(self):
        duplicate = self.root / "copy"
        shutil.copytree(self.submitted, duplicate)
        copied = duplicate / self.sut_path.name
        for issue in ("typo", "missing-role", "empty", "absent", "row-mode", "manifest"):
            with self.subTest(issue=issue):
                sut = read(EXAMPLES / self.sut_path.name)
                row = next(r for r in sut["results"] if r["case_id"] == "request-binding-attenuate")
                refs = row["generated_artifacts"]
                role = "post_execution_receipt"
                relative = refs[role]["local_path"]
                if issue == "typo":
                    refs["post_execution_reciept"] = refs.pop(role)
                elif issue == "missing-role":
                    del refs[role]
                elif issue == "empty":
                    refs.clear()
                elif issue == "manifest":
                    relative = row.pop("request_binding_artifacts")["uri"]
                else:
                    del row["generated_artifacts"]
                    if issue == "row-mode":
                        sut["artifact_mode"] = runner.SUT_ARTIFACT_MODE_CORPUS
                        for entry in sut["results"]:
                            entry["artifact_mode"] = runner.SUT_ARTIFACT_MODE_GENERATED
                write(self.sut_path, sut)
                write(copied, sut)
                report = runner.compare_sut_results(CORPUS, self.sut_path)
                self.assertEqual(report["summary"]["failed"], 1)
                con, impl = self.write_bundle(report)
                for command, source, root in (("compare", self.sut_path, self.submitted),
                                               ("verify-bundle", copied, self.submitted),
                                               ("verify-bundle", copied, duplicate)):
                    target = root / relative
                    before = target.read_bytes()
                    args = argparse.Namespace(command=command, corpus_root=CORPUS, sut_results=source,
                                              report=target, conformance_report=con,
                                              implementation_report=impl if command == "verify-bundle" else None)
                    try:
                        target.unlink()
                        self.assertIsNotNone(runner.report_path_error(args), (issue, command, root))
                        target.touch()
                        self.assertIsNotNone(runner.report_path_error(args), (issue, command, root))
                        args.report = self.root / "independent.json"
                        self.assertIsNone(runner.report_path_error(args))
                    finally:
                        target.write_bytes(before)

    def test_changed_in_place_submission_cannot_release_a_removed_row(self):
        report, impl = self.write_bundle(runner.compare_sut_results(CORPUS, self.sut_path))
        sut = read(self.sut_path)
        sut["results"] = [row for row in sut["results"] if row["case_id"] != "request-binding-attenuate"]
        write(self.sut_path, sut)
        lost = self.directory / "original.json"
        lost.unlink()
        args = argparse.Namespace(command="verify-bundle", corpus_root=CORPUS, sut_results=self.sut_path,
                                  conformance_report=report, implementation_report=impl, report=lost)
        self.assertIsNotNone(runner.report_path_error(args))
        args.report = self.root / "separate.json"
        self.assertIsNone(runner.report_path_error(args))

    def test_different_submission_cannot_release_missing_members_of_the_original(self):
        report = runner.compare_sut_results(CORPUS, self.sut_path)
        con, impl = self.write_bundle(report)
        other = self.root / "other"
        shutil.copytree(self.submitted, other)
        copy_path = other / self.sut_path.name
        copy_data = read(copy_path)
        copy_data["results"] = [row for row in copy_data["results"] if row["case_id"] != "request-binding-attenuate"]
        write(copy_path, copy_data)
        lost = self.directory / "original.json"
        lost.unlink()
        args = [sys.executable, "-B", runner.__file__, "verify-bundle", "--corpus-root", CORPUS,
                "--sut-results", copy_path, "--conformance-report", con, "--implementation-report", impl,
                "--report"]
        self.assertEqual(subprocess.run([*args, lost], capture_output=True).returncode, 1)
        self.assertFalse(lost.exists())
        fresh = self.root / "verification.json"
        self.assertEqual(subprocess.run([*args, fresh], capture_output=True).returncode, 1)
        self.assertEqual(read(fresh)["status"], "fail")

    def test_broken_result_list_does_not_release_purchase_files(self):
        con, impl = self.write_bundle(runner.compare_sut_results(CORPUS, self.sut_path))
        sut = read(self.sut_path)
        target = self.directory / "original.json"
        original = target.read_bytes()
        for malformed in ({row["case_id"]: row for row in sut["results"]}, [sut["results"]]):
            write(self.sut_path, dict(sut, results=malformed))
            for cmd, args in (("compare", []), ("verify-bundle", ["--conformance-report", con,
                                                                  "--implementation-report", impl])):
                invocation = [sys.executable, "-B", runner.__file__, cmd, "--corpus-root", CORPUS,
                              "--sut-results", self.sut_path, *args, "--report"]
                for exists in (True, False):
                    if not exists:
                        target.unlink()
                    result = subprocess.run([*invocation, target], capture_output=True)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(target.read_bytes() if target.exists() else None, original if exists else None)
                    target.write_bytes(original)
                safe = self.root / f"{cmd}-{type(malformed).__name__}.json"
                result = subprocess.run([*invocation, safe], capture_output=True)
                self.assertEqual(result.returncode, 1)
                if cmd == "compare":
                    report = read(safe)
                    self.assertNotIn("sut_results", report)
                    self.assertEqual(report["summary"]["total"], 0)
                    reason = "results: expected array" if isinstance(malformed, dict) else "results[0]: expected object"
                    self.assertIn(reason, str(report["fatal_errors"]))
                else:
                    self.assertGreater(read(safe)["summary"]["failed"], 0)

    def test_missing_first_member_does_not_release_other_fixture_inputs(self):
        corpus = self.root / "corpus"
        case = read(CORPUS / "cases/attenuate.json")
        directory = self.root / "fixture"
        shutil.copytree(CORPUS / "fixtures/attenuate", directory)
        case["artifacts"] = {role: str(directory / Path(value).name) for role, value in case["artifacts"].items()}
        (corpus / "cases").mkdir(parents=True)
        write(corpus / "cases/attenuate.json", case)
        command = [sys.executable, "-B", runner.__file__, "run", "--corpus-root", corpus]
        subprocess.run([*command, "--report", self.root / "ok.json"], check=True, timeout=30)
        first = directory / "original.json"
        later = directory / "effective.json"
        before = later.read_bytes()
        first.unlink()
        manifest, _, failures = runner.corpus_manifest(corpus)
        self.assertTrue(failures)
        self.assertIn(runner.display_path(later.resolve()), [item["path"] for item in manifest])
        for target in (first, later):
            result = subprocess.run([*command, "--report", target], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("Traceback", result.stderr)
            self.assertFalse(first.exists())
            self.assertEqual(later.read_bytes(), before)

    def test_binding_read_errors_stop_grading_in_both_modes(self):
        opener = os.open
        for mode in ("generated", "fixtures"):
            source = self.submitted / f"sut-results-{mode}.json"
            for filename in ("binding-manifest.json", "original.json", "effective.json", "admission-receipt.json"):
                target = (self.directory / filename).resolve()
                self.assertTrue(target.is_file())

                def denied(path, *args, **kwargs):
                    if Path(path) == target:
                        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(target))
                    return opener(path, *args, **kwargs)

                with self.subTest(mode=mode, file=filename), mock.patch.object(os, "open", denied):
                    report = runner.compare_sut_results(CORPUS, source)
                    if mode == "fixtures" and filename == "admission-receipt.json":
                        self.assertEqual(report["summary"]["passed"], 4)
                        continue
                    self.assertEqual(report["summary"]["total"], 0)
                    self.assertNotIn("sut_results", report)
                    errors = str(report["fatal_errors"])
                    self.assertIn("request-binding-attenuate", errors)
                    self.assertIn("PermissionError", errors)
                    self.assertNotIn("corpus.fixture", errors)
            self.assertEqual(runner.compare_sut_results(CORPUS, source)["summary"]["passed"], 4)

    def test_binding_eloop_without_observed_final_link_stops_grading(self):
        opener = os.open
        target = (self.directory / "original.json").resolve()

        def unavailable(path, *args, **kwargs):
            if Path(path) == target:
                raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), str(path))
            return opener(path, *args, **kwargs)

        for mode in ("generated", "fixtures"):
            source = self.submitted / f"sut-results-{mode}.json"
            pair = self.write_bundle(runner.compare_sut_results(CORPUS, source))
            before = [path.read_bytes() for path in pair]
            with self.subTest(mode=mode), mock.patch.object(os, "open", unavailable):
                report = runner.compare_sut_results(CORPUS, source)
                self.assertEqual(report["summary"]["total"], 0)
                self.assertNotIn("sut_results", report)
                self.assertIn("Check local access", str(report["fatal_errors"]))
                self.assertNotIn("provide a regular file", str(report))
                checked = runner.verify_report_bundle(CORPUS, *pair, source)
                checks = {c["name"]: c for c in checked["checks"]}
                self.assertFalse(checks["sut_results.request_binding_artifacts.read"]["pass"])
            self.assertEqual([path.read_bytes() for path in pair], before)

    def test_non_binding_read_errors_do_not_load_binding_adapter(self):
        errors = []
        with mock.patch.object(runner, "request_binding_support", side_effect=AssertionError("unneeded adapter")):
            for code in (errno.ELOOP, errno.EACCES):
                runner.record_read_error(errors, "input", OSError(code, os.strerror(code)))
        self.assertEqual(len(errors), 1)
        self.assertIn("PermissionError", errors[0])

    def test_unconfirmed_binding_eloop_preserves_reference_run_reports(self):
        pair = self.write_bundle(runner.run_corpus(CORPUS))
        before = [path.read_bytes() for path in pair]
        target = CORPUS / "fixtures/attenuate/admission-receipt.json"
        opener, evaluate = os.open, runner.evaluate_request_binding



        for output in (pair[0], self.root / "diagnostic.json"):
            argv = [runner.__file__, "run", "--corpus-root", str(CORPUS), "--report", str(output),
                    "--implementation-report", str(pair[1])]
            stderr = StringIO()
            with mock.patch.object(sys, "argv", argv), redirect_stderr(stderr), \
                    fail_acquisition(target, errno.ELOOP):
                self.assertEqual(runner.main(), 1)
            self.assertIn("No implementation report issued", stderr.getvalue())
            self.assertEqual([path.read_bytes() for path in pair], before)
        diagnostic = read(output)
        self.assertIn("Check local access", str(diagnostic["fatal_errors"]))
        self.assertNotIn("provide a regular file", str(diagnostic))

    def test_fixture_witness_read_failure_cannot_hide_an_impossible_order(self):
        corpus = self.root / "corpus"
        (corpus / "cases").mkdir(parents=True)
        fixture = self.root / "fixture"
        shutil.copytree(CORPUS / "fixtures/attenuate", fixture)
        case = read(CORPUS / "cases/attenuate.json")
        case["artifacts"] = {k: str(fixture / Path(v).name) for k, v in case["artifacts"].items()}
        write(corpus / "cases/attenuate.json", case)
        receipt = read(fixture / "admission-receipt.json")
        receipt["attenuation"]["effective_request_hash"] = "sha-256:" + "b" * 64
        receipt["request"]["action_binding"]["digest"]["value"] = "b" * 64
        write(fixture / "admission-receipt.json", receipt)
        post = read(fixture / "post-execution.json")
        post["execution"]["effective_request_hash"] = receipt["attenuation"]["effective_request_hash"]
        post["admission"]["digest"] = runner.digest_descriptor(receipt)
        write(fixture / "post-execution.json", post)
        sut = read(self.sut_path)
        sut["results"] = []
        sut["corpus"]["digest"] = self.comparison_digest(corpus, "EFFECTIVE_HASH_MISMATCH")
        write(self.sut_path, sut)
        support = runner.request_binding_support()
        original = support.read_raw

        def interrupted(path):
            nonlocal reads
            if path == fixture / "original.json":
                reads += 1
                if reads == 2:
                    raise OSError(errno.EIO, os.strerror(errno.EIO), str(path))
            return original(path)

        with mock.patch.object(support, "read_raw", interrupted):
            reads = 0
            with self.assertRaises(RuntimeError):
                runner.make_corpus_index(corpus)
            reads = 0
            report = runner.compare_sut_results(corpus, self.sut_path)
            self.assertNotIn("sut_results", report)
            self.assertEqual(report["summary"]["total"], 0)
            self.assertIn("corpus.fixture.request-binding-attenuate", str(report["fatal_errors"]))

    def test_unreadable_selected_fixture_witness_stops_only_its_mode(self):
        support = runner.request_binding_support()
        original = support.fixture_witnesses
        target = CORPUS / "fixtures/attenuate/binding-manifest.json"
        for mode in ("fixtures", "generated"):
            source = self.submitted / f"sut-results-{mode}.json"
            paths = self.write_bundle(runner.compare_sut_results(CORPUS, source))

            def unavailable(path, *, read=None):
                nonlocal reads
                if path == target:
                    reads += 1
                    if reads == 2:
                        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
                return original(path, read=read)

            with self.subTest(mode=mode), mock.patch.object(support, "fixture_witnesses", unavailable):
                reads = 0
                report = runner.compare_sut_results(CORPUS, source)
                reads = 0
                checked = runner.verify_report_bundle(CORPUS, *paths, source)
                if mode == "fixtures":
                    self.assertNotIn("sut_results", report)
                    self.assertEqual(report["summary"]["total"], 0)
                    key = "corpus.fixture.request-binding-attenuate"
                    self.assertIn(key, str(report["fatal_errors"]))
                    self.assertIn("cannot read fixture", str(report["fatal_errors"]))
                    self.assertIn(key, [c["name"] for c in checked["checks"] if not c["pass"]])
                else:
                    self.assertEqual(report["summary"]["passed"], 4)
                    self.assertEqual(checked["status"], "pass")

    def test_local_binding_inputs_are_not_missing_submission_members(self):
        support = runner.request_binding_support()
        assess = support.assess
        read_raw = support.read_raw
        key = "request_binding.request-binding-attenuate.recomputed"
        for mode in ("run", "fixtures", "generated"):
            source = None if mode == "run" else self.submitted / f"sut-results-{mode}.json"
            report = runner.compare_sut_results(CORPUS, source) if source else runner.run_corpus(CORPUS)
            con, impl = self.write_bundle(report)
            for name in ("admission-request.json", "admission-receipt.json", "original.json"):
                target = CORPUS / "fixtures/attenuate" / name
                selected = mode == "run" or name == "admission-request.json" or (
                    mode == "fixtures" and name == "admission-receipt.json")



                for code in (errno.ENOENT, errno.EACCES):
                    with self.subTest(mode=mode, name=name, code=code), \
                            fail_acquisition(target, code):
                        checked = runner.verify_report_bundle(CORPUS, con, impl, source)
                        entry = next(c for c in checked["checks"] if c["name"] == key)
                        self.assertEqual(entry["pass"], not selected)
                        if selected:
                            self.assertIn("read access", entry["details"])
                        if source:
                            # An independent call acquires again. Failure of
                            # any manifest input prevents external grading,
                            # even if this particular binding uses other bytes.
                            with fail_acquisition(target, code):
                                result = runner.compare_sut_results(CORPUS, source)
                            self.assertNotIn("sut_results", result)
                            self.assertEqual(result["summary"]["total"], 0)
                            self.assertIn("manifest", str(result["fatal_errors"]))
                    if source:
                        self.assertEqual(runner.compare_sut_results(CORPUS, source)["summary"]["passed"], 4)

    def test_unavailable_corpus_digest_is_not_a_different_purchase_assessment(self):
        corpus = self.root / "corpus"
        shutil.copytree(CORPUS, corpus)
        path = corpus / "cases/attenuate.json"
        case = read(path)
        read_key = "corpus.fixture.request-binding-attenuate.read"
        key = "request_binding.request-binding-attenuate.recomputed"
        opener = Path.open


        for explicit in (False, True):
            if explicit:
                item = {"artifact": "admission_request", "role": "request", "media_type": "application/json"}
                case["sut_inputs"] = [item]
            write(path, case)
            index = runner.make_corpus_index(corpus)
            write(corpus / "corpus.json", index)
            for mode in ("fixtures", "generated"):
                source = self.submitted / f"sut-results-{mode}.json"
                sut = read(EXAMPLES / source.name)
                sut["corpus"]["digest"] = index["digest"]
                if explicit:
                    row = next(r for r in sut["results"] if r["case_id"] == case["case_id"])
                    uri = case["artifacts"][item["artifact"]]
                    row["artifacts"] = {"input_artifacts": [{
                        "case_artifact": item["artifact"], "role": item["role"], "media_type": item["media_type"],
                        "uri": uri, "digest": b.digest((b.ROOT / uri).read_bytes()),
                    }]}
                write(source, sut)
                reports = self.write_bundle(runner.compare_sut_results(corpus, source), corpus)
                self.assertEqual(runner.verify_report_bundle(corpus, *reports, source)["status"], "pass")
                for partial in (False, True):
                    write(path, dict(case, title="") if partial else case)
                    roles = ("admission_request",) if explicit else ("admission_receipt", "post_execution_receipt")
                    for role in roles:
                        target = b.ROOT / case["artifacts"][role]
                        selected = explicit or (mode == "fixtures" and role == "admission_receipt")
                        with self.subTest(mode=mode, partial=partial, role=role), fail_acquisition(target, errno.EACCES):
                            bundle = runner.verify_report_bundle(corpus, *reports, source)
                            checks = {c["name"]: c for c in bundle["checks"]}
                            self.assertEqual(bundle["status"], "fail")
                            self.assertEqual(checks[key]["pass"], not selected)
                            self.assertEqual(read_key in checks, selected)
                            if selected:
                                self.assertIn(role, str(checks[read_key]["actual"]))
                                self.assertIn("read access", checks[key]["details"])
                                self.assertNotIn("differs", checks[key]["details"])
                                self.assertNotIn("sut_results.request_binding_artifacts.read", checks)
                    write(path, case)

    def test_invalid_corpus_content_and_wrong_submitted_digest_have_different_causes(self):
        source = self.submitted / "sut-results-fixtures.json"
        reports = self.write_bundle(runner.compare_sut_results(CORPUS, source))
        receipt = CORPUS / "fixtures/attenuate/admission-receipt.json"
        read_bytes = Path.read_bytes

        def malformed(file):
            return b"{" if file == receipt else read_bytes(file)

        def recomputed():
            bundle = runner.verify_report_bundle(CORPUS, *reports, source)
            checks = {c["name"]: c for c in bundle["checks"]}
            self.assertNotIn("corpus.fixture.request-binding-attenuate.read", checks)
            check = checks["request_binding.request-binding-attenuate.recomputed"]
            self.assertFalse(check["pass"])
            return check

        with mock.patch.object(Path, "read_bytes", malformed):
            check = recomputed()
            self.assertIn("cannot recompute binding from invalid corpus inputs", check["details"])
            self.assertIn("saved manifest for admission_receipt", check["details"])
            self.assertIn("strict JSON", str(check["actual"]["failures"]))

        sut = read(source)
        row = next(r for r in sut["results"] if r["case_id"] == "request-binding-attenuate")
        row["artifacts"]["admission_receipt"]["digest"]["value"] = "f" * 64
        write(source, sut)
        check = recomputed()
        self.assertIn("differs", check["details"])
        self.assertIn("expected corpus digest", str(check["actual"]["failures"]))

    def copied_purchase(self):
        corpus = self.root / "purchases"
        shutil.copytree(CORPUS, corpus)
        path = corpus / "cases/attenuate.json"
        case = read(path)
        fixture = corpus / "fixtures/attenuate"
        case["artifacts"] = {k: str(fixture / Path(v).name) for k, v in case["artifacts"].items()}
        write(path, case)
        return corpus, path, fixture

    def test_fixture_source_links_stop_all_modes_and_preserve_reports(self):
        corpus, case_path, fixture = self.copied_purchase()
        digest = self.comparison_digest(corpus)
        original_digest = digest
        sources = [None, self.submitted / "sut-results-fixtures.json", self.sut_path]
        pairs = []
        for index, source in enumerate(sources):
            if source is not None:
                sut = read(source)
                sut["corpus"]["digest"] = digest
                write(source, sut)
            report = runner.run_corpus(corpus) if source is None else runner.compare_sut_results(corpus, source)
            self.assertEqual(report["summary"]["passed"], 4)
            pair = self.write_bundle(report, corpus)
            pairs.append(tuple(p.rename(p.with_name(f"{index}-" + p.name)) for p in pair))
        before = [[p.read_bytes() for p in pair] for pair in pairs]
        command = [sys.executable, "-B", runner.__file__, "run", "--corpus-root", str(corpus),
                   "--implementation-report", str(pairs[0][1])]
        case = read(case_path)
        key = "request_binding.request-binding-attenuate.recomputed"
        for role, filename in (("admission_receipt", "admission-receipt.json"),
                               ("admission_request", "admission-request.json"),
                               ("post_execution_receipt", "post-execution.json")):
            alias = fixture / "selected-link.json"
            alias.symlink_to(filename)
            original_path = case["artifacts"][role]
            case["artifacts"][role] = str(alias)
            write(case_path, case)
            # Every declared source link now fails the shared selection gate,
            # including a receipt not consumed by the chosen submission mode.
            digest = self.comparison_digest(corpus, "case artifact uses a symbolic link",
                                            manifest_failure=True)
            with self.subTest(role=role):
                for index, source in enumerate(sources):
                    selected = role == "admission_request" or (role == "admission_receipt" and index != 2)
                    if source is None:
                        report = runner.run_corpus(corpus)
                        self.assertEqual(report["summary"]["total"], 0)
                        self.assertIn("case artifact uses a symbolic link", str(report["fatal_errors"]))
                    else:
                        sut = read(source)
                        sut["corpus"]["digest"] = digest
                        write(source, sut)
                        report = runner.compare_sut_results(corpus, source)
                        self.assertEqual(report["summary"]["total"], 0)
                        self.assertNotIn("sut_results", report)
                        self.assertIn("case artifact uses a symbolic link", str(report["fatal_errors"]))
                    checked = runner.verify_report_bundle(corpus, *pairs[index], source)
                    self.assertEqual(checked["status"], "fail")
                    self.assertTrue(any(not c["pass"] and c["name"].startswith("corpus.manifest")
                                        and "symbolic link" in str(c) for c in checked["checks"]))
                    entry = next(c for c in checked["checks"] if c["name"] == key)
                    self.assertEqual(entry["pass"], not selected)
                    if selected:
                        self.assertIn("regular files", entry["details"])
                        self.assertNotIn("read access", entry["details"])
                result = subprocess.run([*command, "--report", str(pairs[0][0])],
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 1)
                self.assertIn("No implementation report issued", result.stderr)
                diagnostic = self.root / f"{role}-diagnostic.json"
                result = subprocess.run([*command, "--report", str(diagnostic)],
                                        capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 1)
                self.assertTrue(diagnostic.is_file())
                stopped = read(diagnostic)
                self.assertEqual(stopped["summary"]["total"], 0)
                self.assertIn("case artifact uses a symbolic link", str(stopped["fatal_errors"]))
                self.assertIn(case["case_id"], str(stopped["fatal_errors"]))
                self.assertIn(f"(link: {alias})", str(stopped["fatal_errors"]))
                self.assertEqual([[p.read_bytes() for p in pair] for pair in pairs], before)
            case["artifacts"][role] = original_path
            write(case_path, case)
            alias.unlink()
        # Returning to the original regular paths restores all three modes;
        # the earlier reports have remained byte-for-byte unchanged.
        for index, source in enumerate(sources):
            if source is not None:
                sut = read(source)
                sut["corpus"]["digest"] = original_digest
                write(source, sut)
            report = runner.run_corpus(corpus) if source is None else runner.compare_sut_results(corpus, source)
            self.assertEqual(report["summary"]["passed"], 4)
            checked = runner.verify_report_bundle(corpus, *pairs[index], source)
            self.assertEqual(checked["status"], "pass")
        self.assertEqual([[p.read_bytes() for p in pair] for pair in pairs], before)

    def test_same_unsatisfied_binding_and_later_damage_keep_distinct_diagnostics(self):
        corpus, _, fixture = self.copied_purchase()
        self.comparison_digest(corpus)
        healthy = self.write_bundle(runner.run_corpus(corpus), corpus)
        earlier = [p.rename(p.with_name("earlier-" + p.name)) for p in healthy]
        receipt = fixture / "admission-receipt.json"
        admission = read(receipt)
        del admission["request_binding"]["effective_ref"]
        write(receipt, admission)
        post = fixture / "post-execution.json"
        record = read(post)
        record["admission"]["digest"] = runner.digest_descriptor(admission)
        write(post, record)
        self.comparison_digest(corpus)
        run = runner.run_corpus(corpus)
        self.assertEqual(run["summary"]["failed"], 1)
        reports = self.write_bundle(run, corpus)
        for pair, same in ((earlier, False), (reports, True)):
            with self.subTest(same=same):
                bundle = runner.verify_report_bundle(corpus, *pair, None)
                check = next(c for c in bundle["checks"]
                             if c["name"] == "request_binding.request-binding-attenuate.recomputed")
                self.assertFalse(check["pass"])
                self.assertEqual(check["actual"], self.target(run)["request_binding"])
                self.assertIn("EFFECTIVE_REFERENCE_NOT_SUPPLIED", check["details"])
                self.assertIn("invalid corpus inputs", check["details"])
                self.assertIn("reproduced" if same else "differs", check["details"])
                self.assertEqual("saved manifest" in check["details"], not same)

    def test_failed_submission_and_unavailable_case_inputs_are_independent(self):
        corpus, path, fixture = self.copied_purchase()
        sut = read(self.sut_path)
        sut["corpus"]["digest"] = self.comparison_digest(corpus)
        write(self.sut_path, sut)
        report = runner.compare_sut_results(corpus, self.sut_path)
        self.assertEqual(report["summary"]["passed"], 4)
        pair = self.write_bundle(report, corpus)
        request = fixture / "admission-request.json"
        raw = request.read_bytes()
        key = "request_binding.request-binding-attenuate.recomputed"
        read_key = "corpus.fixture.request-binding-attenuate.read"

        def verify():
            bundle = runner.verify_report_bundle(corpus, *pair, self.sut_path)
            return {c["name"]: c for c in bundle["checks"]}

        for name in ("binding-manifest.json", "admission-receipt.json"):
            source = self.directory / name
            original = source.read_bytes()
            source.unlink()
            try:
                only_submission = verify()[key]
                self.assertIn("cannot recompute", only_submission["details"])
                self.assertIn("file not found", str(only_submission["actual"]))
                request.write_bytes(b"{}")
                both = verify()[key]
                self.assertIn("invalid corpus inputs", both["details"])
                self.assertIn("admission_request", both["details"])
                self.assertEqual(both["actual"], only_submission["actual"])
                request.unlink()
                checks = verify()
                self.assertIn("admission_request", str(checks[read_key]["actual"]))
                self.assertIn("read access", checks[key]["details"])
                self.assertEqual(checks[key]["actual"], only_submission["actual"])
            finally:
                request.write_bytes(raw)
                source.write_bytes(original)
            self.assertTrue(verify()[key]["pass"])

        request.write_bytes(raw + b" ")
        changed = verify()[key]
        self.assertIn("admission_request", changed["details"])
        self.assertIn("saved manifest", changed["details"])
        self.assertNotIn("invalid corpus inputs", changed["details"])
        # A manifest that no longer matches the saved digest cannot identify a changed input.
        implementation = read(pair[1])
        implementation["corpus"]["manifest"][0]["sha256"] = "1" * 64
        write(pair[1], implementation)
        self.assertNotIn("saved manifest", verify()[key]["details"])

    def test_unknown_submission_mode_still_identifies_the_case_request_only(self):
        corpus, path, fixture = self.copied_purchase()
        sut = read(self.sut_path)
        sut["corpus"]["digest"] = self.comparison_digest(corpus)
        write(self.sut_path, sut)
        pair = self.write_bundle(runner.compare_sut_results(corpus, self.sut_path), corpus)
        case = read(path)
        case["title"] = ""
        write(path, case)
        request = fixture / "admission-request.json"
        write(request, {})
        key = case["case_id"]
        row = next(r for r in sut["results"] if r["case_id"] == key)
        others = [r for r in sut["results"] if r["case_id"] != key]
        support = runner.request_binding_support()
        for label, submission, reason in (
            ("absent", dict(sut, results=others), "exactly one submitted row"),
            ("duplicate", dict(sut, results=others + [row, row]), "exactly one submitted row"),
            ("mode", dict(sut, results=others + [dict(row, artifact_mode="unknown")]), "invalid binding artifact mode"),
            ("unreadable", None, "readable submission"),
        ):
            with self.subTest(label=label):
                write(self.sut_path, submission)
                selected = []
                read_fixture = runner._CaseReview.read_fixture
                def observe(review, selected_path):
                    active = runner.sources.ACTIVE.get()
                    if active and active.judging and review.case.get("case_id") == key:
                        selected.append(selected_path)
                    return read_fixture(review, selected_path)
                with mock.patch.object(runner._CaseReview, "read_fixture", observe):
                    bundle = runner.verify_report_bundle(corpus, *pair, self.sut_path)
                self.assertEqual(bundle["status"], "fail")
                check = next(c for c in bundle["checks"] if c["name"] == f"request_binding.{key}.recomputed")
                self.assertIsNone(check["actual"]["assessment"])
                self.assertIn(reason, str(check["actual"]["failures"]))
                self.assertIn("admission_request: SCHEMA_INVALID", check["details"])
                self.assertNotIn("admission_receipt", check["details"])
                self.assertEqual(set(selected), {request})

    def test_declared_extra_input_blocks_assessment_without_changing_coverage(self):
        corpus, path, fixture = self.copied_purchase()
        case = read(path)
        policy = fixture / "policy.json"
        write(policy, {"max_amount": "25.00"})
        case["artifacts"]["policy_snapshot"] = str(policy)
        names = ("admission_request", "policy_snapshot")
        case["sut_inputs"] = [{"artifact": k, "role": k, "media_type": "application/json"} for k in names]
        write(path, case)
        sut = read(self.sut_path)
        sut["corpus"]["digest"] = self.comparison_digest(corpus)
        row = next(r for r in sut["results"] if r["case_id"] == case["case_id"])
        row["artifacts"] = {"input_artifacts": [
            {"case_artifact": k, "role": k, "media_type": "application/json",
             "uri": case["artifacts"][k], "digest": b.digest(Path(case["artifacts"][k]).read_bytes())}
            for k in names
        ]}
        write(self.sut_path, sut)
        report = runner.compare_sut_results(corpus, self.sut_path)
        self.assertEqual(report["summary"]["passed"], 4)
        pair = self.write_bundle(report, corpus)

        def verify():
            bundle = runner.verify_report_bundle(corpus, *pair, self.sut_path)
            return next(c for c in bundle["checks"] if c["name"] == "request_binding.request-binding-attenuate.recomputed")

        self.assertTrue(verify()["pass"])
        raw = policy.read_bytes()
        write(policy, {})
        changed = verify()
        self.assertFalse(changed["pass"])
        self.assertIn("cannot recompute", changed["details"])
        self.assertIn("policy_snapshot", str(changed["actual"]))
        self.assertNotIn("differs from recomputation", changed["details"])
        policy.write_bytes(raw)
        row["artifacts"]["input_artifacts"][1]["digest"]["value"] = "1" * 64
        write(self.sut_path, sut)
        report = runner.compare_sut_results(corpus, self.sut_path)
        self.assertEqual(report["summary"]["failed"], 1)
        self.assertEqual(report["request_binding_coverage"]["satisfied_cases"], 3)
        self.assertIsNone(self.target(report)["request_binding"]["assessment"])
        pair = self.write_bundle(report, corpus)
        repeated = verify()
        self.assertFalse(repeated["pass"])
        self.assertIn("cannot recompute", repeated["details"])
        self.assertIn("reproduced", repeated["details"])

    def test_saved_binding_identifies_invalid_inputs_only_in_the_role_used(self):
        corpus, path, fixture = self.copied_purchase()
        case = read(path)
        request = Path(case["artifacts"]["admission_request"])
        receipt = Path(case["artifacts"]["admission_receipt"])
        manifest = Path(case["artifacts"]["request_binding_manifest"])
        broken_declaration = read(receipt)
        broken_declaration["request_binding"]["contract"] = "unknown"
        broken_request = dict(read(request), input_hash={})
        key = "request_binding.request-binding-attenuate.recomputed"
        for mode, explicit in (("run", False), ("fixtures", False), ("generated", False),
                               ("fixtures", True), ("generated", True)):
            if explicit:
                case["sut_inputs"] = [{"artifact": "admission_request", "role": "order",
                                       "media_type": "application/json"}]
            write(path, case)
            digest = self.comparison_digest(corpus)
            source = None
            if mode == "run":
                report = runner.run_corpus(corpus)
            else:
                source = self.submitted / f"sut-results-{mode}.json"
                sut = read(EXAMPLES / source.name)
                sut["corpus"]["digest"] = digest
                row = next(r for r in sut["results"] if r["case_id"] == case["case_id"])
                if explicit:
                    row["artifacts"] = {"input_artifacts": [{
                        "case_artifact": "admission_request", "role": "order", "media_type": "application/json",
                        "uri": str(request), "digest": b.digest(request.read_bytes()),
                    }]}
                else:
                    for name in ("admission_receipt", "post_execution_receipt"):
                        row["artifacts"][name]["uri"] = case["artifacts"][name]
                write(source, sut)
                report = runner.compare_sut_results(corpus, source)
            self.assertEqual(report["summary"]["passed"], 4, report.get("fatal_errors"))
            reports = self.write_bundle(report, corpus)

            def verify():
                return runner.verify_report_bundle(corpus, *reports, source)

            self.assertEqual(verify()["status"], "pass")
            for file, content, role in (
                (request, b"{", "admission_request"), (request, b"{}", "admission_request"),
                (request, b" " * (b.MAX_BYTES + 1), "admission_request"),
                (receipt, b"{", "admission_receipt"), (receipt, b"{}", "admission_receipt"),
                (receipt, b.encode(broken_declaration), "admission_receipt"),
                (request, b.encode(broken_request), "admission_request"),
                (manifest, b"{", "request_binding_manifest"),
                (fixture / "original.json", b"{}", "request_binding_manifest"),
                (fixture / "post-execution.json", b"{", None),
            ):
                used = (file == request or (file == receipt and mode != "generated")
                        or (role == "request_binding_manifest" and mode == "run"))
                original = file.read_bytes()
                try:
                    file.write_bytes(content)
                    # A broken title must not hide the cause in a still identifiable purchase.
                    for partial in (False, True) if content in (b"{", b"{}") else (False,):
                        with self.subTest(mode=mode, explicit=explicit, file=file.name,
                                          size=len(content), partial=partial):
                            if partial:
                                write(path, dict(case, title=""))
                            bundle = verify()
                            self.assertEqual(bundle["status"], "fail")
                            checks = {item["name"]: item for item in bundle["checks"]}
                            check = checks[key]
                            self.assertTrue(checks["request_binding.request-binding-allow.recomputed"]["pass"])
                            self.assertEqual(check["pass"], not used, check)
                            if (partial and not used and not explicit and mode != "run"
                                    and file != manifest and content == b"{"):
                                self.assertNotIn("request_binding.request-binding-attenuate.inputs", list(checks))
                                self.assertIn(file.stem.replace("-", "_"),
                                              str(checks["corpus.fixture.request-binding-attenuate"]["actual"]))
                            if used:
                                self.assertIn("invalid corpus inputs", check["details"])
                                self.assertIn(role, str(check))
                                self.assertNotIn("corpus.fixture.request-binding-attenuate.read", checks)
                finally:
                    file.write_bytes(original)
                    write(path, case)
            self.assertEqual(verify()["status"], "pass")

    def test_invalid_corpus_input_does_not_hide_a_changed_submission(self):
        corpus = self.root / "purchases"
        shutil.copytree(CORPUS, corpus)
        path = corpus / "cases/allow.json"
        case = read(path)
        request = corpus / "fixtures/allow/admission-request.json"
        case["artifacts"]["admission_request"] = str(request)
        write(path, case)
        sut = read(self.sut_path)
        sut["corpus"]["digest"] = self.comparison_digest(corpus)
        write(self.sut_path, sut)
        report = runner.compare_sut_results(corpus, self.sut_path)
        self.assertEqual(report["summary"]["passed"], 4)
        reports = self.write_bundle(report, corpus)
        request.write_bytes(b"{}")
        for damaged in (False, True):
            if damaged:
                with (self.directory / "original.json").open("ab") as stream:
                    stream.write(b" ")
            bundle = runner.verify_report_bundle(corpus, *reports, self.sut_path)
            checks = {c["name"]: c for c in bundle["checks"]}
            first = checks["request_binding.request-binding-allow.recomputed"]
            other = checks["request_binding.request-binding-attenuate.recomputed"]
            self.assertIn("invalid corpus inputs", first["details"])
            self.assertIn("admission_request", first["details"])
            self.assertEqual(other["pass"], not damaged)
            if damaged:
                self.assertIn("differs", other["details"])
                self.assertIn("ARTIFACT_DIGEST_MISMATCH", other["actual"]["failures"])

    def test_unavailable_submission_does_not_imply_missing_purchase_rows(self):
        reports = self.write_bundle(runner.compare_sut_results(CORPUS, self.sut_path))
        original = self.sut_path.read_bytes()

        def purchases():
            bundle = runner.verify_report_bundle(CORPUS, *reports, self.sut_path)
            self.assertEqual(bundle["status"], "fail")
            return {c["name"]: c for c in bundle["checks"] if c["name"].endswith(".recomputed")}

        for data in (None, b"{", b"null", b'{"results":{}}'):
            with self.subTest(data=data):
                if data is None:
                    self.sut_path.unlink()
                else:
                    self.sut_path.write_bytes(data)
                checks = purchases()
                self.assertEqual(len(checks), 4)
                for check in checks.values():
                    self.assertFalse(check["pass"])
                    self.assertIn("cannot recompute", check["details"])
                    self.assertIn("submission", check["details"])
                    self.assertNotIn("exactly one submitted row", str(check))
                    self.assertNotIn("differs", check["details"])
        sut = json.loads(original)
        sut["results"] = [r for r in sut["results"] if r["case_id"] != "request-binding-attenuate"]
        write(self.sut_path, sut)
        checks = purchases()
        self.assertEqual(sum(c["pass"] for c in checks.values()), 3)
        self.assertIn("exactly one submitted row", str(checks["request_binding.request-binding-attenuate.recomputed"]))

    def test_a_failed_witness_read_cannot_be_hidden_by_a_later_retry(self):
        support = runner.request_binding_support()
        original = support.read_raw
        target = (self.directory / "original.json").resolve()
        con, impl = self.write_bundle(runner.compare_sut_results(CORPUS, self.sut_path))
        for failed_read in (1, 2):
            reads = 0

            def interrupted(path):
                nonlocal reads
                if path == target:
                    reads += 1
                    if reads == failed_read:
                        raise OSError(errno.EIO, os.strerror(errno.EIO), str(path))
                return original(path)

            with self.subTest(failed_read=failed_read), mock.patch.object(support, "read_raw", interrupted):
                report = runner.compare_sut_results(CORPUS, self.sut_path)
                if failed_read == 2:
                    self.assertEqual(report["summary"]["passed"], 4)
                    self.assertEqual(reads, 1)
                    reads = 0
                    bundle = runner.verify_report_bundle(CORPUS, con, impl, self.sut_path)
                    self.assertEqual(bundle["status"], "pass")
                    self.assertEqual(reads, 1)
                    continue
                self.assertEqual(report["summary"]["total"], 0)
                self.assertIn(os.strerror(errno.EIO), str(report["fatal_errors"]))
                reads = 0
                bundle = runner.verify_report_bundle(CORPUS, con, impl, self.sut_path)
                failures = {c["name"] for c in bundle["checks"] if not c["pass"]}
                self.assertIn("sut_results.request_binding_artifacts.read", failures)
                if failed_read == 2:
                    key = "request_binding.request-binding-attenuate.recomputed"
                    self.assertIn(key, failures)
                    check = next(c for c in bundle["checks"] if c["name"] == key)
                    self.assertIn("read access", check["details"])

    def test_binding_failure_follows_the_missing_input_across_copies(self):
        key = "request_binding.request-binding-attenuate.recomputed"
        for name in ("binding-manifest.json", "admission-receipt.json", "original.json"):
            source = self.directory / name
            data = source.read_bytes()
            source.unlink()
            with self.subTest(name=name):
                # A relative comparison and an absolute verification refer
                # to the same missing file. A copy preserves that absence.
                relative = Path(os.path.relpath(self.sut_path))
                report = runner.compare_sut_results(CORPUS, relative)
                block = self.target(report)["request_binding"]
                self.assertTrue(block["failures"])
                self.assertNotIn(str(self.root), str(block))
                paths = self.write_bundle(report)
                copied = shutil.copytree(self.submitted, self.root / ("copy-" + name))
                for sut in (self.sut_path, copied / self.sut_path.name):
                    bundle = runner.verify_report_bundle(CORPUS, *paths, sut)
                    check = next(c for c in bundle["checks"] if c["name"] == key)
                    self.assertFalse(check["pass"])
                    self.assertIn("reproduced", check["details"])
                if name == "original.json":
                    (copied / "attenuate" / name).write_bytes(data)
                    (copied / "attenuate/effective.json").unlink()
                    bundle = runner.verify_report_bundle(CORPUS, *paths, copied / self.sut_path.name)
                    check = next(c for c in bundle["checks"] if c["name"] == key)
                    self.assertIn("differs", check["details"])
            source.write_bytes(data)

    def saved_purchase_cli(self, mode="generated", inputs=()):
        """Save a valid portable purchase through the user-facing commands."""
        folder = Path(tempfile.mkdtemp(dir=self.root))
        corpus = folder / "corpus"
        shutil.copytree(CORPUS, corpus)
        path = corpus / "cases/attenuate.json"
        fixture = corpus / "fixtures/attenuate"
        case = read(path)
        case["artifacts"] = {k: str(fixture / Path(v).name) for k, v in case["artifacts"].items()}
        if "order_alias" in inputs:
            case["artifacts"]["order_alias"] = case["artifacts"]["admission_request"]
        for name in ("policy_snapshot", "custom_policy"):
            if name in inputs:
                write(fixture / "policy.json", {"max_amount": "25.00"})
                case["artifacts"][name] = str(fixture / "policy.json")
        if "original_order" in inputs:
            case["artifacts"]["original_order"] = str(fixture / "original.json")
        if inputs:
            case["sut_inputs"] = [{"artifact": name, "role": name, "media_type": "application/json"}
                                  for name in inputs]
        write(path, case)

        def cli(*args):
            with mock.patch.object(sys, "argv", ["vate_conformance.py", *map(str, args)]), redirect_stderr(StringIO()):
                try:
                    return runner.main()
                except SystemExit as exc:
                    return exc.code if isinstance(exc.code, int) else 1

        self.assertEqual(cli("index", "--corpus-root", corpus, "--out", corpus / "corpus.json"), 0)
        submission = folder / "sut"
        shutil.copytree(EXAMPLES, submission)
        source = submission / f"sut-results-{mode}.json"
        options = []
        if mode != "run":
            sut = read(source)
            sut["corpus"]["digest"] = read(corpus / "corpus.json")["digest"]
            row = next(r for r in sut["results"] if r["case_id"] == case["case_id"])
            for name in ("admission_receipt", "post_execution_receipt"):
                row["artifacts"][name]["uri"] = case["artifacts"][name]
            if inputs:
                row["artifacts"] = {"input_artifacts": [
                    {"case_artifact": name, "role": name, "media_type": "application/json",
                     "uri": case["artifacts"][name], "digest": b.digest(Path(case["artifacts"][name]).read_bytes())}
                    for name in inputs
                ]}
            write(source, sut)
            options = ["--sut-results", source]
        con, impl = folder / "conformance.json", folder / "implementation.json"
        self.assertEqual(cli("run" if mode == "run" else "compare", "--corpus-root", corpus, *options,
                             "--report", con, "--implementation-report", impl, "--conformance-report-uri", con), 0)
        self.assertEqual(read(con)["summary"]["passed"], 4)
        originals = {p: p.read_bytes() for p in (con, impl)}

        def verify(destination=None, *, direct=False):
            if direct:
                report = runner.verify_report_bundle(corpus, con, impl, None if mode == "run" else source)
                rc = int(report["status"] != "pass")
            else:
                destination = destination or folder / ("verification-" + str(len(list(folder.glob("verification-*")))) + ".json")
                rc = cli("verify-bundle", "--corpus-root", corpus, *options,
                         "--conformance-report", con, "--implementation-report", impl, "--report", destination)
                report = read(destination)
            self.assertEqual({p: p.read_bytes() for p in originals}, originals)
            return rc, report

        self.assertEqual(verify()[0], 0)
        return path, fixture, source, verify

    def purchase_checks(self, report):
        checks = {c["name"]: c for c in report["checks"]}
        return checks["request_binding.request-binding-attenuate.recomputed"], checks

    def assert_other_purchases_pass(self, report):
        others = [c for c in report["checks"] if c["name"].endswith(".recomputed")
                  and c["name"] != "request_binding.request-binding-attenuate.recomputed"]
        self.assertEqual(len(others), 3)
        self.assertTrue(all(c["pass"] for c in others), others)

    def test_damaged_required_input_path_preserves_existing_verification(self):
        for mode in ("fixtures", "generated"):
            for name in ("policy_snapshot", "custom_policy"):
                path, _, _, verify = self.saved_purchase_cli(mode, ("admission_request", name))
                original = path.read_bytes()
                destination = path.parents[2] / "previous-verification.json"
                for value in ("", None, 5, "removed"):
                    with self.subTest(mode=mode, name=name, value=value):
                        self.assertEqual(verify(destination)[0], 0)
                        previous = destination.read_bytes()
                        case = read(path)
                        if value == "removed":
                            del case["artifacts"][name]
                        else:
                            case["artifacts"][name] = value
                        write(path, case)
                        try:
                            self.assertEqual(verify(destination)[0], 1)
                            self.assertEqual(destination.read_bytes(), previous)
                            rc, report = verify()
                            self.assertEqual(rc, 1)
                            self.assert_other_purchases_pass(report)
                            self.assertIn(name, str(report["checks"]))
                            if value == "":
                                check, _ = self.purchase_checks(report)
                                self.assertFalse(check["pass"])
                                self.assertIn(name, str(check))
                        finally:
                            path.write_bytes(original)
                self.assertEqual(verify(destination)[0], 0)

    def test_known_inputs_allow_replacing_a_verification_report(self):
        path, _, source, verify = self.saved_purchase_cli("generated", ("admission_request",))
        destination = path.parents[2] / "previous-verification.json"
        case = read(path)
        for fault in ("annotation", "submission"):
            with self.subTest(fault=fault):
                self.assertEqual(verify(destination)[0], 0)
                # An unused JSON extension is not a file selector. A known
                # submission file can also be diagnosed at the usual path.
                target = path if fault == "annotation" else source.parent / "attenuate/original.json"
                original = target.read_bytes()
                try:
                    if fault == "annotation":
                        case["artifacts"]["unused_extension"] = {"artifact": None, "path": 5}
                        write(path, case)
                    else:
                        target.write_bytes(original + b" ")
                    rc, report = verify(destination)
                    self.assertEqual(rc, 1)
                    self.assertEqual(report["status"], "fail")
                    self.assert_other_purchases_pass(report)
                finally:
                    target.write_bytes(original)

    def test_missing_submission_and_unavailable_explicit_order_are_both_diagnosed(self):
        for mode in ("fixtures", "generated"):
            _, fixture, source, verify = self.saved_purchase_cli(mode, ("admission_request",))
            request = fixture / "admission-request.json"
            raw, submitted = request.read_bytes(), read(source)
            for missing_list in (False, True):
                sut = copy.deepcopy(submitted)
                if missing_list:
                    del sut["results"]
                else:
                    sut["results"] = [r for r in sut["results"] if r["case_id"] != "request-binding-attenuate"]
                write(source, sut)
                for damage in (None, b"{"):
                    with self.subTest(mode=mode, missing_list=missing_list, damage=damage):
                        try:
                            if damage is None:
                                request.unlink()
                            else:
                                request.write_bytes(damage)
                            rc, report = verify()
                            self.assertEqual(rc, 1)
                            check, checks = self.purchase_checks(report)
                            self.assertFalse(check["pass"])
                            self.assertIsNone(check["actual"]["assessment"])
                            self.assertTrue(check["actual"]["failures"])
                            if not missing_list:
                                self.assert_other_purchases_pass(report)
                            reason = "readable submission" if missing_list else "exactly one submitted row"
                            self.assertIn(reason, str(check["actual"]["failures"]))
                            read_key = "corpus.fixture.request-binding-attenuate.read"
                            if damage is None:
                                self.assertIn("admission_request", str(checks[read_key]["actual"]))
                                self.assertIn("read access", check["details"])
                            else:
                                self.assertNotIn(read_key, checks)
                                self.assertIn("admission_request", check["details"])
                                self.assertIn("invalid corpus inputs", check["details"])
                        finally:
                            request.write_bytes(raw)
                write(source, submitted)
                self.assertEqual(verify()[0], 0)

    def test_first_purchase_read_failure_cannot_be_replaced_by_a_successful_retry(self):
        for mode in ("fixtures", "generated"):
            for inputs in ((), ("admission_request",), ("order_alias",)):
                _, fixture, source, verify = self.saved_purchase_cli(mode, inputs)
                for target in (source.parent / "attenuate/binding-manifest.json",
                               source.parent / "attenuate/original.json", fixture / "admission-request.json"):
                    with self.subTest(mode=mode, inputs=inputs, target=target.name):
                        opened = []
                        original_open = os.open

                        def interrupted(file, *args, **kwargs):
                            if isinstance(file, (str, Path)) and Path(file).resolve() == target.resolve():
                                opened.append(file)
                                if len(opened) == 1:
                                    raise OSError(errno.EIO, os.strerror(errno.EIO), str(file))
                            return original_open(file, *args, **kwargs)

                        with mock.patch.object(os, "open", interrupted):
                            # Exclude the CLI's separate output-path reservation:
                            # the one-shot failure belongs to bundle verification.
                            rc, report = verify(direct=True)
                        self.assertEqual(verify()[0], 0)
                        self.assertTrue(opened, "the selected input was not read")
                        self.assertEqual(rc, 1)
                        self.assert_other_purchases_pass(report)
                        check, checks = self.purchase_checks(report)
                        self.assertFalse(check["pass"], check)
                        self.assertIsNone(check["actual"]["assessment"])
                        self.assertIn("read access", check["details"])
                        if target.parent == fixture:
                            error = checks["corpus.fixture.request-binding-attenuate.read"]
                            self.assertIn("admission_request", str(error["actual"]))
                            self.assertIn("EIO", str(error["actual"]))
                        else:
                            error = checks["sut_results.request_binding_artifacts.read"]
                            self.assertIn("request-binding-attenuate", str(error["actual"]))
                            self.assertIn(os.strerror(errno.EIO), str(error["actual"]))
                        self.assertEqual(len(opened), 1, "a failed selected read was retried during the same verification")

    def test_generated_digest_failure_survives_an_independent_corpus_read_error(self):
        _, fixture, source, verify = self.saved_purchase_cli()
        receipt = source.parent / "attenuate/admission-receipt.json"
        original = receipt.read_bytes()
        receipt.write_bytes(original + b" ")
        try:
            _, first = verify()
            before, _ = self.purchase_checks(first)
            self.assertIn("RECEIPT_DIGEST_MISMATCH", before["actual"]["failures"])
            request = fixture / "admission-request.json"
            raw = request.read_bytes()
            request.unlink()
            try:
                rc, report = verify()
                self.assertEqual(rc, 1)
                current, checks = self.purchase_checks(report)
                self.assertEqual(current["actual"], before["actual"])
                self.assertIn("admission_request", str(checks["corpus.fixture.request-binding-attenuate.read"]))
                self.assert_other_purchases_pass(report)
            finally:
                request.write_bytes(raw)
        finally:
            receipt.write_bytes(original)
        self.assertEqual(verify()[0], 0)

    def test_first_missing_submitted_file_is_a_row_failure_even_if_a_retry_would_work(self):
        for mode in ("fixtures", "generated"):
            path, _, source, verify = self.saved_purchase_cli(mode)
            names = ["binding-manifest.json", "original.json"]
            if mode == "generated":
                names.append("admission-receipt.json")
            for name in names:
                target = source.parent / "attenuate" / name
                original = os.open

                def missing_once(file, *args, **kwargs):
                    nonlocal attempts
                    if isinstance(file, (str, Path)) and Path(file) == target.resolve():
                        attempts += 1
                        if attempts == 1:
                            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(file))
                    return original(file, *args, **kwargs)

                for command in ("compare", "verify-bundle"):
                    with self.subTest(mode=mode, name=name, command=command):
                        attempts = 0
                        with mock.patch.object(os, "open", missing_once):
                            if command == "compare":
                                report = runner.compare_sut_results(path.parents[1], source)
                                self.assertEqual(report["summary"]["passed"], 3)
                                self.assertEqual(report["summary"]["failed"], 1)
                                actual = self.target(report)["request_binding"]
                            else:
                                rc, report = verify(direct=True)
                                self.assertEqual(rc, 1)
                                self.assert_other_purchases_pass(report)
                                check, checks = self.purchase_checks(report)
                                self.assertFalse(check["pass"])
                                self.assertNotIn("sut_results.request_binding_artifacts.read", checks)
                                self.assertNotIn("corpus.fixture.request-binding-attenuate.read", checks)
                                actual = check["actual"]
                        self.assertIsNone(actual["assessment"])
                        self.assertIn("file not found", str(actual["failures"]))
                        self.assertEqual(attempts, 1)
                        self.assertEqual(verify()[0], 0)

    def test_failed_hash_follows_the_selected_file_but_not_a_copy(self):
        for linked in (True, False):
            with self.subTest(linked=linked):
                _, fixture, _, verify = self.saved_purchase_cli("generated")
                request = fixture / "admission-request.json"
                alternate = fixture / "another-name.json"
                if linked:
                    os.link(request, alternate)
                else:
                    shutil.copyfile(request, alternate)
                # The extra name changes the manifest but not the order.
                _, control = verify(direct=True)
                self.assertTrue(self.purchase_checks(control)[0]["pass"])
                digest = runner.sha256_file

                def interrupted(file):
                    if file == alternate.resolve():
                        raise OSError(errno.EIO, os.strerror(errno.EIO))
                    return digest(file)

                with mock.patch.object(runner, "sha256_file", interrupted):
                    rc, bundle = verify(direct=True)
                self.assertEqual(rc, 1)
                self.assert_other_purchases_pass(bundle)
                check, checks = self.purchase_checks(bundle)
                self.assertEqual(check["pass"], not linked)
                self.assertEqual(check["actual"]["assessment"] is None, linked)
                self.assertEqual("corpus.fixture.request-binding-attenuate.read" in checks, linked)
                alternate.unlink()
                self.assertEqual(verify()[0], 0)

    def test_reference_diagnostic_excludes_only_orders_with_unreadable_inputs(self):
        corpus, _, fixture = self.copied_purchase()
        original = Path.open
        for name in ("admission-receipt.json", "original.json", "post-execution.json"):
            with self.subTest(name=name):
                target = (fixture / name).resolve()
                attempts = 0


                with fail_acquisition(target):
                    result = runner.run_corpus(corpus)
                self.assertTrue(result["fatal_errors"])
                needed = name != "post-execution.json"
                binding = self.target(result)["request_binding"]
                self.assertEqual(binding["assessment"] is None, needed)
                self.assertEqual(result["request_binding_coverage"]["satisfied_cases"], 3 if needed else 4)
                self.assertEqual(runner.run_corpus(corpus)["summary"]["passed"], 4)

    def paired_purchase_sources(self, filename, *, linked, peer_first=False, ordinary=False):
        corpus = Path(tempfile.mkdtemp(dir=self.root)) / "corpus"
        shutil.copytree(CORPUS, corpus)
        path = corpus / "cases/attenuate.json"
        fixture = corpus / "fixtures/attenuate"
        case = read(path)
        case["artifacts"] = {k: str(fixture / Path(v).name) for k, v in case["artifacts"].items()}
        write(path, case)
        peer_fixture = shutil.copytree(fixture, corpus / "fixtures/peer")
        peer = copy.deepcopy(case)
        # File and ID order disagree, so run and verify see opposite orders.
        peer["case_id"] = "request-binding-" + ("zz-peer" if peer_first else "aa-peer")
        peer["artifacts"] = {k: str(peer_fixture / Path(v).name) for k, v in peer["artifacts"].items()}
        if ordinary:
            del peer["request_binding"]
            del peer["artifacts"]["request_binding_manifest"]
            shutil.copyfile(b.ROOT / "conformance/al2-vate-v0.3/conformance-case.schema.json",
                            corpus / "conformance-case.schema.json")
        original, alternate = fixture / filename, peer_fixture / filename
        if linked:
            alternate.unlink()
            os.link(original, alternate)
        self.assertEqual(original.samefile(alternate), linked)
        self.assertEqual(original.read_bytes(), alternate.read_bytes())
        write(corpus / "cases" / ("aa-peer.json" if peer_first else "zz-peer.json"), peer)
        self.comparison_digest(corpus)
        report = runner.run_corpus(corpus)
        self.assertEqual(report["summary"]["passed"], 5, report)
        pair = self.write_bundle(report, corpus)
        self.assertEqual(runner.verify_report_bundle(corpus, *pair, None)["status"], "pass")
        return corpus, original, alternate, (case["case_id"], peer["case_id"]), pair

    @contextmanager
    def failed_purchase_read(self, target):
        with fail_acquisition(target, unnamed=True) as failed:
            yield failed
        self.assertEqual(len(failed), 1, "the selected physical source was not interrupted")

    def test_shared_purchase_read_failure_reaches_both_orders_in_either_order(self):
        for linked in (True, False):
            for peer_first in (True, False):
                corpus, original, _, keys, pair = self.paired_purchase_sources(
                    "original.json", linked=linked, peer_first=peer_first)
                saved = {p: p.read_bytes() for p in pair}
                for command in ("run", "verify-bundle"):
                    with self.subTest(linked=linked, peer_first=peer_first, command=command):
                        with self.failed_purchase_read(original):
                            if command == "run":
                                report = runner.run_corpus(corpus)
                                self.assertTrue(report["fatal_errors"])
                                rows = {r["case_id"]: r for r in report["cases"]}
                                scores = {key: runner.request_binding_satisfied(row["request_binding"])
                                          for key, row in rows.items()}
                                satisfied = report["request_binding_coverage"]["satisfied_cases"]
                            else:
                                report = runner.verify_report_bundle(corpus, *pair, None)
                                self.assertEqual(report["status"], "fail")
                                checks = {r["name"]: r for r in report["checks"]}
                                scores = {name[len("request_binding."):-len(".recomputed")]: row["pass"]
                                          for name, row in checks.items() if name.endswith(".recomputed")}
                                satisfied = checks["request_binding.coverage_summary"]["expected"]["satisfied_cases"]
                        self.assertFalse(scores[keys[0]])
                        self.assertEqual(scores[keys[1]], not linked)
                        self.assertEqual(sum(value for key, value in scores.items() if key not in keys), 3)
                        self.assertEqual(satisfied, 3 if linked else 4)
                        for key in keys if linked else keys[:1]:
                            if command == "run":
                                self.assertTrue(rows[key]["request_binding"]["failures"])
                            else:
                                self.assertIn("corpus.fixture." + key + ".read", list(checks))
                        self.assertEqual({p: p.read_bytes() for p in pair}, saved)
                self.assertEqual(runner.verify_report_bundle(corpus, *pair, None)["status"], "pass")

    def test_late_shared_read_failure_preserves_a_prior_binding_contradiction(self):
        corpus, original, alternate, keys, _ = self.paired_purchase_sources(
            "original.json", linked=True, peer_first=True)
        receipt_path = alternate.parent / "admission-receipt.json"
        receipt = read(receipt_path)
        receipt["attenuation"]["changes"][0]["from"] = "119.00"
        write(receipt_path, receipt)
        post_path = alternate.parent / "post-execution.json"
        post = read(post_path)
        post["admission"]["digest"] = runner.digest_descriptor(receipt)
        write(post_path, post)
        before = next(r for r in runner.run_corpus(corpus)["cases"] if r["case_id"] == keys[1])["request_binding"]
        self.assertIn("ATTENUATION_FROM_MISMATCH", str(before["failures"]))
        with self.failed_purchase_read(original):
            report = runner.run_corpus(corpus)
        current = next(r for r in report["cases"] if r["case_id"] == keys[1])["request_binding"]
        self.assertIsNone(current["assessment"])
        self.assertIn("original.json", str(current["failures"]))
        retry = next(r for r in runner.run_corpus(corpus)["cases"] if r["case_id"] == keys[1])["request_binding"]
        self.assertIn("ATTENUATION_FROM_MISMATCH", str(retry["failures"]))
        self.assertEqual(report["request_binding_coverage"]["satisfied_cases"], 3)
        self.assertTrue(any(keys[1] in error and "original.json" in error for error in report["fatal_errors"]))

    def test_non_purchase_reader_shares_failure_only_with_the_same_receipt(self):
        for linked in (True, False):
            corpus, _, target, keys, pair = self.paired_purchase_sources(
                "admission-receipt.json", linked=linked, peer_first=True, ordinary=True)
            load, original_open = runner.load_fixture_inputs, Path.open
            for command in ("run", "verify-bundle"):
                with self.subTest(linked=linked, command=command):
                    failed = []



                    with fail_acquisition(target, unnamed=True) as failed:
                        if command == "run":
                            report = runner.run_corpus(corpus)
                            rows = {r["case_id"]: r for r in report["cases"]}
                            self.assertTrue(report["fatal_errors"])
                            self.assertFalse(rows[keys[1]]["pass"])
                            self.assertEqual(sum(r["pass"] for key, r in rows.items() if key not in keys), 3)
                            self.assertEqual(runner.request_binding_satisfied(rows[keys[0]]["request_binding"]), not linked)
                            self.assertEqual(report["request_binding_coverage"]["satisfied_cases"], 3 if linked else 4)
                        else:
                            report = runner.verify_report_bundle(corpus, *pair, None)
                            checks = {r["name"]: r for r in report["checks"]}
                            self.assertFalse(checks["corpus.fixture." + keys[1]]["pass"])
                            self.assertEqual(checks["request_binding." + keys[0] + ".recomputed"]["pass"], not linked)
                            self.assertEqual(sum(r["pass"] for name, r in checks.items()
                                                 if name.endswith(".recomputed") and keys[0] not in name), 3)
                    self.assertEqual(len(failed), 1)
            self.assertEqual(runner.verify_report_bundle(corpus, *pair, None)["status"], "pass")

    def test_reused_read_failure_names_every_case_and_role_in_run_diagnostics(self):
        corpus, target, _, keys, _ = self.paired_purchase_sources("post-execution.json", linked=True)
        original_open = Path.open
        failed = []


        with fail_acquisition(target, unnamed=True) as failed:
            report = runner.run_corpus(corpus)
        self.assertEqual(len(failed), 1)
        rows = {r["case_id"]: r for r in report["cases"]}
        # The post-execution receipt is not an input to purchase binding.
        self.assertEqual(report["request_binding_coverage"]["satisfied_cases"], 5)
        for key in keys:
            self.assertFalse(rows[key]["pass"])
            self.assertTrue(any(key in error and "post_execution_receipt" in error
                                for error in report["fatal_errors"]), report["fatal_errors"])
        self.assertEqual(runner.run_corpus(corpus)["summary"]["passed"], 5)

    def test_partial_purchase_keeps_receipt_limits_without_a_submitted_manifest(self):
        case_path, _, source, verify = self.saved_purchase_cli("generated")
        case = read(case_path)
        del case["title"]
        write(case_path, case)
        submission = read(source)
        row = next(item for item in submission["results"] if item["case_id"] == case["case_id"])
        del row["request_binding_artifacts"]
        receipt = row["generated_artifacts"]["admission_receipt"]
        for depth in (65, runner.MAX_JSON_DEPTH + 1):
            with self.subTest(depth=depth):
                raw = b'{"data":' + b'[' * depth + b'0' + b']' * depth + b'}'
                (source.parent / receipt["local_path"]).write_bytes(raw)
                receipt["digest"] = b.digest(raw)
                write(source, submission)
                rc, bundle = verify()
                self.assertEqual(rc, 1)
                self.assert_other_purchases_pass(bundle)
                order, checks = self.purchase_checks(bundle)
                self.assertFalse(order["pass"])
                self.assertIn("request_binding_artifacts", str(order["actual"]["failures"]))
                self.assertNotIn("sut_results.request_binding_artifacts.read", checks)
                self.assertNotIn("read access", order["details"])
                diagnostics = [check.get("details") for name, check in checks.items()
                               if name.startswith("sut_results.generated_artifacts.")]
                self.assertIn("JSON_DEPTH_EXCEEDED", str(diagnostics))

    def test_dangling_receipt_in_fixture_mode_identifies_the_strict_reader(self):
        _, fixture, _, verify = self.saved_purchase_cli("fixtures")
        receipt = fixture / "admission-receipt.json"
        receipt.unlink()
        receipt.symlink_to("missing.json")
        rc, bundle = verify()
        self.assertEqual(rc, 1)
        self.assert_other_purchases_pass(bundle)
        order, _ = self.purchase_checks(bundle)
        self.assertIn("regular file", str(order["actual"]["failures"]))
        self.assertIn("regular files", order["details"])

    def test_dangling_final_link_requires_a_regular_file_even_when_the_target_returns(self):
        for name in ("admission-request.json", "admission-receipt.json", "binding-manifest.json", "original.json"):
            with self.subTest(name=name):
                _, fixture, _, verify = self.saved_purchase_cli("run")
                path = fixture / name
                backup = path.rename(self.root / name)
                target = self.root / ("restored-" + name)
                path.symlink_to(target)
                for available in (False, True):
                    if available:
                        shutil.copyfile(backup, target)
                    rc, bundle = verify()
                    self.assertEqual(rc, 1)
                    self.assert_other_purchases_pass(bundle)
                    check, _ = self.purchase_checks(bundle)
                    self.assertFalse(check["pass"])
                    self.assertIn("regular files", check["details"])
                    self.assertNotIn("read access", check["details"])
                target.unlink()
                path.unlink()
                backup.rename(path)
                self.assertEqual(verify()[0], 0)

    def test_unnamed_fixture_failure_keeps_the_origin_and_member(self):
        corpus, _, fixture = self.copied_purchase()
        support = runner.request_binding_support()
        raw = support.read_raw
        assess = support.assess



        with fail_acquisition(fixture / "original.json", unnamed=True):
            report = runner.run_corpus(corpus)
        self.assertIn("request_binding_manifest member original.json: EIO", str(report["fatal_errors"]))
        self.assertIn("original.json", str(report["fatal_errors"]))
        self.assertEqual(report["request_binding_coverage"]["satisfied_cases"], 3)

    def test_first_fixture_error_survives_manifest_collection_in_both_temp_spellings(self):
        # Mac's /tmp and /private/tmp reach the same directory. Always test
        # the resolved spelling too: an alias must not hide an overwritten
        # diagnostic under a second key in the invocation's failure record.
        original_root = self.root
        with tempfile.TemporaryDirectory(dir="/tmp" if sys.platform == "darwin" else None) as temporary:
            try:
                for spelling, root in (("supplied", Path(temporary)), ("physical", Path(temporary).resolve())):
                    self.root = root / spelling
                    self.root.mkdir()
                    case_path, fixture, _, verify = self.saved_purchase_cli("run")
                    for filename, role in (
                        ("admission-request.json", "admission_request"),
                        ("binding-manifest.json", "request_binding_manifest"),
                        ("original.json", "request_binding_manifest member original.json"),
                    ):
                        for code, unnamed in ((errno.EIO, True), (errno.EACCES, False)):
                            for command in ("run", "verify-bundle"):
                                with self.subTest(spelling=spelling, file=filename, code=code, command=command):
                                    target = fixture / filename
                                    with fail_acquisition(target, code, unnamed=unnamed) as opened:
                                        if command == "run":
                                            report = runner.run_corpus(case_path.parents[1])
                                        else:
                                            rc, report = verify(direct=True)
                                    self.assertEqual(len(opened), 1, "a failed source was reopened in the same invocation")
                                    self.assertTrue(opened[0].samefile(target))
                                    if command == "run":
                                        self.assertEqual(report["summary"]["passed"], 3)
                                        self.assertEqual(report["summary"]["failed"], 1)
                                        self.assertEqual(report["request_binding_coverage"]["satisfied_cases"], 3)
                                        diagnostic = str(report["fatal_errors"])
                                        self.assertEqual(runner.run_corpus(case_path.parents[1])["summary"]["passed"], 4)
                                    else:
                                        self.assertEqual(rc, 1)
                                        self.assert_other_purchases_pass(report)
                                        check, checks = self.purchase_checks(report)
                                        self.assertFalse(check["pass"])
                                        self.assertIsNone(check["actual"]["assessment"])
                                        self.assertIn("read access", check["details"])
                                        diagnostic = str(checks["corpus.fixture.request-binding-attenuate.read"]["actual"])
                                        self.assertEqual(verify()[0], 0)
                                    self.assertIn(role + ": " + errno.errorcode[code], diagnostic)
            finally:
                self.root = original_root

    def test_manifest_first_receipt_failure_keeps_errno_and_role(self):
        original_root = self.root
        with tempfile.TemporaryDirectory(dir="/tmp" if sys.platform == "darwin" else None) as temporary:
            try:
                for spelling, root in (("supplied", Path(temporary)), ("physical", Path(temporary).resolve())):
                    self.root = root / spelling
                    self.root.mkdir()
                    for mode in ("run", "fixtures", "generated"):
                        path, fixture, source, verify = self.saved_purchase_cli(mode)
                        target = fixture / "admission-receipt.json"
                        for code in (errno.EIO, errno.EACCES):
                            for command in ("grade", "verify-bundle"):
                                with self.subTest(spelling=spelling, mode=mode, code=code, command=command):
                                    with fail_acquisition(target, code, unnamed=True) as opened:
                                        if command == "grade":
                                            report = (runner.run_corpus(path.parents[1]) if mode == "run" else
                                                      runner.compare_sut_results(path.parents[1], source))
                                        else:
                                            rc, report = verify(direct=True)
                                    self.assertEqual(len(opened), 1)
                                    if command == "grade":
                                        # A fresh comparison cannot grade without
                                        # its complete corpus manifest. A saved
                                        # bundle can still recheck independent rows.
                                        self.assertEqual(report["summary"]["passed"], 3 if mode == "run" else 0)
                                        self.assertEqual(report["summary"]["failed"], 1 if mode == "run" else 0)
                                        self.assertEqual(report["summary"]["total"], 4 if mode == "run" else 0)
                                        diagnostic = str(report["fatal_errors"])
                                        self.assertIn("admission-receipt.json", diagnostic)
                                    else:
                                        self.assertEqual(rc, 1)
                                        self.assert_other_purchases_pass(report)
                                        check, checks = self.purchase_checks(report)
                                        self.assertEqual(check["pass"], mode == "generated")
                                        if mode != "generated":
                                            self.assertIsNone(check["actual"]["assessment"])
                                            diagnostic = str(checks["corpus.fixture.request-binding-attenuate.read"]["actual"])
                                        else:
                                            self.assertNotIn("corpus.fixture.request-binding-attenuate.read", checks)
                                            diagnostic = str(checks["corpus.fixture.request-binding-attenuate"]["actual"])
                                        self.assertIn("admission_receipt", diagnostic)
                                    self.assertIn(errno.errorcode[code], diagnostic)
                                    self.assertEqual(verify()[0], 0)
            finally:
                self.root = original_root

    def test_unnamed_submission_failure_keeps_its_role_when_replayed(self):
        for mode in ("fixtures", "generated"):
            path, _, source, verify = self.saved_purchase_cli(mode)
            targets = [("binding-manifest.json", "request_binding_artifacts"),
                       ("original.json", "request_binding_artifacts member original.json"),
                       ("effective.json", "request_binding_artifacts member effective.json")]
            if mode == "generated":
                targets.append(("admission-receipt.json", "admission_receipt"))
            for filename, role in targets:
                for command in ("compare", "verify-bundle"):
                    with self.subTest(mode=mode, file=filename, command=command):
                        target = source.parent / "attenuate" / filename
                        with fail_acquisition(target, errno.EIO, unnamed=True) as opened:
                            if command == "compare":
                                report = runner.compare_sut_results(path.parents[1], source)
                            else:
                                rc, report = verify(direct=True)
                        self.assertEqual(len(opened), 1)
                        if command == "compare":
                            self.assertEqual(report["summary"], {"total": 0, "passed": 0, "failed": 0, "skipped": 0})
                            self.assertEqual(report["cases"], [])
                            self.assertIn(filename, str(report["fatal_errors"]))
                            self.assertIn("[Errno 5]", str(report["fatal_errors"]))
                        else:
                            self.assertEqual(rc, 1)
                            self.assert_other_purchases_pass(report)
                            check, _ = self.purchase_checks(report)
                            self.assertFalse(check["pass"])
                            actual = check["actual"]
                            self.assertIsNone(actual["assessment"])
                            self.assertEqual(actual["failures"], [role + ": EIO"])
                            self.assertNotIn(str(self.root), str(actual["failures"]))
                            self.assertNotIn(str(self.root.resolve()), str(actual["failures"]))
                            self.assertNotIn(os.strerror(errno.EIO), str(actual["failures"]))
                        self.assertEqual(verify()[0], 0)

    def test_invalid_selected_paths_keep_diagnostics_and_protect_the_prior_verification(self):
        path, _, _, verify = self.saved_purchase_cli("generated", ("admission_request", "custom_policy"))
        dest = self.root / "saved.json"
        self.assertEqual(verify(dest)[0], 0)
        saved = dest.read_bytes()
        original = path.read_bytes()
        for name, value in (("custom_policy", ""), ("custom_policy", "a\0b"), ("request_binding_manifest", "a\0b")):
            with self.subTest(name=name, value=value):
                case = json.loads(original)
                case["artifacts"][name] = value
                write(path, case)
                self.assertEqual(verify(dest)[0], 1)
                self.assertEqual(dest.read_bytes(), saved)
                rc, report = verify()
                self.assertEqual(rc, 1)
                self.assert_other_purchases_pass(report)
                if name == "custom_policy":
                    check, checks = self.purchase_checks(report)
                    self.assertIn(name, str(checks["corpus.sut_inputs[0]"]))
                    self.assertFalse(check["pass"])
                    self.assertIn(name, str(check["actual"]))
                    self.assertEqual(runner.run_corpus(path.parents[1])["summary"]["total"], 0)
        path.write_bytes(original)
        self.assertEqual(verify(dest)[0], 0)

    def test_unreadable_manifest_input_blocks_only_dependent_purchases(self):
        for mode in ("run", "fixtures", "generated"):
            _, fixture, _, verify = self.saved_purchase_cli(mode)
            for name in ("admission-request.json", "admission-receipt.json", "post-execution.json"):
                target = (fixture / name).resolve()
                selected = name == "admission-request.json" or (mode != "generated" and name == "admission-receipt.json")
                original = Path.open
                attempts = 0


                with self.subTest(mode=mode, name=name):
                    with fail_acquisition(target):
                        rc, report = verify(direct=True)
                    self.assertEqual(rc, 1)
                    self.assert_other_purchases_pass(report)
                    check, checks = self.purchase_checks(report)
                    self.assertTrue(any(key.startswith("corpus.manifest[") for key in checks))
                    self.assertEqual(check["pass"], not selected)
                    self.assertEqual("corpus.fixture.request-binding-attenuate.read" in checks, selected)
                    self.assertEqual(verify()[0], 0)

    def test_changed_purchase_roles_survive_unparseable_current_bytes(self):
        for mode, inputs in (("generated", ("admission_request",)), ("fixtures", ()), ("run", ())):
            _, fixture, _, verify = self.saved_purchase_cli(mode, inputs)
            roles = [("admission-request.json", "admission_request")]
            if mode != "generated":
                roles.append(("admission-receipt.json", "admission_receipt"))
            if mode == "run":
                roles.extend((("binding-manifest.json", "request_binding_manifest"),
                              ("original.json", "request_binding_manifest")))
            for filename, role in roles:
                target = fixture / filename
                raw = target.read_bytes()
                for damage in (b"{}", b"{", raw + b" "):
                    with self.subTest(mode=mode, filename=filename, damage=damage[:12]):
                        try:
                            target.write_bytes(damage)
                            rc, report = verify()
                            self.assertEqual(rc, 1)
                            self.assert_other_purchases_pass(report)
                            check, _ = self.purchase_checks(report)
                            # The report has no structured change-role field. Check
                            # the role and saved-manifest explanation, not its full wording.
                            details = check.get("details") or ""
                            self.assertIn("saved manifest", details)
                            self.assertIn(role, details)
                        finally:
                            target.write_bytes(raw)
                self.assertEqual(verify()[0], 0)

    def test_witness_read_error_without_filename_stays_with_the_selected_order(self):
        support = runner.request_binding_support()
        witnesses = support.fixture_witnesses
        original = os.fstat
        for mode in ("fixtures", "generated"):
            _, fixture, _, verify = self.saved_purchase_cli(mode)
            for filename in ("admission-request.json", "original.json"):
                target_path = fixture / filename
                target = target_path.stat()
                failed = False



                with self.subTest(mode=mode, filename=filename):
                    with fail_acquisition(target_path, unnamed=True) as attempts:
                        rc, report = verify(direct=True)
                    self.assertEqual(len(attempts), 1)
                    self.assertEqual(rc, 1)
                    self.assert_other_purchases_pass(report)
                    check, checks = self.purchase_checks(report)
                    # Both modes select the request. The submitted order
                    # has its own original.json, independent of the fixture.
                    needed = filename == "admission-request.json"
                    self.assertEqual(check["pass"], not needed)
                    self.assertEqual(check["actual"]["assessment"] is None, needed)
                    self.assertEqual("corpus.fixture.request-binding-attenuate.read" in checks, needed)
                    self.assertEqual(verify()[0], 0)

    def test_linkage_purchase_retains_a_failure_under_an_alternate_receipt_name(self):
        corpus, path, fixture = self.copied_purchase()
        case = read(path)
        case["category"] = "linkage"
        case["expected"].update(post_execution_outcome="success", reason_codes=[
            "ADMISSION_RECEIPT_LINKED", "EFFECTIVE_REQUEST_HASH_MATCH", "NO_POLICY_VIOLATIONS",
        ])
        alias = fixture / ".." / fixture.name / "admission-receipt.json"
        case["artifacts"]["receipt_alias"] = str(alias)
        check = next(item for item in case["linkage_checks"] if item["kind"] == "admission_digest")
        check["artifact"] = "receipt_alias"
        write(path, case)
        self.comparison_digest(corpus)
        report = runner.run_corpus(corpus)
        self.assertEqual(report["summary"]["passed"], 4)
        pair = self.write_bundle(report, corpus)
        original = Path.open
        attempts = 0


        with fail_acquisition(alias, errno.EACCES) as acquired:
            bundle = runner.verify_report_bundle(corpus, *pair, None)
        self.assertEqual(len(acquired), 1)
        self.assert_other_purchases_pass(bundle)
        result, checks = self.purchase_checks(bundle)
        self.assertFalse(result["pass"])
        self.assertIsNone(result["actual"]["assessment"])
        self.assertIn("corpus.linkage.request-binding-attenuate.read", checks)
        self.assertEqual(runner.verify_report_bundle(corpus, *pair, None)["status"], "pass")

    def test_damage_to_a_title_does_not_drop_a_required_member_read_failure(self):
        path, fixture, _, verify = self.saved_purchase_cli("run")
        original = path.read_bytes()
        target = (fixture / "original.json").resolve()
        digest = runner.sha256_file

        def unavailable(file):
            if file == target:
                raise OSError(errno.EIO, os.strerror(errno.EIO), str(file))
            return digest(file)

        try:
            write(path, dict(read(path), title=""))
            with mock.patch.object(runner, "sha256_file", unavailable):
                rc, report = verify(direct=True)
            self.assertEqual(rc, 1)
            self.assert_other_purchases_pass(report)
            result, checks = self.purchase_checks(report)
            self.assertFalse(result["pass"])
            self.assertIsNone(result["actual"]["assessment"])
            self.assertIn("original.json", str(checks["corpus.fixture.request-binding-attenuate.read"]))
        finally:
            path.write_bytes(original)
        self.assertEqual(verify()[0], 0)

    def test_earlier_submission_digest_failure_precedes_a_later_missing_member(self):
        for mode, damaged, reason in (("generated", "receipt", "RECEIPT_DIGEST_MISMATCH"),
                                      ("generated", "member", "ARTIFACT_DIGEST_MISMATCH"),
                                      ("fixtures", "member", "ARTIFACT_DIGEST_MISMATCH")):
            path, _, source, _ = self.saved_purchase_cli(mode)
            corpus = path.parents[1]
            if damaged == "receipt":
                sut = read(source)
                row = next(r for r in sut["results"] if r["case_id"] == "request-binding-attenuate")
                row["generated_artifacts"]["admission_receipt"]["digest"]["value"] = "0" * 64
                write(source, sut)
            else:
                original = source.parent / "attenuate/original.json"
                original.write_bytes(original.read_bytes() + b" ")
            single = runner.compare_sut_results(corpus, source)
            saved = self.target(single)["request_binding"]
            self.assertEqual(saved["failures"], [reason])
            pair = self.write_bundle(single, corpus)
            # The missing member follows original.json in the submitted manifest.
            (source.parent / "attenuate/admission-request.json").unlink()
            compound = runner.compare_sut_results(corpus, source)
            bundle = runner.verify_report_bundle(corpus, *pair, source)
            self.assert_other_purchases_pass(bundle)
            with self.subTest(mode=mode, damaged=damaged, command="compare"):
                self.assertEqual(compound["summary"]["passed"], 3)
                self.assertEqual(compound["summary"]["failed"], 1)
                self.assertEqual(self.target(compound)["request_binding"], saved)
            with self.subTest(mode=mode, damaged=damaged, command="verify-bundle"):
                check, _ = self.purchase_checks(bundle)
                self.assertFalse(check["pass"])
                self.assertEqual(check["actual"], saved)
                self.assertIn("reproduced", check["details"])

    def test_invalid_fixture_receipt_preserves_its_saved_failure_assessment(self):
        corpus, _, fixture = self.copied_purchase()
        self.comparison_digest(corpus)
        receipt = fixture / "admission-receipt.json"
        original = receipt.read_bytes()
        for content, reason in ((b"{", "INVALID_JSON"), (b"[]", "SCHEMA_INVALID"),
                                (b"{}", "BINDING_NOT_DECLARED")):
            with self.subTest(content=content):
                try:
                    receipt.write_bytes(content)
                    report = runner.run_corpus(corpus)
                    self.assertEqual(report["summary"]["passed"], 3)
                    self.assertEqual(report["summary"]["failed"], 1)
                    saved = self.target(report)["request_binding"]
                    self.assertEqual(saved["failures"], [reason])
                    self.assertFalse(saved["assessment"]["binding_requirement_met"])
                    pair = self.write_bundle(report, corpus)
                    before = [p.read_bytes() for p in pair]
                    bundle = runner.verify_report_bundle(corpus, *pair, None)
                    self.assertEqual([p.read_bytes() for p in pair], before)
                    self.assert_other_purchases_pass(bundle)
                    check, _ = self.purchase_checks(bundle)
                    self.assertFalse(check["pass"])
                    self.assertEqual(check["actual"], saved)
                    self.assertIn("reproduced", check["details"])
                finally:
                    receipt.write_bytes(original)
        self.assertEqual(runner.run_corpus(corpus)["summary"]["passed"], 4)

    def test_unused_fixture_link_rejection_does_not_block_an_ordinary_required_input(self):
        for mode in ("fixtures", "generated"):
            with self.subTest(mode=mode):
                path, fixture, source, verify = self.saved_purchase_cli(mode, ("admission_request", "original_order"))
                corpus = path.parents[1]
                original = fixture / "original.json"
                replacement = original.rename(source.parent.parent / "ordinary-original.json")
                original.symlink_to(replacement)
                try:
                    # Only the fixture manifest's strict read rejects the link.
                    # The submitted manifest has its own independent original.
                    self.assertEqual(original.read_bytes(), replacement.read_bytes())
                    stopped = runner.compare_sut_results(corpus, source)
                    self.assertEqual(stopped["summary"]["total"], 0)
                    self.assertTrue(stopped["fatal_errors"])
                    _, bundle = verify()
                    self.assertEqual(bundle["status"], "fail")
                    self.assert_other_purchases_pass(bundle)
                    check, _ = self.purchase_checks(bundle)
                    self.assertTrue(check["pass"], check)
                finally:
                    original.unlink()
                    replacement.rename(original)
                self.assertEqual(verify()[0], 0)

    def test_missing_original_file_fails(self):
        (self.directory / "original.json").unlink()
        self.assert_binding_failure("request_binding_artifacts member original.json: file not found")

    def test_manifest_paths_duplicates_and_shapes(self):
        path = self.directory / "binding-manifest.json"
        initial = read(path)
        for bad_path in ("../original.json", "/tmp/original.json", "https://example.com/a.json", "a.json\n"):
            manifest = copy.deepcopy(initial); manifest["artifacts"][0]["path"] = bad_path
            write(path, manifest); self.update_ref("manifest", path.name)
            self.assert_binding_failure("UNSAFE_ARTIFACT_PATH")
        manifest = copy.deepcopy(initial); manifest["artifacts"].append(manifest["artifacts"][0])
        write(path, manifest); self.update_ref("manifest", path.name)
        self.assert_binding_failure("DUPLICATE_ARTIFACT_URI")
        path.write_bytes(b'{"contract":"x","contract":"x","artifacts":[]}')
        self.update_ref("manifest", path.name)
        self.assert_binding_failure("DUPLICATE_JSON_KEY")

    def test_symlink_and_fifo_are_not_read(self):
        import os
        path = self.directory / "original.json"
        raw = path.read_bytes(); path.unlink()
        target = self.root / "elsewhere.json"; target.write_bytes(raw)
        path.symlink_to(target)
        with self.assertRaises(OSError): adapter.load_manifest(self.directory / "binding-manifest.json")
        path.unlink(); os.mkfifo(path)
        with self.assertRaisesRegex(ValueError, "NOT_A_REGULAR_FILE"):
            adapter.load_manifest(self.directory / "binding-manifest.json")

    def test_final_link_error_requires_eloop_and_an_observed_final_link(self):
        target = self.directory / "original.json"
        alias = self.root / "link.json"
        alias.symlink_to(target)
        with self.assertRaises(adapter.FinalSymlinkError) as caught:
            adapter.read_raw(alias)
        self.assertEqual(caught.exception.errno, errno.ELOOP)
        self.assertIn("provide a regular file", str(caught.exception))
        directory_alias = self.root / "directory-link"
        directory_alias.symlink_to(self.directory, target_is_directory=True)
        self.assertEqual(adapter.read_raw(directory_alias / target.name), target.read_bytes())
        first, second = self.root / "loop-first", self.root / "loop-second"
        first.symlink_to(second)
        second.symlink_to(first)
        with self.assertRaises(OSError) as caught:
            adapter.read_raw(first / target.name)
        self.assertEqual(caught.exception.errno, errno.ELOOP)
        self.assertNotIsInstance(caught.exception, adapter.FinalSymlinkError)
        for path, code in ((target, errno.ELOOP), (alias, errno.EIO), (alias, errno.EACCES)):
            error = OSError(code, os.strerror(code), str(path))
            with self.subTest(path=path.name, code=code), mock.patch.object(os, "open", side_effect=error):
                with self.assertRaises(OSError) as caught:
                    adapter.read_raw(path)
                self.assertIs(caught.exception, error)
        error = OSError(errno.ELOOP, os.strerror(errno.ELOOP), str(alias))
        with mock.patch.object(os, "open", side_effect=error), \
                mock.patch.object(Path, "lstat", side_effect=PermissionError(errno.EACCES, "denied")):
            with self.assertRaises(OSError) as caught:
                adapter.read_raw(alias)
            self.assertIs(caught.exception, error)

    def test_oversize_manifest_and_artifact(self):
        for filename in ("binding-manifest.json", "original.json"):
            path = self.directory / filename; old = path.read_bytes()
            path.write_bytes(b" " * (b.MAX_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "ARTIFACT_TOO_LARGE"):
                adapter.load_manifest(self.directory / "binding-manifest.json")
            path.write_bytes(old)

    def test_another_admission_is_not_the_receiver_pin(self):
        path = self.directory / "admission-request.json"
        request = read(path); request["principal"] = "did:example:another"; write(path, request)
        ref = b.reference(path.read_bytes())
        manifest_path = self.directory / "binding-manifest.json"
        manifest = read(manifest_path)
        entry = next(e for e in manifest["artifacts"] if e["path"] == path.name)
        entry.update(ref); write(manifest_path, manifest); self.update_ref("manifest", manifest_path.name)
        def mutate(r):
            r["request_binding"]["admission_request_ref"] = ref
            r["subject"]["principal"] = request["principal"]
        self.update_receipt(mutate)
        self.assert_binding_failure("ADMISSION_REFERENCE_MISMATCH")

    def test_reformatted_preimage_preserves_canonical_hash(self):
        path = self.directory / "original.json"
        original = read(path); path.write_text(json.dumps(original, indent=2) + "\n")
        ref = b.reference(path.read_bytes())
        manifest_path = self.directory / "binding-manifest.json"
        manifest = read(manifest_path)
        next(e for e in manifest["artifacts"] if e["path"] == path.name).update(ref)
        write(manifest_path, manifest); self.update_ref("manifest", manifest_path.name)
        self.update_receipt(lambda r: r["request_binding"].update(original_ref=ref))
        report = runner.compare_sut_results(CORPUS, self.sut_path)
        self.assertTrue(self.target(report)["pass"], self.target(report)["failures"])

    def test_bundle_rejects_forged_pass_even_with_all_report_digests_renewed(self):
        good = runner.compare_sut_results(CORPUS, self.sut_path)
        self.update_receipt(lambda r: r["attenuation"]["changes"][0].update({"from": "119.00"}))
        bad = self.assert_binding_failure("ATTENUATION_FROM_MISMATCH")
        forged = copy.deepcopy(good)
        # Retain the successful claims, but renew the SUT digest and linked
        # implementation report. Only re-reading semantics can reject this.
        forged["sut_results"] = bad["sut_results"]
        paths = self.write_bundle(forged)
        report = runner.verify_report_bundle(CORPUS, *paths, self.sut_path)
        self.assertEqual(report["status"], "fail")
        failed = [c["name"] for c in report["checks"] if not c["pass"]]
        self.assertIn("request_binding.request-binding-attenuate.recomputed", failed)

    def test_bundle_rejects_removed_assessment_with_renewed_report_digest(self):
        report = runner.compare_sut_results(CORPUS, self.sut_path)
        del self.target(report)["request_binding"]
        paths = self.write_bundle(report)
        result = runner.verify_report_bundle(CORPUS, *paths, self.sut_path)
        self.assertIn("request_binding.coverage", [c["name"] for c in result["checks"] if not c["pass"]])

    def test_run_checks_case_requirement_on_raw_receipt(self):
        corpus = self.root / "corpus"; shutil.copytree(CORPUS, corpus)
        for path in (corpus / "cases").glob("*.json"):
            case = read(path)
            for key, source in case["artifacts"].items():
                case["artifacts"][key] = str(corpus / Path(source).relative_to("conformance/request-binding-v1"))
            write(path, case)
        path = corpus / "fixtures/attenuate/admission-receipt.json"
        receipt = read(path); del receipt["request_binding"]; write(path, receipt)
        # Keep the pair consistent so the failure is the missing declaration.
        post_path = path.with_name("post-execution.json")
        post = read(post_path)
        post["admission"]["digest"] = runner.digest_descriptor(receipt)
        write(post_path, post)
        write(corpus / "corpus.json", runner.make_corpus_index(corpus))
        report = runner.run_corpus(corpus)
        self.assertFalse(self.target(report)["pass"])
        self.assertIn("BINDING_NOT_DECLARED", self.target(report)["request_binding"]["failures"])

    def comparison_digest(self, corpus, invalid_reason=None, *, manifest_failure=False):
        if invalid_reason is None:
            index = runner.make_corpus_index(corpus)
            write(corpus / "corpus.json", index)
            return index["digest"]
        with self.assertRaisesRegex(RuntimeError, invalid_reason):
            runner.make_corpus_index(corpus)
        # Address the exact files even when index creation was refused,
        # so compare must independently identify the fixture problem.
        _, digest, failures = runner.corpus_manifest(corpus)
        if manifest_failure:
            self.assertTrue(any(invalid_reason in failure for failure in failures), failures)
        else:
            self.assertEqual(failures, [])
        return digest

    def test_purchase_comparison_checks_only_the_fixture_inputs_used_by_the_mode(self):
        corpus = self.root / "custom"
        (corpus / "cases").mkdir(parents=True)
        shutil.copyfile(CORPUS / "conformance-case.schema.json", corpus / "conformance-case.schema.json")
        fixture = self.root / "fixture"
        shutil.copytree(CORPUS / "fixtures/attenuate", fixture)
        case = read(CORPUS / "cases/attenuate.json")
        case["artifacts"] = {key: str(fixture / Path(value).name) for key, value in case["artifacts"].items()}
        receipt_path = fixture / "admission-receipt.json"
        post_path = fixture / "post-execution.json"
        original = read(receipt_path)
        request = fixture / "admission-request.json"
        alias = fixture / "selected.json"
        alias.symlink_to(request.name)
        for issue in ("none", "missing", "wrong-request", "selected-link", "unused-manifest"):
            receipt = copy.deepcopy(original)
            case["artifacts"]["admission_request"] = str(alias if issue == "selected-link" else request)
            if issue == "missing":
                del receipt["request_binding"]
            elif issue == "wrong-request":
                receipt["request_binding"]["admission_request_ref"] = receipt["request_binding"]["original_ref"]
            elif issue == "unused-manifest":
                with (fixture / "original.json").open("ab") as stream:
                    stream.write(b" ")
            write(receipt_path, receipt)
            post = read(post_path)
            post["admission"]["digest"] = runner.digest_descriptor(receipt)
            write(post_path, post)
            write(corpus / "cases/attenuate.json", case)
            digest = self.comparison_digest(
                corpus, "case artifact uses a symbolic link" if issue == "selected-link" else None,
                manifest_failure=issue == "selected-link")
            for mode in ("fixtures", "generated", "override"):
                sut = read(EXAMPLES / ("sut-results-fixtures.json" if mode == "fixtures"
                                       else "sut-results-generated.json"))
                row = next(r for r in sut["results"] if r["case_id"] == case["case_id"])
                sut["results"] = [row]
                if mode == "override":
                    sut["artifact_mode"] = runner.SUT_ARTIFACT_MODE_CORPUS
                    row["artifact_mode"] = runner.SUT_ARTIFACT_MODE_GENERATED
                for key, path in (("admission_receipt", receipt_path), ("post_execution_receipt", post_path)):
                    row["artifacts"][key].update(uri=str(path), digest=b.digest(path.read_bytes()))
                sut["corpus"]["digest"] = digest
                write(self.sut_path, sut)
                with self.subTest(issue=issue, mode=mode):
                    report = runner.compare_sut_results(corpus, self.sut_path)
                    stop = issue == "selected-link" or (mode == "fixtures" and issue in ("missing", "wrong-request"))
                    if stop:
                        self.assertNotIn("sut_results", report)
                        self.assertEqual(report["summary"]["total"], 0)
                        self.assertIn("corpus.fixture.request-binding-attenuate", str(report["fatal_errors"]))
                        self.assertNotIn("sut_results", str(report["fatal_errors"]))
                    else:
                        self.assertEqual(report["summary"]["passed"], 1, report)
                        paths = self.write_bundle(report, corpus)
                        bundle = runner.verify_report_bundle(corpus, *paths, self.sut_path)
                        self.assertEqual(bundle["status"], "pass", bundle)

    def test_impossible_purchase_comparison_is_not_charged_to_either_issuer(self):
        corpus = self.root / "custom"
        (corpus / "cases").mkdir(parents=True)
        shutil.copyfile(CORPUS / "conformance-case.schema.json", corpus / "conformance-case.schema.json")
        fixture = self.root / "fixture"
        shutil.copytree(CORPUS / "fixtures/attenuate", fixture)
        case = read(CORPUS / "cases/attenuate.json")
        case["artifacts"] = {k: str(fixture / Path(v).name) for k, v in case["artifacts"].items()}
        write(corpus / "cases/attenuate.json", case)
        original = CORPUS / "fixtures/attenuate"
        for issue, cause in (("subject", "RECEIPT_SUBJECT_MISMATCH"), ("evidence", "RECEIPT_EVIDENCE_MISMATCH"),
                             ("time", "RECEIPT_WINDOW_EXCEEDS_REQUEST"), ("window", "INVALID_REQUEST_WINDOW"),
                             ("extra", "SCHEMA_INVALID"), ("action", "ACTION_BINDING_MISMATCH"),
                             ("amount", "ATTENUATION_FROM_MISMATCH"),
                             ("missing-ref", "EFFECTIVE_REFERENCE_NOT_SUPPLIED")):
            receipt = read(original / "admission-receipt.json")
            request = read(original / "admission-request.json")
            if issue == "subject":
                receipt["subject"]["principal"] += "-other"
            elif issue == "evidence":
                receipt["evidence"][0]["uri"] += "-other"
            elif issue == "time":
                receipt["issued_at"] = "2026-11-11T00:00:00Z"
            elif issue == "window":
                request["expires_at"] = "2026-11-11T00:00:00Z"
            elif issue == "extra":
                request["extra"] = True
            elif issue == "action":
                receipt["request"]["action_binding"]["digest"]["value"] = "0" * 64
            elif issue == "amount":
                receipt["attenuation"]["changes"][0]["from"] = "121.00"
            else:
                del receipt["request_binding"]["effective_ref"]
            write(fixture / "admission-request.json", request)
            receipt["request_binding"]["admission_request_ref"] = b.reference(b.encode(request))
            write(fixture / "admission-receipt.json", receipt)
            post = read(original / "post-execution.json")
            post["admission"]["digest"] = runner.digest_descriptor(receipt)
            write(fixture / "post-execution.json", post)
            # The unused witness cannot establish the original operation.
            # It also cannot hide a contradiction visible without that operation.
            manifest = read(original / "binding-manifest.json")
            manifest["artifacts"] = [e for e in manifest["artifacts"] if e["path"] != "original.json"]
            write(fixture / "binding-manifest.json", manifest)
            digest = self.comparison_digest(corpus, None if issue == "missing-ref" else cause)
            for mode in ("fixtures", "generated"):
                with self.subTest(mode=mode, issue=issue):
                    sut = read(EXAMPLES / f"sut-results-{mode}.json")
                    row = next(r for r in sut["results"] if r["case_id"] == case["case_id"])
                    sut["results"] = [row]
                    sut["corpus"]["digest"] = digest
                    for role in ("admission_receipt", "post_execution_receipt"):
                        path = Path(case["artifacts"][role])
                        row["artifacts"][role].update(uri=str(path), digest=b.digest(path.read_bytes()))
                    write(self.sut_path, sut)
                    result = runner.compare_sut_results(corpus, self.sut_path)
                    if issue == "missing-ref" and mode == "generated":
                        self.assertEqual(result["summary"]["passed"], 1, result)
                    else:
                        self.assertEqual(result["summary"]["total"], 0)
                        self.assertNotIn("sut_results", result)
                        self.assertIn(cause, str(result["fatal_errors"]))

    def test_purchase_comparison_assigns_only_provable_contradictions(self):
        corpus = self.root / "custom"
        (corpus / "cases").mkdir(parents=True)
        shutil.copyfile(CORPUS / "conformance-case.schema.json", corpus / "conformance-case.schema.json")
        fixture = self.root / "fixture"
        source = CORPUS / "fixtures/attenuate"
        shutil.copytree(source, fixture)
        case = read(CORPUS / "cases/attenuate.json")
        case["artifacts"] = {key: str(fixture / Path(path).name) for key, path in case["artifacts"].items()}
        write(corpus / "cases/attenuate.json", case)
        # The same contradictions must be found with either order of the list,
        # or with just the submitted bytes that the request independently pins.
        for issue, stop_modes in (
            ("contradiction", {"fixtures", "generated"}), ("stale-first", {"fixtures", "generated"}),
            ("submitted-only", {"fixtures", "generated"}), ("no-original", set()),
            ("same-ref", {"fixtures"}), ("wrapper", {"fixtures"}), ("fraction", {"fixtures", "generated"}),
            ("integral", {"fixtures"}), ("issuer", {"fixtures"}), ("no-witness", set()),
            ("missing-row", set()), ("duplicate-row", set()), ("invalid-mode", set()),
        ):
            receipt = read(source / "admission-receipt.json")
            manifest = read(source / "binding-manifest.json")
            refs = receipt["request_binding"]
            if issue in ("contradiction", "stale-first", "submitted-only", "no-witness"):
                receipt["attenuation"]["effective_request_hash"] = "sha-256:" + "b" * 64
                receipt["request"]["action_binding"]["digest"]["value"] = "b" * 64
            if issue == "stale-first":
                manifest["artifacts"].sort(key=lambda entry: entry["path"] == "original.json")
                manifest["artifacts"][0].update(b.reference(b"stale"))
            elif issue == "same-ref":
                refs["effective_ref"] = refs["original_ref"]
            elif issue == "wrapper":
                refs["original_ref"] = refs["admission_request_ref"]
            elif issue in ("fraction", "integral"):
                receipt["evidence"][0]["x"] = 1.5 if issue == "fraction" else 1.0
            elif issue == "issuer":
                receipt["verifier"]["x"] = 1.5
            elif issue in ("missing-row", "duplicate-row", "invalid-mode"):
                del refs["effective_ref"]
            if issue not in ("contradiction", "stale-first"):
                manifest["artifacts"] = [e for e in manifest["artifacts"] if e["path"] != "original.json"]
            write(fixture / "binding-manifest.json", manifest)
            (fixture / "admission-receipt.json").write_text(json.dumps(receipt))
            post = read(source / "post-execution.json")
            post["admission"]["digest"] = runner.digest_descriptor(receipt)
            post["execution"]["effective_request_hash"] = receipt["attenuation"]["effective_request_hash"]
            write(fixture / "post-execution.json", post)
            shared = issue in ("contradiction", "stale-first", "fraction")
            digest = self.comparison_digest(corpus, "request_binding:" if shared else None)
            for mode in ("fixtures", "generated"):
                with self.subTest(issue=issue, mode=mode):
                    sut = read(EXAMPLES / f"sut-results-{mode}.json")
                    row = next(r for r in sut["results"] if r["case_id"] == case["case_id"])
                    sut["results"] = [row]
                    sut["corpus"]["digest"] = digest
                    for role in ("admission_receipt", "post_execution_receipt"):
                        path = Path(case["artifacts"][role])
                        row["artifacts"][role].update(uri=str(path), digest=b.digest(path.read_bytes()))
                    if issue == "no-witness":
                        row["request_binding_artifacts"]["digest"]["value"] = "0" * 64
                    elif issue == "missing-row":
                        sut["results"] = []
                    elif issue == "duplicate-row":
                        sut["results"].append(dict(row, artifact_mode=runner.SUT_ARTIFACT_MODE_CORPUS))
                    elif issue == "invalid-mode":
                        row["artifact_mode"] = "invalid"
                    generated = read(EXAMPLES / "attenuate/admission-receipt.json")
                    if issue == "integral":
                        generated["evidence"][0]["x"] = 1
                    write(self.directory / "admission-receipt.json", generated)
                    generated_post = read(EXAMPLES / "attenuate/post-execution.json")
                    generated_post["admission"]["digest"] = runner.digest_descriptor(generated)
                    write(self.directory / "post-execution.json", generated_post)
                    for ref in row.get("generated_artifacts", {}).values():
                        ref["digest"] = b.digest((self.submitted / ref["local_path"]).read_bytes())
                    write(self.sut_path, sut)
                    result = runner.compare_sut_results(corpus, self.sut_path)
                    if mode in stop_modes:
                        self.assertNotIn("sut_results", result)
                        self.assertEqual(result["summary"]["total"], 0)
                        self.assertIn("corpus.fixture.request-binding-attenuate", str(result["fatal_errors"]))
                    elif issue == "duplicate-row":
                        self.assertNotIn("sut_results", result)
                        self.assertEqual(result["cases"], [])
                        self.assertIn("duplicate case_id", str(result["fatal_errors"]))
                        self.assertNotIn("corpus.fixture", str(result["fatal_errors"]))
                    else:
                        self.assertEqual(result["summary"]["total"], 1, result.get("fatal_errors"))
                        if issue in ("no-witness", "missing-row", "invalid-mode"):
                            self.assertTrue(result["summary"]["failed"] or result["fatal_errors"])
                        else:
                            self.assertEqual(result["summary"]["passed"], 1, result["cases"][0]["failures"])

    def test_an_unrelated_error_cannot_erase_a_pinned_submission_witness(self):
        corpus = self.root / "purchase"
        shutil.copytree(CORPUS, corpus)
        for path in (corpus / "cases").glob("*.json"):
            if path.stem != "attenuate":
                path.unlink()
        fixture = corpus / "fixtures/attenuate"
        case = read(CORPUS / "cases/attenuate.json")
        case["artifacts"] = {k: str(fixture / Path(v).name) for k, v in case["artifacts"].items()}
        write(corpus / "cases/attenuate.json", case)
        manifest = read(fixture / "binding-manifest.json")
        manifest["artifacts"] = [e for e in manifest["artifacts"] if e["path"] != "original.json"]
        write(fixture / "binding-manifest.json", manifest)
        receipt = read(fixture / "admission-receipt.json")
        receipt["attenuation"]["effective_request_hash"] = "sha-256:" + "b" * 64
        receipt["request"]["action_binding"]["digest"]["value"] = "b" * 64
        write(fixture / "admission-receipt.json", receipt)
        post = read(fixture / "post-execution.json")
        post["admission"]["digest"] = runner.digest_descriptor(receipt)
        post["execution"]["effective_request_hash"] = receipt["attenuation"]["effective_request_hash"]
        write(fixture / "post-execution.json", post)
        index = runner.make_corpus_index(corpus)
        write(corpus / "corpus.json", index)
        member = self.directory / "binding-manifest.json"
        for issue in ("bad-first", "bad-last", "duplicate", "mode", "default"):
            with self.subTest(issue=issue):
                sut = read(EXAMPLES / "sut-results-generated.json")
                row = next(r for r in sut["results"] if r["case_id"] == case["case_id"])
                sut["results"] = [row]
                sut["corpus"]["digest"] = index["digest"]
                members = read(EXAMPLES / "attenuate/binding-manifest.json")
                if issue.startswith("bad-"):
                    members["artifacts"].insert(0 if issue == "bad-first" else 3, {"path": "../other.json"})
                elif issue == "duplicate":
                    sut["results"].append({"case_id": row["case_id"]})
                elif issue == "mode":
                    row["artifact_mode"] = "unknown"
                else:
                    sut["artifact_mode"] = "unknown"
                write(member, members)
                row["request_binding_artifacts"]["digest"] = b.digest(member.read_bytes())
                write(self.sut_path, sut)
                result = runner.compare_sut_results(corpus, self.sut_path)
                self.assertEqual(result["summary"]["total"], 0)
                self.assertIn("EFFECTIVE_HASH_MISMATCH", str(result["fatal_errors"]))

    def test_unknown_required_contract_cannot_be_skipped(self):
        case = read(CORPUS / "cases/attenuate.json")
        case["request_binding"]["required_contract"] = "unknown"
        report = runner.evaluate_request_binding(case)
        self.assertIsNone(report["assessment"]["pass"])
        self.assertIn("UNSUPPORTED_BINDING_PROFILE", report["failures"])

    def compare_purchase_post(self, corpus, digest, case, fixture, mode, submitted_post):
        sut = read(EXAMPLES / f"sut-results-{mode}.json")
        row = next(r for r in sut["results"] if r["case_id"] == case["case_id"])
        if case["category"] == "linkage":
            row.update(outcome=case["expected"]["post_execution_outcome"],
                       reason_codes=case["expected"]["reason_codes"])
        sut["results"] = [row]
        sut["corpus"]["digest"] = digest
        row["artifacts"]["post_execution_receipt"].update(
            uri=str(fixture), digest=b.digest(fixture.read_bytes()))
        if mode == "generated":
            submitted = self.directory / "post-execution.json"
            write(submitted, submitted_post)
            row["generated_artifacts"]["post_execution_receipt"]["digest"] = b.digest(submitted.read_bytes())
        write(self.sut_path, sut)
        return runner.compare_sut_results(corpus, self.sut_path)

    def test_omitted_order_check_cannot_make_a_wrong_post_the_grading_basis(self):
        corpus = self.root / "purchase"
        path = corpus / "cases/attenuate.json"
        path.parent.mkdir(parents=True)
        shutil.copyfile(CORPUS / "conformance-case.schema.json", corpus / "conformance-case.schema.json")
        case = read(CORPUS / "cases/attenuate.json")
        fixture = self.root / "post.json"
        case["artifacts"]["post_execution_receipt"] = str(fixture)
        checks = case.pop("linkage_checks")
        name = "effective_request_hash"
        selected = next(item for item in checks if item["kind"] == name)
        good = read(CORPUS / "fixtures/attenuate/post-execution.json")
        wrong = copy.deepcopy(good)
        wrong["execution"][name] = read(self.directory / "admission-receipt.json")["request"]["input_hash"]
        self.assertNotEqual(wrong["execution"][name], good["execution"][name])
        for scenario in ("omitted", "no-checks", "good", "no-checks-good", "submitter",
                         "explicit-negative", "path-negative"):
            with self.subTest(scenario=scenario), redirect_stderr(StringIO()) as warnings:
                case["linkage_checks"] = [item for item in checks if item["kind"] != name]
                if scenario in ("no-checks", "no-checks-good"):
                    del case["linkage_checks"]
                if scenario.endswith("-negative"):
                    negative = dict(selected, expect_match=False)
                    if scenario == "path-negative":
                        negative.update(kind="path_match", reason_code="POST_EXEC_LINKAGE_MISMATCH")
                    case["linkage_checks"].append(negative)
                write(path, case)
                matches = scenario in ("good", "no-checks-good", "submitter")
                write(fixture, good if matches else wrong)
                invalid = scenario in ("omitted", "no-checks")
                digest = self.comparison_digest(corpus, name if invalid else None)
                self.assertEqual(warnings.getvalue().count(f"omitted {name}"), int(matches))
                run = runner.run_corpus(corpus)
                self.assertEqual(run["summary"]["failed"], int(invalid))
                self.assertEqual(run["cases"][0]["actual_reason_codes"], case["expected"]["reason_codes"])
                for mode in ("fixtures", "generated"):
                    post = good if scenario in ("omitted", "good", "no-checks-good") else wrong
                    report = self.compare_purchase_post(corpus, digest, case, fixture, mode, post)
                    if invalid:
                        self.assertNotIn("sut_results", report)
                        self.assertEqual(report["summary"]["total"], 0)
                        self.assertIn(name, str(report["fatal_errors"]))
                    else:
                        failed = scenario == "submitter" and mode == "generated"
                        self.assertEqual(report["summary"]["total"], 1)
                        self.assertEqual(report["summary"]["failed"], int(failed), report["cases"][0]["failures"])
                        bundle = runner.verify_report_bundle(corpus, *self.write_bundle(report, corpus), self.sut_path)
                        self.assertEqual(bundle["status"], "fail" if failed else "pass")

    def test_an_expected_runtime_failure_does_not_select_the_wrong_purchase(self):
        corpus = self.root / "purchase"
        path = corpus / "cases/attenuate.json"
        path.parent.mkdir(parents=True)
        shutil.copyfile(CORPUS / "conformance-case.schema.json", corpus / "conformance-case.schema.json")
        case = read(CORPUS / "cases/attenuate.json")
        case["category"] = "linkage"
        fixture = self.root / "post.json"
        case["artifacts"]["post_execution_receipt"] = str(fixture)
        checks = {item["kind"]: item for item in case["linkage_checks"]}
        checks["runtime"]["expect_match"] = False
        name = "effective_request_hash"
        order = checks.pop(name)
        order["expect_match"] = False
        approved = read(self.directory / "post-execution.json")
        approved["execution"]["runtime"] = "spiffe://agent.example/workload/other-runtime"
        approved["result"].update(outcome="failed", policy_violations=["runtime_mismatch"])
        original = copy.deepcopy(approved)
        original["execution"][name] = read(self.directory / "admission-receipt.json")["request"]["input_hash"]
        self.assertNotEqual(original["execution"][name], approved["execution"][name])
        for scenario in ("undeclared", "runtime-only", "both-declared"):
            with self.subTest(scenario=scenario), redirect_stderr(StringIO()):
                reasons = [checks["runtime"]["reason_code"]]
                case["linkage_checks"] = list(checks.values())
                if scenario == "both-declared":
                    case["linkage_checks"].append(order)
                    reasons.append(order["reason_code"])
                case["expected"].update(post_execution_outcome="failed", reason_codes=reasons)
                write(path, case)
                write(fixture, approved if scenario == "runtime-only" else original)
                invalid = scenario == "undeclared"
                digest = self.comparison_digest(corpus, name if invalid else None)
                self.assertEqual(runner.run_corpus(corpus)["summary"]["failed"], int(invalid))
                for mode in ("fixtures", "generated"):
                    post = original if scenario == "both-declared" else approved
                    report = self.compare_purchase_post(corpus, digest, case, fixture, mode, post)
                    if invalid:
                        self.assertNotIn("sut_results", report)
                        self.assertEqual(report["cases"], [])
                        self.assertIn("undeclared effective_request_hash", str(report["fatal_errors"]))
                    else:
                        self.assertEqual(report["summary"]["passed"], 1, report)
                        bundle = runner.verify_report_bundle(corpus, *self.write_bundle(report, corpus), self.sut_path)
                        self.assertEqual(bundle["status"], "pass")

    def test_order_check_follows_the_admission_gate_and_requires_a_post(self):
        case = read(CORPUS / "cases/allow.json")
        del case["linkage_checks"]
        receipt = read(CORPUS / "fixtures/allow/admission-receipt.json")
        post = read(CORPUS / "fixtures/allow/post-execution.json")
        post["execution"]["effective_request_hash"] = "sha-256:" + "0" * 64
        self.assertIn("effective_request_hash", str(runner.evaluate_linkage_checks(case, receipt, post)))
        self.assertEqual(runner.evaluate_linkage_checks(case, receipt, None), [])
        case = read(CORPUS / "cases/attenuate.json")
        del case["linkage_checks"]
        case["expected"]["should_execute"] = False
        receipt = read(self.directory / "admission-receipt.json")
        receipt["attenuation"].update(mode="require_new_permit", require_new_permit=True)
        post = read(self.directory / "post-execution.json")
        post["admission"]["digest"] = runner.digest_descriptor(receipt)
        post["execution"]["effective_request_hash"] = receipt["request"]["input_hash"]
        self.assertEqual(runner.evaluate_linkage_checks(case, receipt, post), [])

    def test_generated_pair_identity_is_checked_on_positive_cases(self):
        good = runner.compare_sut_results(CORPUS, self.sut_path)
        path = self.directory / "post-execution.json"
        initial = read(path)
        for field, value in (("receipt_id", "unrelated"), ("uri", "urn:unrelated"),
                             ("digest", {"alg": "sha-256", "value": "f" * 64})):
            with self.subTest(field=field):
                post = copy.deepcopy(initial); post["admission"][field] = value
                write(path, post); self.update_ref("post_execution_receipt", path.name)
                bad = runner.compare_sut_results(CORPUS, self.sut_path)
                case = self.target(bad)
                self.assertFalse(case["pass"])
                self.assertIn("generated_artifacts.linkage", " ".join(case["failures"]))
                forged = copy.deepcopy(good); forged["sut_results"] = bad["sut_results"]
                checked = runner.verify_report_bundle(CORPUS, *self.write_bundle(forged), self.sut_path)
                self.assertEqual(checked["status"], "fail")
                failed = [c["name"] for c in checked["checks"] if not c["pass"]]
                self.assertIn("sut_results.generated_artifacts.request-binding-attenuate", failed)
                # The post-execution link is invalid; the admission's input
                # binding remains valid and must keep its separate verdict.
                binding = next(c for c in checked["checks"]
                               if c["name"] == "request_binding.request-binding-attenuate.recomputed")
                self.assertTrue(binding["pass"])

    def test_bundle_distinguishes_boolean_from_numbers(self):
        good = runner.compare_sut_results(CORPUS, self.sut_path)
        paths = [("pass",), ("binding_requirement_met",), ("decision_allows_immediate_execution",),
                 ("checks", 0, "pass")]
        for path in paths:
            for number in (1, 1.0):
                with self.subTest(path=path, number=repr(number)):
                    report = copy.deepcopy(good)
                    item = self.target(report)["request_binding"]["assessment"]
                    for part in path[:-1]: item = item[part]
                    item[path[-1]] = number
                    self.assertTrue(runner.conformance_case_contract_failures(self.target(report), "case"))
                    checked = runner.verify_report_bundle(CORPUS, *self.write_bundle(report), self.sut_path)
                    self.assertEqual(checked["status"], "fail")
                    self.assertIn("request_binding.request-binding-attenuate.recomputed",
                                  [c["name"] for c in checked["checks"] if not c["pass"]])

    def test_saved_assessment_shape_and_status_are_validated(self):
        report = runner.compare_sut_results(CORPUS, self.sut_path)
        initial = self.target(report)["request_binding"]
        mutations = [lambda x: x.update(extra=True), lambda x: x.pop("failures"),
            lambda x: x["assessment"].update(status="not_checked"),
            lambda x: x["assessment"].update(binding_requirement_met=False),
            lambda x: x["assessment"].update(checks=[]),
            lambda x: x["assessment"]["receipt_digest"].update(value="f" * 64 + "\n"),
            lambda x: x["assessment"]["checks"][0].update(status="not_checked"),
            lambda x: x["assessment"]["checks"][0].pop("pass")]
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                value = copy.deepcopy(initial); mutate(value)
                self.assertTrue(runner.request_binding_report_contract_failures(value, "binding"))
        for case in report["cases"]:
            self.assertEqual(runner.request_binding_report_contract_failures(case["request_binding"], "binding"), [])

    def test_manifest_symlink_is_rejected_through_both_runner_modes(self):
        path = self.directory / "binding-manifest.json"
        target = self.directory / "manifest-real.json"
        path.rename(target); path.symlink_to(target.name)
        for filename in ("sut-results-fixtures.json", "sut-results-generated.json"):
            with self.subTest(mode=filename):
                self.sut_path = self.submitted / filename
                self.assert_binding_failure("symbolic links")

    def test_generated_receipt_symlink_is_rejected_before_reading(self):
        path = self.directory / "admission-receipt.json"
        target = self.directory / "receipt-real.json"
        path.rename(target); path.symlink_to(target.name)
        report = self.assert_binding_failure("symbolic links")
        self.assertIn("generated_artifacts.admission_receipt.local_path", " ".join(self.target(report)["failures"]))

    def test_manifest_parent_symlink_is_rejected(self):
        (self.submitted / "case-link").symlink_to("attenuate", target_is_directory=True)
        sut = read(self.sut_path)
        entry = next(c for c in sut["results"] if c["case_id"] == "request-binding-attenuate")
        entry["request_binding_artifacts"]["local_path"] = "case-link/binding-manifest.json"
        write(self.sut_path, sut)
        self.assert_binding_failure("symbolic links")

    def test_deep_generated_receipt_returns_a_failed_cli_report(self):
        path = self.directory / "admission-receipt.json"
        original = path.read_bytes()
        path.write_bytes(b'{"extra":' + b'[' * 20000 + b'0' + b']' * 20000 + b',' + original[1:])
        self.update_ref("admission_receipt", path.name)
        output = self.root / "deep-report.json"
        command = [sys.executable, str(b.ROOT / "scripts/vate_conformance.py"), "compare", "--corpus-root", str(CORPUS),
                   "--sut-results", str(self.sut_path), "--report", str(output)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("Traceback", result.stderr)
        case = self.target(read(output))
        self.assertFalse(case["pass"])
        self.assertIn("JSON_DEPTH_EXCEEDED", " ".join(case["failures"]))

    def test_legacy_generated_loader_reports_parser_recursion_error(self):
        sut = read(self.sut_path)
        entry = next(c for c in sut["results"] if c["case_id"] == "request-binding-attenuate")
        with mock.patch.object(runner, "strict_json_loads", side_effect=RecursionError("depth limit")):
            artifact, _, failures = runner.load_sut_generated_artifact(
                entry["generated_artifacts"]["admission_receipt"], self.sut_path, "receipt")
        self.assertIsNone(artifact)
        self.assertIn("depth limit", " ".join(failures))

    def test_index_commands_select_the_indexed_corpus(self):
        for root in (CORPUS, self.root / "corpus with spaces"):
            with self.subTest(root=str(root)):
                if root != CORPUS: shutil.copytree(CORPUS, root)
                index = runner.make_corpus_index(root)
                for name, command in index["runner"].items():
                    argv = shlex.split(command)
                    self.assertEqual(argv[argv.index("--corpus-root") + 1], runner.display_path(root.resolve()))
                    if name == "index_command":
                        self.assertEqual(argv[argv.index("--out") + 1], runner.display_path((root / "corpus.json").resolve()))

if __name__ == "__main__":
    unittest.main()

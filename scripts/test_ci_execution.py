"""Regression tests for CI discovery and execution accounting."""

from contextlib import redirect_stderr, redirect_stdout
import io
import inspect
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import check_repo_strict as strict
import run_ci_tests as ci


class ExecutionTests(unittest.TestCase):
    def test_strict_checks_reject_a_validator_that_accepts_negative_examples(self):
        self.assertIn("check_attenuation_control(Draft202012Validator, format_checker)",
                      inspect.getsource(strict.main))
        validator = Mock()
        validator.return_value.iter_errors.side_effect = lambda value: iter(())
        validator.return_value.is_valid.return_value = True
        with patch.object(strict.subprocess, "run"), self.assertRaisesRegex(SystemExit, "accepted negative example"):
            strict.check_attenuation_control(validator, None)
        validator.return_value.is_valid.assert_called_once()

    def test_summary_comparison_rejects_substituted_effect_names(self):
        report = {"deterministic_summary": {"verified_effects": ["delivery_date"]},
                  "execution_effect_layer": {"verified_effects": ["credit_amount"]}}
        with self.assertRaisesRegex(SystemExit, "verified effects differ"):
            strict.check_effect_summary(report, "mismatched assessment")

    def test_attenuation_suite_requires_nonempty_skip_free_discovery(self):
        def skip():
            raise unittest.SkipTest("not run")

        def passing_tests():
            tests = []
            for name in ci.ATTENUATION_TESTS:
                test = unittest.FunctionTestCase(lambda: None)
                test.id = Mock(return_value=name)
                tests.append(test)
            return tests

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "result"
            with (
                patch.dict(os.environ, GITHUB_OUTPUT=str(output)),
                patch.object(sys, "argv", ["run_ci_tests.py", "attenuation-control"]),
                patch.object(unittest.TestLoader, "discover") as discover,
                redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()),
            ):
                discover.side_effect = [unittest.TestSuite(), unittest.TestSuite(passing_tests()[:-1]),
                                        unittest.TestSuite([*passing_tests(), unittest.FunctionTestCase(skip)]),
                                        unittest.TestSuite(passing_tests())]
                for error in ("empty suite", "missing required", "every test"):
                    with self.assertRaisesRegex(RuntimeError, error):
                        ci.main()
                    self.assertFalse(output.exists())
                ci.main()
                discover.assert_called_with(str(ci.check_repo.ATTENUATION_CONTROL), pattern="test_*.py")
                self.assertEqual(output.read_text(), "attenuation-control=passed\n")

    def test_repository_check_runs_the_registered_attenuation_suite(self):
        with (
            patch.object(ci.check_repo, "parse_args"),
            patch.object(ci.check_repo, "check_runner_maintenance"),
            patch.object(ci.check_repo, "check_jcs_authority_source_pin"),
            patch.object(ci.check_repo, "validate_examples"),
            patch.object(ci.check_repo, "run") as run,
            patch.object(ci.check_repo, "check_evidence_vocabulary_registry", side_effect=StopIteration),
            self.assertRaises(StopIteration),
        ):
            ci.check_repo.main()
        run.assert_any_call([sys.executable, "-bb", "-E", "-s", "-B",
                             str(ci.ROOT / "scripts/run_ci_tests.py"), "attenuation-control"])
        run.assert_any_call([sys.executable, "-I", "-B", "-S",
                             str(ci.check_repo.ATTENUATION_CONTROL / "lineage_comparison.py"), "--check"])

    def focused_patterns(self, groups):
        with (
            patch.dict(os.environ, CI_FOCUS=groups, GITHUB_OUTPUT=""),
            patch.object(sys, "argv", ["run_ci_tests.py", "focused"]),
            patch.object(unittest.TestLoader, "discover") as discover,
            patch.object(ci, "run_suite", return_value=1),
            redirect_stdout(io.StringIO()),
        ):
            ci.main()
        return [call.kwargs["pattern"] for call in discover.call_args_list]

    def test_each_reauthorization_consumer_runs_once_alone_or_with_orders(self):
        for groups in ('["reauthorization"]', '["orders","reauthorization"]'):
            self.assertCountEqual(self.focused_patterns(groups), [
                "test_order_handoff.py", "test_lookup_handoff.py", "test_approved_order.py",
                "test_supplier_change.py", "test_purchase_reauthorization.py",
            ])

    def run_cases(self, *cases, required=()):
        with redirect_stderr(io.StringIO()):
            return ci.run_suite(unittest.TestSuite(cases), required)

    def test_requires_actual_success_for_each_distinct_test(self):
        case = unittest.FunctionTestCase(lambda: None)
        self.assertEqual(self.run_cases(case, required=[case.id()]), 1)
        with self.assertRaisesRegex(RuntimeError, "empty suite"):
            self.run_cases()
        with self.assertRaisesRegex(RuntimeError, "duplicate"):
            self.run_cases(case, case)
        with self.assertRaisesRegex(RuntimeError, "missing required"):
            self.run_cases(case, required=["removed.test"])

    def test_skip_or_failure_cannot_be_counted_as_success(self):
        def skipped():
            raise unittest.SkipTest("missing dependency")

        def failed():
            raise AssertionError("fixture failure")

        for test in (skipped, failed):
            with self.subTest(test=test), self.assertRaisesRegex(RuntimeError, "every test"):
                self.run_cases(unittest.FunctionTestCase(lambda: None), unittest.FunctionTestCase(test))

    def test_success_marker_requires_the_last_registered_suite(self):
        def passing():
            return unittest.TestSuite([unittest.FunctionTestCase(lambda: None)])

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out"
            with (
                patch.dict(os.environ, GITHUB_OUTPUT=str(output)),
                patch.object(sys, "argv", ["run_ci_tests.py", "checks"]),
                patch.object(ci.check_repo, "CI_ONLY_TESTS", ("test_first", "test_last")),
                patch.object(ci.check_repo, "check_runner_test_registration"),
                patch.object(unittest.TestLoader, "discover") as discover,
                redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()),
            ):
                discover.side_effect = [passing(), unittest.TestSuite()]
                with self.assertRaisesRegex(RuntimeError, "empty suite"):
                    ci.main()
                self.assertFalse(output.exists())
                discover.side_effect = [passing(), passing()]
                ci.main()
                self.assertEqual(output.read_text(), "checks=passed\n")


if __name__ == "__main__":
    unittest.main()

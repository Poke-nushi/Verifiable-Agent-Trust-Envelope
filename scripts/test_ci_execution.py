"""Regression tests for CI discovery and execution accounting."""

from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import run_ci_tests as ci


class ExecutionTests(unittest.TestCase):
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

"""Check that the revocation-sample checker cannot report a skipped or missing capability as a pass."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import check_post_admission_revocation_sample as checker

SCRIPT = Path(checker.__file__).resolve()


class ResultChecks(unittest.TestCase):
    def test_unittest_summary_counts_skips_and_rejects_failures(self):
        self.assertEqual(checker.unittest_counts("...\nRan 54 tests in 17.2s\n\nOK\n", "t"), (54, 0))
        self.assertEqual(checker.unittest_counts("Ran 54 tests in 1.0s\n\nOK (skipped=33)\n", "t"), (54, 33))
        for stderr in ("Ran 54 tests in 1.0s\n\nFAILED (failures=1)\n", "Ran 54 tests in 1.0s\n\nFAILED (errors=2, skipped=3)\n",
                       "OK\n", "", "Ran 1 test in 0.1s\n\nOK (expected failures=1)\n"):
            with self.subTest(stderr=stderr), self.assertRaises(RuntimeError):
                checker.unittest_counts(stderr, "t")

    def test_migration_suites_need_the_full_inventory_and_the_applicable_tests(self):
        def counts(ran, skipped, capable):
            summary = f"Ran {ran} tests in 0.1s\n\nOK" + (f" (skipped={skipped})" if skipped else "")
            return checker.migration_test_counts(summary, "suite", minimum=3, without_ml_dsa=2, capable=capable)

        self.assertEqual(counts(3, 0, True), {"executed": 3, "skipped": 0})
        self.assertEqual(counts(3, 1, False), {"executed": 2, "skipped": 1})
        for args in ((2, 0, True), (3, 1, True), (3, 2, False), (3, 0, False)):
            with self.subTest(args=args), self.assertRaises(RuntimeError):
                counts(*args)

    def test_expected_tables_name_every_scenario_once(self):
        self.assertEqual(len(checker.EXPECTED), 8)
        self.assertEqual(len(checker.EXPECTED_MIGRATION), 19)
        self.assertLessEqual(set(checker.REREAD), set(checker.EXPECTED_MIGRATION))
        for outcome, accepted, files, steps in checker.EXPECTED_MIGRATION.values():
            self.assertIn((outcome, accepted, files), {("effect_observed", True, 2), ("not_accepted", False, 0),
                                                       ("unknown", True, 1)})
            self.assertTrue(steps)

    def test_required_capability_that_is_missing_fails_the_run(self):
        real = shutil.which("openssl")
        if real is None:
            self.skipTest("no openssl command on PATH")
        with tempfile.TemporaryDirectory(prefix="vate-checker-test-") as directory:
            # Stand-in for a build without ML-DSA; every other command reaches the real tool.
            tool = Path(directory) / "openssl"
            tool.write_text('#!/bin/sh\ncase "$1" in pkeyutl) echo "pkeyutl: Error loading key" >&2; exit 1 ;; esac\n'
                            'exec "' + real + '" "$@"\n')
            tool.chmod(0o700)
            env = {**os.environ, "PATH": directory + os.pathsep + os.environ.get("PATH", "")}
            # Exercise the capability check even after local Python runs left
            # bytecode in the checkout. The checker still verifies all 80 files.
            sample = Path(directory) / "sample"
            shutil.copytree(checker.SAMPLE, sample, symlinks=True, ignore=shutil.ignore_patterns("__pycache__"))
            process = subprocess.run(
                [sys.executable, "-E", "-s", "-B", str(SCRIPT), "--sample-root", str(sample),
                 "--ml-dsa-65", "required"],
                env=env, capture_output=True, text=True, timeout=300,
            )
        self.assertNotEqual(process.returncode, 0)
        self.assertNotIn('"status": "pass"', process.stdout)
        self.assertIn("this OpenSSL does not provide ML-DSA-65", process.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)

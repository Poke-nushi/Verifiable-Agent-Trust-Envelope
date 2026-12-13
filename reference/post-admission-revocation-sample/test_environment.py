from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from check_environment import ROOT, REQUIRED, ml_dsa_65, verify_sources


class EnvironmentChecks(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="vate-env-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "sample with spaces"
        shutil.copytree(ROOT, self.root, copy_function=shutil.copyfile,
                        ignore=shutil.ignore_patterns("__pycache__", ".venv"))
        # copytree also copies directory modes. Only the disposable copy is edited.
        for directory, _, _ in os.walk(self.root):
            Path(directory).chmod(0o700)

    def test_complete_and_moved_bundle(self):
        self.assertEqual(verify_sources(self.root), len(REQUIRED))

    def test_missing_changed_or_symlinked_source(self):
        path = self.root / "sample/provider.py"
        raw = path.read_bytes()
        path.unlink()
        with self.assertRaises(OSError):
            verify_sources(self.root)
        path.write_bytes(raw + b"\n# altered\n")
        with self.assertRaises(ValueError):
            verify_sources(self.root)
        path.unlink()
        path.symlink_to(ROOT / "sample/provider.py")
        with self.assertRaises(ValueError):
            verify_sources(self.root)

    def test_source_directory_symlink_rejected(self):
        shutil.rmtree(self.root / "sample")
        (self.root / "sample").symlink_to(ROOT / "sample", target_is_directory=True)
        with self.assertRaises(ValueError):
            verify_sources(self.root)

    def test_manifest_inventory_and_shape(self):
        path = self.root / "SOURCE-MANIFEST.json"
        good = json.loads(path.read_text())
        for altered in (None, [], {}, {**good, "files": {}},
                        {**good, "files": {**good["files"], "../outside": "0" * 64}}):
            with self.subTest(altered=altered):
                path.write_text(json.dumps(altered))
                with self.assertRaises(ValueError):
                    verify_sources(self.root)

    def test_demo_from_a_source_directory_alias(self):
        alias = Path(self.temp.name) / "source alias"
        alias.symlink_to(self.root, target_is_directory=True)
        output = Path(self.temp.name) / "new run"
        process = subprocess.run([sys.executable, "-E", "-s", "-B", str(alias / "sample/run_demo.py"),
                                  "run", "--scenario", "active", "--out", str(output)],
                                 cwd=self.temp.name, capture_output=True, text=True, timeout=90)
        self.assertEqual(process.returncode, 0, process.stderr)
        summary = json.loads((output / "SUMMARY.json").read_text())
        self.assertEqual(len(summary["source_sha256"]), 23)
        self.assertEqual(summary["results"][0]["outcome"], "effect_observed")
        self.assertTrue(summary["test_keys_deleted"])

    def test_stale_importable_files_rejected(self):
        for name in ("reference/execution-evidence-demo/provider.py", "sample/old.pyc",
                     "sample/old.so", "sample/old/__init__.py", "__pycache__/check_environment.cpython-314.pyc"):
            with self.subTest(name=name):
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"stale test data")
                with self.assertRaises(ValueError):
                    verify_sources(self.root)
                path.unlink()
        (self.root / "operator-notes.txt").write_text("Non-importable notes are not source files.\n")
        self.assertEqual(verify_sources(self.root), len(REQUIRED))

    def test_crash_worker_ignores_external_python_home(self):
        env = {**os.environ, "PYTHONHOME": str(Path(self.temp.name) / "nonexistent-python-home")}
        process = subprocess.run([sys.executable, "-E", "-s", "-B", str(self.root / "sample/test_revocation.py"),
                                  "IntegratedChecks.test_process_exit_releases_worker_and_recovers_actual_sqlite_boundary"],
                                 cwd=self.temp.name, env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertIn("Ran 1 test", process.stderr)

    def test_ml_dsa_capability_is_reported_and_can_be_required(self):
        real = shutil.which("openssl")
        self.assertIn(ml_dsa_65(real, self.root), ("known-answer check passed", "unsupported"))
        tools = Path(self.temp.name) / "tools"
        tools.mkdir()
        # Stand-ins: a build without the algorithm, and one that accepts every signature.
        for name, body in (("absent", 'echo "pkeyutl: Error loading key" >&2; exit 1'),
                           ("careless", "echo 'Signature Verified Successfully'; exit 0"),
                           ("signalled", 'kill -TERM "$$"'), ("unexplained", "exit 1")):
            (tools / name).mkdir()
            tool = tools / name / "openssl"
            tool.write_text('#!/bin/sh\ncase "$1" in pkeyutl) ' + body + ' ;; esac\nexec "' + real + '" "$@"\n')
            tool.chmod(0o700)
        self.assertEqual(ml_dsa_65(str(tools / "absent/openssl"), self.root), "unsupported")
        for name in ("careless", "signalled", "unexplained"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                ml_dsa_65(str(tools / name / "openssl"), self.root)
        env = {**os.environ, "PATH": str(tools / "absent") + os.pathsep + os.environ.get("PATH", "")}
        command = [sys.executable, "-E", "-s", "-B", str(self.root / "check_environment.py")]
        plain = subprocess.run(command, cwd=self.temp.name, env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual((plain.returncode, json.loads(plain.stdout)["ml_dsa_65"]), (0, "unsupported"), plain.stdout)
        required = subprocess.run(command + ["--require-ml-dsa-65"], cwd=self.temp.name, env=env,
                                  capture_output=True, text=True, timeout=60)
        self.assertEqual((required.returncode, json.loads(required.stdout)["status"]), (2, "error"), required.stdout)

    def test_saved_records_are_part_of_the_verified_inventory(self):
        self.assertEqual(len([name for name in REQUIRED if name.startswith("fixtures/")]), 49)
        path = self.root / "fixtures/status-migration-v1/overlap-both-signatures/expected.json"
        path.write_bytes(path.read_bytes().replace(b"effect_observed", b"not_accepted"))
        with self.assertRaises(ValueError):
            verify_sources(self.root)

    def test_both_migration_suites_reject_the_wrong_openssl_mode(self):
        supported = ml_dsa_65(shutil.which("openssl"), self.root) == "known-answer check passed"
        mode = "absent" if supported else "required"
        message = "without ML-DSA-65" if supported else "ML-DSA-65 is required"
        env = {**os.environ, "VATE_SAMPLE_ML_DSA_65": mode}
        for script, test in (
            ("test_archive_migration.py", "Cutover.test_typed_history_cannot_follow_a_different_key"),
            ("test_status_migration.py", "SavedOriginals.test_saved_records_of_the_earlier_profile_read_as_before"),
        ):
            with self.subTest(script=script, mode=mode):
                result = subprocess.run([sys.executable, "-E", "-s", "-B", str(self.root / "sample" / script), test],
                                        cwd=self.temp.name, env=env, capture_output=True, text=True, timeout=30)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)

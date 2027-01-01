"""Exercise live local application paths without altering evaluator sources."""

from hashlib import sha256
from importlib import import_module
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
# Resolve siblings from this directory even with isolated imports and safe paths.
_PACKAGE = "_vate_receiver_authority_selection_" + sha256(str(HERE).encode()).hexdigest()[:16]
if _PACKAGE not in sys.modules:
    sys.modules[_PACKAGE] = ModuleType(_PACKAGE)
    sys.modules[_PACKAGE].__path__ = [str(HERE)]

application = import_module(".inbox_application", _PACKAGE)


def coverage(report):
    return {r["requirement_id"]: r["record_coverage"] for r in report["requirements"]}


def signature_calls(report):
    return [c["result"] for c in report["native_calls"] if "signatures" in c["result"]]


class EnvironmentTests(unittest.TestCase):
    def test_openssl_discovery_skips_broken_candidates(self):
        fallback = "/opt/homebrew/opt/openssl@3/bin/openssl"
        for error in (OSError("unavailable"), subprocess.CalledProcessError(1, "openssl"),
                      subprocess.TimeoutExpired("openssl", 10)):
            with (self.subTest(error=type(error)), patch.dict(os.environ, {"OPENSSL_CONF": "ignored"}, clear=True),
                  patch.object(application.shutil, "which", return_value="/bin/openssl"),
                  patch.object(Path, "is_file", return_value=True), patch.object(os, "access", return_value=True),
                  patch.object(Path, "resolve", autospec=True, side_effect=lambda path, **kw: path),
                  patch.object(Path, "read_bytes", return_value=b"binary"),
                  patch.object(subprocess, "run", side_effect=[
                      error, subprocess.CompletedProcess([], 0, stdout=b"OpenSSL 3.5.0")]) as run):
                self.assertEqual(application.openssl_selection(), (fallback, sha256(b"binary").hexdigest()))
                self.assertEqual([call.args[0] for call in run.call_args_list],
                                 [["/bin/openssl", "version"], [fallback, "version"]])
                for call in run.call_args_list:
                    self.assertEqual(call.kwargs["env"], {"PATH": "/usr/bin:/bin", "OPENSSL_CONF": os.devnull})
                    self.assertEqual(call.kwargs["stdin"], subprocess.DEVNULL)

    def test_explicit_openssl_never_falls_back(self):
        with (patch.dict(os.environ, {"VATE_TRIAL_OPENSSL": sys.executable}, clear=True),
              patch.object(application.shutil, "which") as which,
              patch.object(subprocess, "run", side_effect=OSError("unavailable")) as run):
            with self.assertRaises(OSError):
                application.openssl_selection()
            os.environ["VATE_TRIAL_OPENSSL_SHA256"] = "0" * 64
            with self.assertRaises(RuntimeError):
                application.openssl_selection()
            run.assert_called_once()
            which.assert_not_called()

    def test_sibling_imports_restore_blocked_and_absent_modules(self):
        blocked, absent = _PACKAGE + ".blocked", _PACKAGE + ".absent"
        path = sys.path[:]
        with patch.dict(sys.modules, {blocked: None}):
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                with application.sibling_imports(**{blocked: application, absent: application}):
                    self.assertIs(sys.modules[blocked], application)
                    self.assertIs(sys.modules[absent], application)
                    sys.path.append("temporary")
                    raise RuntimeError("interrupted")
            self.assertIsNone(sys.modules[blocked])
            self.assertNotIn(absent, sys.modules)
            self.assertEqual(sys.path, path)


class ApplicationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.pairs, self.proofs, self.contexts, self.first, self.second = application.signed_inputs()

    def open_app(self, **kwargs):
        app = application.ReceivingApplication(self.root / "inbox.sqlite3", **kwargs)
        self.addCleanup(app.box.close)
        return app

    def test_late_delivery_and_changed_grant_preserve_export(self):
        app = self.open_app(create=True)
        plan = app.plan(self.contexts, self.first)
        direct = app.receive("A", self.pairs["A"], self.proofs["A"], "2026-10-20T10:00:00Z")
        self.assertEqual(direct["native_result"]["record_linkage"], "matched")
        first, raw = app.review(plan, self.root / "first")
        before = json.loads(raw)
        self.assertEqual(coverage(before), {"A": "present", "B": "pending"})
        self.assertEqual(before["requirements"][1]["requirement"]["subject"]["native_context"], self.contexts["B"])
        self.assertEqual(len(before["entries"]), 1)
        self.assertEqual(signature_calls(before)[0]["issuer_authority"]["post_execution"]["status"], "authorized_under_policy")
        self.assertEqual((self.root / "first/report.json").read_bytes(), raw)
        ref = first["report_ref"]
        self.assertEqual(ref["digest"]["value"], sha256(raw).hexdigest())
        app.box.close()
        app = self.open_app()
        direct = app.receive("B", self.pairs["B"], self.proofs["B"], "2026-10-20T13:30:00Z")
        self.assertEqual(direct["native_result"]["record_linkage"], "matched")
        second, later = app.review(app.plan(self.contexts, self.second, later=True), self.root / "second")
        after = json.loads(later)
        self.assertEqual(second["revision"], 2)
        self.assertEqual(second["previous_id"], first["run_id"])
        self.assertEqual(coverage(after), {"A": "present", "B": "present"})
        self.assertEqual(after["requirements"][1]["timeliness"], "late")
        calls = signature_calls(after)
        self.assertEqual([c["issuer_authority"]["post_execution"]["status"] for c in calls],
                         ["denied", "authorized_under_policy"])
        for call in calls:
            self.assertEqual(call["signatures"]["post_execution"]["status"], "verified")
            self.assertEqual(call["receipt_assessment"]["native_result"]["record_linkage"], "matched")
        self.assertEqual(after["previous"]["previous_report_ref"], ref)
        self.assertEqual(app.box.status(first["run_id"])["report_ref"], ref)
        self.assertEqual(app.box.get(ref), raw)
        self.assertEqual((self.root / "second/report.json").read_bytes(), later)
        self.assertEqual((self.root / "second" / ref["path"]).read_bytes(), raw)
        app.box.export(first["run_id"], self.root / "again")
        self.assertEqual((self.root / "again/report.json").read_bytes(), raw)
        for name, report in (("first", before), ("second", after)):
            replay = app.replay(self.root / name)
            self.assertFalse(replay["invocation_errors"], replay["diagnostics"])
            self.assertEqual(replay["source_identity"], report["source_identity"])
            for result in (report, replay):
                result["usage"].pop("elapsed_milliseconds")
            self.assertEqual(report, replay)

    def test_changed_engine_requires_new_preparation(self):
        app = self.open_app(create=True, signatures=False)
        app.receive("A", self.pairs["A"], self.proofs["A"], "2026-10-20T10:00:00Z")
        first, raw = app.review(app.plan(self.contexts, None), self.root / "original")
        plan = app.plan(self.contexts, self.first, later=True)
        pending = app.box.prepare(plan)
        app.box.close()
        updated = self.open_app()
        with self.assertRaises(application.inbox.InboxError) as raised:
            updated.box.run(pending["run_id"])
        self.assertEqual(raised.exception.code, "RESUME_SOURCE_CHANGED")
        self.assertEqual(updated.box.status(pending["run_id"])["status"], "prepared")
        self.assertEqual(updated.box.status(pending["run_id"])["head"], first["run_id"])
        new, reviewed = updated.review(plan, self.root / "updated")
        self.assertEqual(new["revision"], 2)
        self.assertEqual(len(signature_calls(json.loads(reviewed))), 1)
        self.assertEqual(updated.box.run(first["run_id"])["report_ref"], first["report_ref"])
        self.assertEqual(updated.box.get(first["report_ref"]), raw)
        runs = json.loads((self.root / "updated/runs.json").read_bytes())["runs"]
        jobs = [json.loads(updated.box.get(run["job_ref"])) for run in runs]
        self.assertEqual([job["engine_identity"]["openssl"] for job in jobs], [updated.crypto[0], None])
        self.assertEqual((self.root / "updated" / first["report_ref"]["path"]).read_bytes(), raw)


if __name__ == "__main__":
    unittest.main()

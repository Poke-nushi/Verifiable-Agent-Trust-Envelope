"""Acquisition failures, physical identity and per-reader protection contracts."""
import argparse
from pathlib import Path
import errno
import os
import json
import shutil
import sys
from contextlib import redirect_stderr
from io import StringIO
import tempfile
import unittest
from unittest.mock import Mock, patch

import vate_conformance as runner
import vate_inputs as sources


class PreparedInputsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="vate-inputs-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_failed_open_sticks_to_identity_and_next_invocation_retries(self):
        source, alias, equal = [self.root / name for name in ("source", "alias", "equal")]
        source.write_bytes(b'{"sample":true}')
        os.link(source, alias)
        equal.write_bytes(source.read_bytes())
        original = Path.open
        attempts = []

        def fail(path, *args, **kwargs):
            if path in (source, alias):
                attempts.append(path)
                raise PermissionError("controlled acquisition failure")
            return original(path, *args, **kwargs)

        with sources.invocation() as acquired, patch.object(Path, "open", fail):
            acquired.select(source)
            acquired.select(alias)
            acquired.select(equal, contents=True)
            for name in (source, source, alias):
                with self.assertRaises(PermissionError):
                    sources.read(name)
            with acquired.judge():
                with self.assertRaises(PermissionError):
                    sources.read(alias)
                self.assertEqual(sources.read(equal), b'{"sample":true}')
        self.assertEqual(attempts, [source])
        with sources.invocation():
            self.assertEqual(sources.read(source), b'{"sample":true}')

    def test_replayed_errors_keep_os_fields_without_sharing_state_or_tracebacks(self):
        path = self.root / "original.json"
        path.write_bytes(b"{}")
        adapter = runner.request_binding_support()
        for reader in ("observation", "ordinary", "strict"):
            with self.subTest(reader=reader), sources.invocation() as acquired:
                error = OSError(errno.EIO, "controlled OS detail", None)
                # Descriptor/stream failures can gain their filename after
                # construction. Replaying args alone loses that annotation.
                error.filename = str(path)
                error.filename2 = "second.json"
                error.context_data = {"attempts": []}
                if hasattr(error, "add_note"):
                    error.add_note("retained note")
                error.__cause__ = RuntimeError("original cause")
                physical = Mock(side_effect=error)
                if reader == "observation":
                    action = lambda: acquired.observe("stat", path, physical)
                    patched = patch.object(Path, "read_bytes", side_effect=AssertionError("unexpected read"))
                else:
                    acquired.select(path)
                    if reader == "ordinary":
                        action = lambda: sources.read(path)
                        patched = patch.object(Path, "read_bytes", physical)
                    else:
                        action = lambda: sources.strict_read(path, adapter)
                        patched = patch.object(adapter, "read_raw", physical)
                caught = []
                with patched:
                    for index in range(3):
                        if index:
                            acquired.judging = True
                        try:
                            action()
                        except OSError as exc:
                            caught.append(exc)
                        else:
                            self.fail("a captured failure was retried successfully")
                        if not index:
                            caught[0].filename = "consumer changed the path"
                            caught[0].context_data["attempts"].append("consumer")
                            if hasattr(error, "add_note"):
                                caught[0].add_note("consumer note")
                self.assertEqual(physical.call_count, 1)
                self.assertEqual(len({id(exc) for exc in caught}), 3)
                for exc in caught[1:]:
                    self.assertEqual(exc.errno, errno.EIO)
                    self.assertEqual(exc.strerror, "controlled OS detail")
                    self.assertEqual(exc.filename, str(path))
                    self.assertEqual(exc.filename2, "second.json")
                    self.assertEqual(exc.context_data, {"attempts": []})
                    if hasattr(error, "add_note"):
                        self.assertEqual(exc.__notes__, ["retained note"])
                    self.assertIsNone(exc.__cause__)
                    self.assertIsNone(exc.__context__)
                stored = list(acquired.observations.values()) + list(acquired.contents.values())
                for exc in (value for value in stored if isinstance(value, Exception)):
                    self.assertIsNone(exc.__traceback__)
                    self.assertIsNone(exc.__cause__)
                    self.assertIsNone(exc.__context__)
                    self.assertEqual(exc.context_data, {"attempts": []})

    def test_exception_replay_keeps_original_text_and_unset_fields(self):
        annotated = OSError(errno.EIO, "controlled detail", None)
        annotated.filename = "original.json"
        errors = (OSError("expected a regular file"), OSError(errno.EIO, "controlled detail"),
                  PermissionError(errno.EACCES, "controlled detail", "source.json"),
                  FileNotFoundError(errno.ENOENT, "controlled detail", "missing.json"), annotated,
                  runner.request_binding_support().FinalSymlinkError(errno.ELOOP, "link refused", "link.json"),
                  ValueError("invalid value"), RuntimeError("invalid observation"))
        for original in errors:
            with self.subTest(error=repr(original)):
                replayed = sources.copy_exception(original)
                self.assertIsNot(replayed, original)
                self.assertIs(type(replayed), type(original))
                self.assertEqual(str(replayed), str(original))
                if isinstance(original, OSError):
                    for name in ("errno", "strerror", "filename", "filename2", "winerror"):
                        self.assertEqual(getattr(replayed, name, None), getattr(original, name, None))

    def test_source_read_diagnostics_keep_errno_without_exposing_os_details(self):
        for error, expected in ((OSError(errno.EIO, "private OS detail", "/private/source.json"), "EIO"),
                                (PermissionError(errno.EACCES, "private OS detail", "/private/source.json"), "EACCES"),
                                (OSError(123456, "private OS detail", "/private/source.json"), "123456"),
                                (OSError("private OS detail"), "OSError")):
            failure = runner._source_io_failure(error, "read artifact")
            self.assertIn(expected, failure.message)
            self.assertNotIn("private OS detail", failure.message)
            self.assertNotIn("/private/source.json", failure.message)
            self.assertTrue(failure.read_error)
            self.assertFalse(failure.policy_rejected)
        for error in (FileNotFoundError(errno.ENOENT, "missing"), NotADirectoryError(errno.ENOTDIR, "missing")):
            self.assertEqual(runner._source_io_failure(error, "read artifact").message, "artifact missing")

    def test_size_policy_is_independent_of_access_order(self):
        adapter = runner.request_binding_support()
        source = self.root / "large.json"
        source.write_bytes(b"{}" + b" " * adapter.binding.MAX_BYTES)
        for narrow_first in (True, False):
            with self.subTest(narrow_first=narrow_first), sources.invocation():
                if not narrow_first:
                    self.assertEqual(len(sources.read(source)), adapter.binding.MAX_BYTES + 2)
                with self.assertRaisesRegex(ValueError, "ARTIFACT_TOO_LARGE"):
                    sources.strict_read(source, adapter)
                self.assertEqual(len(sources.read(source)), adapter.binding.MAX_BYTES + 2)
                with self.assertRaisesRegex(ValueError, "ARTIFACT_TOO_LARGE"):
                    sources.strict_read(source, adapter)

    def test_strict_leaf_link_refusal_survives_a_successful_ordinary_read(self):
        source, alias = self.root / "source.json", self.root / "alias.json"
        source.write_bytes(b"{}")
        alias.symlink_to(source)
        with sources.invocation() as acquired:
            acquired.select(alias, contents=True)
            with acquired.judge():
                with self.assertRaises(runner.request_binding_support().FinalSymlinkError):
                    sources.strict_read(alias, runner.request_binding_support())
                self.assertEqual(sources.read(alias), b"{}")

    def test_unknown_input_cannot_be_opened_during_judgment(self):
        path = self.root / "unselected.json"
        path.write_bytes(b"{}")
        with sources.invocation() as acquired, acquired.judge(), \
                patch.object(Path, "open", side_effect=AssertionError("opened during judgment")):
            with self.assertRaises(sources.UnselectedInput):
                sources.read(path)

    def test_corpus_placement_is_resolved_once_before_judgment(self):
        corpus = runner.ROOT / "conformance/request-binding-v1"
        submission = runner.ROOT / "examples/conformance/request-binding/sut-results-generated.json"
        alias = self.root / "current"
        alias.symlink_to(corpus, target_is_directory=True)
        conf_path, impl_path = self.root / "report.json", self.root / "implementation.json"
        args = argparse.Namespace(corpus_root=str(alias), report=str(conf_path),
                                  conformance_report_uri=str(conf_path))
        original_resolve, original_open = Path.resolve, Path.open
        resolved = []

        def resolve(path, *a, **kw):
            active = sources.ACTIVE.get()
            self.assertFalse(active and active.judging, "resolved a path during judgment")
            if path == alias:
                resolved.append(path)
            return original_resolve(path, *a, **kw)

        def opened(path, *a, **kw):
            active = sources.ACTIVE.get()
            self.assertFalse(active and active.judging, "opened a file during judgment")
            return original_open(path, *a, **kw)

        with patch.object(Path, "resolve", resolve), patch.object(Path, "open", opened):
            with runner.prepared_inputs(alias, submission) as snapshot:
                self.assertEqual(snapshot.root, alias)
                self.assertEqual(snapshot.name, corpus.name)
                self.assertEqual(runner._make_corpus_index(snapshot)["name"], corpus.name)
                self.assertEqual(runner._run_corpus(snapshot)["summary"]["passed"], 4)
                report = runner._compare_sut_results(snapshot, submission)
                self.assertEqual(report["summary"]["passed"], 4)
                implementation = runner.make_implementation_report(args, report, snapshot=snapshot)
                self.assertEqual(implementation["corpus"]["name"], corpus.name)
            self.assertEqual(resolved, [alias])
            runner.write_json(conf_path, report)
            runner.write_json(impl_path, implementation)
            verified = runner.verify_report_bundle(alias, conf_path, impl_path, submission)
            self.assertEqual(verified["status"], "pass", verified)
            # Independent verification resolves the placement again.
            self.assertEqual(resolved, [alias, alias])

    def test_successful_capture_is_replaced_only_by_a_new_invocation(self):
        path = self.root / "changing.json"
        path.write_bytes(b'{"revision":1}')
        with sources.invocation() as acquired:
            acquired.select(path, contents=True)
            # The writer is independent of the reader. This is not a claim of
            # atomic acquisition across files or protection against a writer.
            path.write_bytes(b'{"revision":2}')
            with acquired.judge():
                self.assertEqual(sources.read(path), b'{"revision":1}')
        with sources.invocation():
            self.assertEqual(sources.read(path), b'{"revision":2}')

    def compare_opens(self, corpus, submission, watched, label):
        ordinary, strict = Path.open, os.open
        opened = []
        def observe(original, path, *args, **kwargs):
            if not isinstance(path, int) and Path(path) == watched:
                opened.append(str(path))
            return original(path, *args, **kwargs)
        argv = [runner.__file__, "compare", "--corpus-root", str(corpus), "--sut-results", str(submission),
                "--report", str(self.root / (label + "-report.json"))]
        with patch.object(sys, "argv", argv), redirect_stderr(StringIO()), \
                patch.object(Path, "open", lambda p, *a, **kw: observe(ordinary, p, *a, **kw)), \
                patch.object(os, "open", lambda p, *a, **kw: observe(strict, p, *a, **kw)):
            code = runner.main()
        return code, opened

    def test_compare_rejects_unrequested_attachments_without_opening_them(self):
        directory = self.root / "submission"
        directory.mkdir()
        unused = directory / "unrequested.json"
        unused.write_bytes(b'{"unrequested":true}')
        ref = {"uri": unused.name, "local_path": unused.name, "media_type": "application/json",
               "digest": {"alg": "sha-256", "value": runner.sha256_file(unused)}}
        template = runner.ROOT / "examples/conformance/sut-results-pass.example.json"
        corpus = runner.ROOT / "conformance/al2-vate-v0.3"
        for kind in ("binding", "generated", "unknown-role"):
            sut = runner.read_json(template)
            row = sut["results"][0]
            if kind == "binding":
                row["request_binding_artifacts"] = ref
            else:
                row["generated_artifacts"] = {"unexpected" if kind == "unknown-role" else "admission_receipt": ref}
            path = directory / (kind + ".json")
            path.write_text(json.dumps(sut))
            with self.subTest(kind=kind):
                code, opened = self.compare_opens(corpus, path, unused.resolve(), kind)
                self.assertEqual(code, 1)
                self.assertEqual(opened, [])

    def test_purchase_link_targets_are_rejected_before_their_contents_are_opened(self):
        directory = self.root / "submission"
        shutil.copytree(runner.ROOT / "examples/conformance/request-binding", directory)
        corpus = runner.ROOT / "conformance/request-binding-v1"
        for kind in ("leaf", "parent"):
            sut = runner.read_json(directory / "sut-results-generated.json")
            ref = sut["results"][0]["generated_artifacts"]["admission_receipt"]
            target = directory / (kind + "-physical") / "receipt.json"
            target.parent.mkdir()
            shutil.copyfile(directory / ref["local_path"], target)
            link = directory / (kind + "-link")
            link.symlink_to(target if kind == "leaf" else target.parent, target_is_directory=kind == "parent")
            selected = link if kind == "leaf" else link / target.name
            ref["local_path"] = str(selected.relative_to(directory))
            path = directory / (kind + "-sut.json")
            path.write_text(json.dumps(sut))
            with self.subTest(kind=kind):
                code, opened = self.compare_opens(corpus, path, target.resolve(), kind)
                self.assertEqual(code, 1)
                self.assertEqual(opened, [])

    def test_invalid_purchase_and_fixture_mode_share_the_acquired_receipt_limit(self):
        corpus = self.root / "corpus"
        directory = self.root / "submission"
        shutil.copytree(runner.ROOT / "conformance/request-binding-v1", corpus)
        shutil.copytree(runner.ROOT / "examples/conformance/request-binding", directory)
        index = runner.make_corpus_index(corpus)
        runner.write_json(corpus / "corpus.json", index)
        sut = directory / "sut-results-generated.json"
        value = runner.read_json(sut)
        value["corpus"]["digest"] = index["digest"]
        runner.write_json(sut, value)
        report, implementation = self.root / "report.json", self.root / "implementation.json"
        def invoke(arguments):
            with patch.object(sys, "argv", [runner.__file__, *map(str, arguments)]), redirect_stderr(StringIO()):
                return runner.main()
        self.assertEqual(invoke(["compare", "--corpus-root", corpus, "--sut-results", sut,
                                 "--report", report, "--implementation-report", implementation,
                                 "--conformance-report-uri", report]), 0)
        case_path = corpus / "cases/allow.json"
        case = runner.read_json(case_path)
        case["title"] = ""
        runner.write_json(case_path, case)
        row = next(item for item in value["results"] if item["case_id"] == case["case_id"])
        receipt = directory / row["generated_artifacts"]["admission_receipt"]["local_path"]
        receipt.write_bytes(receipt.read_bytes() + b" " * (2 * 1024 * 1024))
        row["artifact_mode"] = "corpus-fixture-validation"
        row.pop("request_binding_artifacts")
        runner.write_json(sut, value)
        verification = self.root / "verification.json"
        self.assertEqual(invoke(["verify-bundle", "--corpus-root", corpus, "--sut-results", sut,
                                 "--conformance-report", report, "--implementation-report", implementation,
                                 "--report", verification]), 1)
        failures = [c for c in runner.read_json(verification)["checks"] if not c["pass"]]
        self.assertIn("ARTIFACT_TOO_LARGE", str(failures))

    def test_misplaced_binding_role_never_selects_a_manifest(self):
        directory = self.root / "submission"
        shutil.copytree(runner.ROOT / "examples/conformance/request-binding", directory)
        unused = directory / "unrequested.json"
        unused.write_bytes(b'{"unrequested":true}')
        ref = {"uri": unused.name, "local_path": unused.name, "media_type": "application/json",
               "digest": {"alg": "sha-256", "value": runner.sha256_file(unused)}}
        for top_level in (True, False):
            sut = runner.read_json(directory / "sut-results-generated.json")
            row = sut["results"][0]
            row["generated_artifacts"]["request_binding_artifacts"] = ref
            if not top_level:
                del row["request_binding_artifacts"]
            path = directory / (str(top_level) + "-sut.json")
            path.write_text(json.dumps(sut))
            with self.subTest(top_level=top_level):
                code, opened = self.compare_opens(runner.ROOT / "conformance/request-binding-v1",
                                                  path, unused.resolve(), str(top_level))
                self.assertEqual(code, 1)
                self.assertEqual(opened, [])

    def test_invalid_purchase_local_names_are_rejected_before_filesystem_access(self):
        corpus = self.root / "corpus"
        shutil.copytree(runner.ROOT / "conformance/request-binding-v1", corpus)
        directory = self.root / "submission"
        shutil.copytree(runner.ROOT / "examples/conformance/request-binding", directory)
        submission = directory / "sut-results-generated.json"
        index = runner.make_corpus_index(corpus)
        runner.write_json(corpus / "corpus.json", index)
        submitted = runner.read_json(submission)
        submitted["corpus"]["digest"] = index["digest"]
        runner.write_json(submission, submitted)
        report, implementation = self.root / "report.json", self.root / "implementation.json"
        def invoke(arguments):
            with patch.object(sys, "argv", [runner.__file__, *map(str, arguments)]), redirect_stderr(StringIO()):
                return runner.main()
        self.assertEqual(invoke(["compare", "--corpus-root", corpus, "--sut-results", submission,
                                 "--report", report, "--implementation-report", implementation,
                                 "--conformance-report-uri", report]), 0)
        original = (corpus / "cases/allow.json").read_bytes()
        ordinary = sources.observe
        def only_usable(operation, path):
            self.assertTrue(runner.usable_path_text(str(path)), (operation, str(path)))
            return ordinary(operation, path)
        for role in ("admission_request", "admission_receipt", "request_binding_manifest"):
            for number, invalid in enumerate(("bad\x00.json", "bad\ud800.json")):
                with self.subTest(role=role, invalid=repr(invalid)):
                    case = json.loads(original)
                    case["artifacts"][role] = invalid
                    runner.write_json(corpus / "cases/allow.json", case)
                    label = f"{role}-{number}"
                    stopped = self.root / (label + "-stopped.json")
                    checked = self.root / (label + "-checked.json")
                    with patch.object(sources, "observe", side_effect=only_usable):
                        self.assertEqual(invoke(["compare", "--corpus-root", corpus,
                                                 "--sut-results", submission, "--report", stopped]), 1)
                        self.assertEqual(invoke(["verify-bundle", "--corpus-root", corpus,
                                                 "--sut-results", submission, "--conformance-report", report,
                                                 "--implementation-report", implementation, "--report", checked]), 1)
                    diagnostic = runner.read_json(stopped)
                    self.assertEqual(diagnostic["summary"]["total"], 0)
                    self.assertIn(f"artifacts.{role}: invalid local path", str(diagnostic["fatal_errors"]))
                    self.assertEqual(runner.read_json(checked)["status"], "fail")


if __name__ == "__main__":
    unittest.main()

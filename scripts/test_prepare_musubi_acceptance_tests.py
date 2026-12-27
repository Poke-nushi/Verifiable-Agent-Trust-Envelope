"""Synthetic acquisition tests; no network or fetched verifier execution."""
from contextlib import redirect_stderr
from email.message import Message
import errno
import hashlib
from http.client import BadStatusLine, IncompleteRead, RemoteDisconnected
import io
import os
from pathlib import Path
import socket
import ssl
import tempfile
import unittest
from unittest.mock import Mock, call, patch
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler
from urllib.response import addinfourl

import prepare_musubi_acceptance_tests as prepare


URL = "https://example.invalid/pinned/input"
NAME = "sources/acceptance/input.json"


def response(raw=b"input", url=URL):
    result = Mock()
    result.__enter__ = Mock(return_value=result)
    result.__exit__ = Mock(return_value=False)
    result.geturl.return_value = url
    result.read.return_value = raw
    return result


def http_error(code):
    return HTTPError(URL, code, "private remote error text", {}, io.BytesIO(b"private body"))


class FetchTests(unittest.TestCase):
    def setUp(self):
        self.network = self.enterContext(patch.object(prepare.OPENER, "open"))
        self.sleep = self.enterContext(patch.object(prepare.time, "sleep"))
        self.clock = self.enterContext(patch.object(prepare.time, "monotonic", return_value=0))
        self.log = self.enterContext(redirect_stderr(io.StringIO()))

    def fetch(self):
        return prepare.fetch(URL, NAME, 180)

    def test_transient_failure_then_success(self):
        errors = [http_error(code) for code in sorted(prepare.RETRY_HTTP)] + [
            URLError(TimeoutError("private detail")), TimeoutError(),
            URLError(ConnectionResetError(errno.ECONNRESET, "private detail")),
            URLError(socket.gaierror(socket.EAI_AGAIN, "private detail")),
            IncompleteRead(b"partial"), RemoteDisconnected("private detail")]
        for error in errors:
            with self.subTest(error=type(error).__name__, code=getattr(error, "code", None)):
                self.network.reset_mock()
                self.sleep.reset_mock()
                self.network.side_effect = [error, response()]
                self.assertEqual(self.fetch(), b"input")
                self.assertEqual(self.network.call_count, 2)
                self.sleep.assert_called_once_with(2)
        self.assertIn(NAME, self.log.getvalue())
        self.assertIn("HTTP 503", self.log.getvalue())
        self.assertNotIn("private", self.log.getvalue())
        self.assertNotIn(URL, self.log.getvalue())

    def test_three_attempts_then_stop_and_close_http_errors(self):
        errors = [http_error(503) for _ in range(3)]
        bodies = [error.fp for error in errors]
        self.network.side_effect = errors
        with self.assertRaisesRegex(ValueError, "HTTP 503; attempt 3/3"):
            self.fetch()
        self.assertEqual(self.network.call_count, 3)
        self.assertEqual(self.sleep.call_args_list, [call(2), call(4)])
        self.assertTrue(all(body.closed for body in bodies))

    def test_permanent_errors_do_not_retry_or_echo_details(self):
        errors = [http_error(code) for code in (400, 401, 403, 404, 410, 501)] + [
            URLError(ssl.SSLCertVerificationError("private certificate detail")),
            URLError(socket.gaierror(socket.EAI_NONAME, "private host")),
            URLError("private unknown error"), PermissionError("private path"),
            BadStatusLine("private malformed response")]
        for error in errors:
            with self.subTest(error=type(error).__name__, code=getattr(error, "code", None)):
                self.network.reset_mock()
                self.network.side_effect = error
                with self.assertRaises(ValueError) as caught:
                    self.fetch()
                self.assertNotIn("private", str(caught.exception))
                self.assertIn(NAME, str(caught.exception))
                self.assertEqual(self.network.call_count, 1)
        self.sleep.assert_not_called()

    def test_redirect_and_oversize_do_not_retry(self):
        for supplied, message in ((response(url=URL + "/redirect"), "redirect"),
                                  (response(b"x" * (prepare.MAX_BYTES + 1)), "size limit")):
            with self.subTest(message=message):
                self.network.reset_mock()
                self.network.return_value = supplied
                with self.assertRaisesRegex(ValueError, message):
                    self.fetch()
                self.assertEqual(self.network.call_count, 1)
        self.sleep.assert_not_called()

    def test_http_failure_from_another_url_is_not_retried(self):
        error = http_error(503)
        error.url = URL + "/redirect"
        self.network.side_effect = error
        with self.assertRaisesRegex(ValueError, "unexpected redirect"):
            self.fetch()
        self.assertEqual(self.network.call_count, 1)
        self.sleep.assert_not_called()

    def test_budget_stops_before_request_wait_or_late_success(self):
        for ticks, expected_calls in (([180], 0), ([0, 179], 1), ([0, 180], 1)):
            with self.subTest(ticks=ticks):
                self.clock.side_effect = ticks
                self.network.reset_mock()
                if ticks[-1] == 179:
                    self.network.side_effect = http_error(503)
                else:
                    self.network.side_effect = None
                    self.network.return_value = response()
                with self.assertRaisesRegex(ValueError, "time budget exhausted"):
                    self.fetch()
                self.assertEqual(self.network.call_count, expected_calls)
        self.sleep.assert_not_called()

    def test_timeout_uses_remaining_budget(self):
        self.clock.return_value = 175
        self.network.return_value = response()
        self.assertEqual(self.fetch(), b"input")
        self.network.assert_called_once_with(URL, timeout=5)


class RedirectTests(unittest.TestCase):
    def test_opener_does_not_contact_redirect_destination(self):
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                headers = Message()
                headers["Location"] = URL + "/redirect"
                reply = addinfourl(io.BytesIO(b""), headers, URL, code)
                reply.msg = "Redirect"
                with patch.object(HTTPSHandler, "https_open", return_value=reply) as transport, \
                        patch.object(prepare.time, "sleep") as sleep:
                    with self.assertRaisesRegex(ValueError, f"HTTP {code}; attempt 1/3"):
                        prepare.fetch(URL, NAME, prepare.time.monotonic() + 180)
                    self.assertEqual(transport.call_count, 1)
                    sleep.assert_not_called()


class PreparationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.output = self.root / "output"
        self.saved = self.root / "saved"
        self.data = {name: ("synthetic input: " + name).encode() for name in prepare.PINS}
        self.data.update({f"sources/{version}/verifier/war_verify.py":
                          b"raise AssertionError('fetched source must never execute')\n"
                          for version in ("war", "war143", "war-legacy")})
        self.pins = {name: hashlib.sha256(raw).hexdigest() for name, raw in self.data.items()}
        self.enterContext(patch.object(prepare, "PINS", self.pins))
        for version, constant in (("war", "WAR_SOURCE_SHA256"),
                                  ("war143", "WAR143_SOURCE_SHA256"),
                                  ("war-legacy", "LEGACY_WAR_SOURCE_SHA256")):
            self.enterContext(patch.object(prepare, constant,
                                          self.pins[f"sources/{version}/verifier/war_verify.py"]))
        local = {}
        for name in prepare.LOCAL:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(self.data[name])
            local[name] = path
        self.enterContext(patch.object(prepare, "LOCAL", local))
        self.network = self.enterContext(patch.object(prepare.OPENER, "open",
                                                     side_effect=AssertionError("unexpected network")))
        self.fetch = self.enterContext(patch.object(prepare, "fetch", side_effect=self.fetched))

    def fetched(self, url, name, deadline):
        return self.data[name]

    def save(self):
        for name, raw in self.data.items():
            path = self.saved / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)

    def test_download_and_reuse_preserve_every_byte_without_further_fetches(self):
        self.assertEqual(prepare.prepare(self.saved), 20)
        self.assertEqual(self.fetch.call_count, 18)
        deadlines = {item.args[2] for item in self.fetch.call_args_list}
        self.assertEqual(len(deadlines), 1, "all inputs must share one time budget")
        for index in range(4):
            output = self.root / f"python-{index}"
            self.assertEqual(prepare.prepare(output, self.saved), 20)
            actual = {path.relative_to(output).as_posix(): path.read_bytes()
                      for path in output.rglob("*") if path.is_file()}
            self.assertEqual(actual, self.data)
        self.assertEqual(self.fetch.call_count, 18)

    def test_upstream_routes_remain_pinned(self):
        prepare.prepare(self.output)
        bases = {"acceptance": prepare.ACCEPTANCE_BASE, "war143": prepare.WAR143_BASE,
                 "war-legacy": prepare.LEGACY_WAR_BASE, "war148": prepare.WAR_BASE}
        for item in self.fetch.call_args_list:
            url, name, _ = item.args
            _, source, tail = name.split("/", 2)
            base = bases.get(source, prepare.LEGACY_WAR_BASE if tail.startswith("vectors/")
                             else prepare.WAR_BASE)
            self.assertEqual(url, base + tail)

    def test_bad_download_is_not_retried_and_output_is_absent(self):
        self.fetch.return_value = b"wrong bytes"
        self.fetch.side_effect = None
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            prepare.prepare(self.output)
        self.assertEqual(self.fetch.call_count, 1)
        self.assertFalse(self.output.exists())

    def test_reuse_rejects_tampering_size_missing_extra_and_links(self):
        self.save()
        name = "sources/acceptance/hs51-musubi-2-A.json"
        path = self.saved / name
        for invalid in (b"changed", b"x" * (prepare.MAX_BYTES + 1), None, "symlink", "directory"):
            with self.subTest(invalid=type(invalid).__name__ if isinstance(invalid, bytes) else invalid):
                path.unlink()
                if isinstance(invalid, bytes):
                    path.write_bytes(invalid)
                elif invalid == "symlink":
                    target = self.root / "target"
                    target.write_bytes(self.data[name])
                    path.symlink_to(target)
                elif invalid == "directory":
                    path.mkdir()
                with self.assertRaises(ValueError):
                    prepare.prepare(self.output, self.saved)
                self.assertFalse(self.output.exists())
                if path.is_dir():
                    path.rmdir()
                elif path.exists() or path.is_symlink():
                    path.unlink()
                path.write_bytes(self.data[name])
        extra = self.saved / "unexpected"
        for kind in ("file", "directory", "dangling-link", "fifo"):
            with self.subTest(extra=kind):
                if kind == "file":
                    extra.write_bytes(b"extra")
                elif kind == "directory":
                    extra.mkdir()
                elif kind == "dangling-link":
                    extra.symlink_to(self.root / "absent")
                else:
                    os.mkfifo(extra)
                with self.assertRaisesRegex(ValueError, "unexpected path"):
                    prepare.prepare(self.output, self.saved)
                if kind == "directory":
                    extra.rmdir()
                else:
                    extra.unlink()
        self.fetch.assert_not_called()

    def test_reuse_rejects_root_and_internal_directory_symlinks(self):
        self.save()
        alias = self.root / "alias"
        alias.symlink_to(self.saved, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "not a link"):
            prepare.prepare(self.output, alias)
        directory = self.saved / "sources/acceptance"
        moved = self.root / "moved"
        directory.rename(moved)
        directory.symlink_to(moved, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "unexpected path"):
            prepare.prepare(self.output, self.saved)
        self.fetch.assert_not_called()

    def test_output_must_be_new(self):
        self.output.mkdir()
        with self.assertRaisesRegex(ValueError, "new directory"):
            prepare.prepare(self.output)
        self.output.rmdir()
        self.output.symlink_to(self.root / "absent")
        with self.assertRaisesRegex(ValueError, "new directory"):
            prepare.prepare(self.output)
        self.fetch.assert_not_called()

    def test_unsafe_pin_names_fail_before_acquisition(self):
        for name in ("../outside", "/absolute", "sources/../outside", "sources\\outside", ""):
            with self.subTest(name=name), patch.object(prepare, "PINS", {name: "0" * 64}):
                with self.assertRaisesRegex(ValueError, "unsafe test input path"):
                    prepare.prepare(self.output)
        self.fetch.assert_not_called()


if __name__ == "__main__":
    unittest.main()

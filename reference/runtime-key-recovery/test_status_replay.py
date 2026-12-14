"""Independent replay, scope controls and outage recovery from retained originals."""
from contextlib import redirect_stdout
from copy import deepcopy
import base64
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import unicodedata
from unittest.mock import patch

from check_recovery_vectors import compare
from check_status_replay import read_result, validate_report
from prepare_replay_control import prepare
from recovery import Trust, key_hash
from read_status_sequence import jwk_identity, main as reference_main, run_reader

HERE = Path(__file__).resolve().parent
FIXED = HERE / "fixtures/status-replay"
NODE = shutil.which("node")
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def dump(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def segment(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


class ReplayCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="vate-status-replay-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "inputs"
        shutil.copytree(FIXED, self.root)
        self.input = self.root / "input.json"
        self.request = json.loads(self.input.read_bytes())

    def save(self):
        dump(self.input, self.request)

    def replace(self, ref, raw):
        (self.root / ref["path"]).write_bytes(raw)
        ref["sha256"] = sha(raw)
        self.save()

    def run_reader(self, reader, env=None, node_extra=(), source=HERE):
        command = ([NODE, *node_extra, source / "replay_es256.mjs"] if reader == "node" else
                   [sys.executable, "-E", "-s", "-B", source / "read_status_sequence.py"])
        # Node can write runtime warnings to stderr. The report is on stdout.
        run = subprocess.run([*map(str, command), str(self.input)], cwd=self.base, env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE if reader == "reference" else None, timeout=30)
        if reader == "reference":
            self.assertFalse(run.stderr, run.stderr.decode(errors="replace"))
        return {"exit": run.returncode, **json.loads(run.stdout)}


class ReferenceReplayTests(ReplayCase):
    def test_comparator_unavailable_reader(self):
        with patch("check_status_replay.shutil.which", return_value=None):
            self.assertEqual(read_result(self.input, "node"),
                             {"verified": False, "exit": 2, "error": "verification_unavailable",
                              "reason": "executable_missing"})
        with patch("check_status_replay.subprocess.run", side_effect=subprocess.TimeoutExpired("reader", 90)):
            self.assertEqual(read_result(self.input, "reference"),
                             {"verified": False, "exit": 2, "error": "verification_unavailable", "reason": "timeout"})

    def test_fixed_expectations_and_exact_provenance(self):
        expected = json.loads((self.root / "expected.json").read_bytes())
        actual = self.run_reader("reference")
        self.assertEqual(compare(expected, {"selected-sequence": actual}), [])
        mapping = json.loads((self.root / "mapping.json").read_bytes())
        raw = (HERE / "fixtures/journal-v1/journal.jsonl").read_bytes()
        self.assertEqual(sha(raw), mapping["source_journal_sha256"])
        events = [json.loads(line) for line in raw.splitlines()]
        for n, row, selected in zip((3, 5, 8), mapping["notices"], self.request["notices"], strict=True):
            self.assertEqual(row, {"event_index": n, "field": "input.status",
                                   "at": selected["at"], "original": selected["original"]})
            event = events[row["event_index"] - 1]
            original = (self.root / row["original"]["path"]).read_bytes()
            self.assertEqual(original, event["input"]["status"].encode("ascii"))
            self.assertEqual(row["at"], event["at"])
            self.assertEqual(sha(original), row["original"]["sha256"])
        self.assertEqual((self.root / "receiver/selection.json").read_bytes(),
                         (HERE / "fixtures/journal-v1/selection.json").read_bytes())
        selected = json.loads((self.root / mapping["selection"]["path"]).read_bytes())
        self.assertEqual(mapping["selection"], self.request["selection"])
        sources = mapping["lookup_key_sources"]
        derived = mapping["derived_lookups"]
        self.assertEqual(sources.keys() | derived.keys(), {q["original"]["path"] for q in self.request["queries"]})
        for path, role in sources.items():
            raw = (self.root / path).read_bytes()
            if path.endswith(".pem"):
                self.assertEqual(raw, selected[role].encode("ascii"))
            else:
                self.assertEqual(jwk_identity(raw)[0], key_hash(selected[role]))
        encryption = derived["lookups/encryption.jwk.json"]
        same = json.loads((self.root / encryption["source"]).read_bytes())
        self.assertEqual(encryption["override"], {"key_ops": ["deriveKey"], "use": "enc"})
        self.assertEqual(json.loads((self.root / "lookups/encryption.jwk.json").read_bytes()),
                         {**same, **encryption["override"]})
        thumb = derived["lookups/thumbprint.json"]
        self.assertEqual(thumb["source"], encryption["source"])
        self.assertEqual(thumb["members"], ["crv", "kty", "x", "y"])
        core = {k: same[k] for k in thumb["members"]}
        self.assertEqual(json.loads((self.root / "lookups/thumbprint.json").read_bytes()),
                         {"alg": "sha-256", "format": "jwk-thumbprint",
                          "value": sha(json.dumps(core, sort_keys=True, separators=(",", ":")).encode())})
        other = mapping["other_query_context"]
        self.assertEqual(sha((self.root / other["path"]).read_bytes()), other["sha256"])
        queries = {entry["id"]: entry for entry in self.request["queries"]}
        self.assertEqual(queries["same-key-other-context"]["context"], other["sha256"])
        grant = events[12]["input"]["grant"].split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(grant + "=" * (-len(grant) % 4)))
        self.assertEqual(actual["observations"][-1]["first_revocation_sha256"], claims["revocation_sha256"])

    def test_new_registration_still_rejects_jwk_and_rewrapped_spki(self):
        selected = json.loads((self.root / "receiver/selection.json").read_bytes())
        canonical = selected["initial_key"]
        self.assertEqual(Trust(json.dumps(selected).encode()).initial, key_hash(canonical))
        body = "".join(canonical.splitlines()[1:-1])
        wrapped = "-----BEGIN PUBLIC KEY-----\n" + "\n".join(body[n:n+48] for n in range(0, len(body), 48)) + "\n-----END PUBLIC KEY-----\n"
        for value in ((self.root / "lookups/same.jwk.json").read_text(), wrapped):
            with self.assertRaises(ValueError):
                Trust(json.dumps({**selected, "initial_key": value}).encode())


class StatusReplayTests(ReplayCase):
    @classmethod
    def setUpClass(cls):
        message = "Node.js 22 or later is required for independent ES256 replay"
        if not NODE:
            raise RuntimeError(message)
        version = subprocess.check_output([NODE, "-p", "process.versions.node"], text=True, timeout=15).strip()
        if int(version.split(".")[0]) < 22:
            raise RuntimeError(f"{message}, found {version}")

    def both(self, exit=0):
        first, second = (self.run_reader(reader) for reader in ("reference", "node"))
        self.assertEqual(compare({"case": first}, {"case": second}), [], (first, second))
        self.assertEqual(first["exit"], exit)
        validate_report({k: v for k, v in first.items() if k != "exit"}, exit)
        return first

    def test_expectations_mapping_and_stored_results_are_not_inputs(self):
        before = self.both()
        (self.root / "mapping.json").unlink()
        (self.root / "expected.json").write_text('{"selected-sequence":{"verified":false}}')
        (self.root / "snapshot.json").write_text('{"outcome":"active"}')
        self.assertEqual(self.both(), before)

    def test_direct_reader_argument_errors_have_input_error_reports(self):
        for script in ("read_status_sequence.py", "read_ml_dsa_approvals.py", "replay_es256.mjs", "replay_ml_dsa.mjs"):
            command = [NODE] if script.endswith(".mjs") else [sys.executable, "-E", "-s", "-B"]
            for args in ([], [self.input, self.input], ["--"], ["--h"], ["--help", self.input]):
                with self.subTest(script=script, args=args):
                    proc = subprocess.run([*command, HERE / script, *args], stdout=subprocess.PIPE, timeout=15)
                    self.assertEqual(proc.returncode, 1)
                    self.assertEqual(json.loads(proc.stdout), {"verified": False, "error": "invalid_input_or_history"})
            help_text = subprocess.check_output([*command, HERE / script, "--help"], timeout=15)
            self.assertIn(b"[--] INPUT", help_text)

    def test_manifest_named_like_an_option(self):
        path = self.root / "--help"
        path.write_bytes(self.input.read_bytes())
        expected = self.both()
        for command in ([sys.executable, "-E", "-s", "-B", HERE / "read_status_sequence.py"],
                        [NODE, HERE / "replay_es256.mjs"]):
            out = subprocess.check_output([*command, "--", path.name], cwd=self.root, timeout=30)
            self.assertEqual({"exit": 0, **json.loads(out)}, expected)

    def test_node_import_does_not_consume_the_callers_arguments(self):
        for module in ("replay_es256.mjs", "replay_ml_dsa.mjs"):
            with self.subTest(module=module):
                source = f"import {{ replay }} from './{module}'; console.log(typeof replay);"
                for arg in ("not-a-filename", HERE / module):
                    result = subprocess.run([NODE, "--input-type=module", "-e", source, arg],
                                            cwd=HERE, capture_output=True, timeout=15)
                    self.assertEqual((result.returncode, result.stdout), (0, b"function\n"), result.stderr)

    def test_node_entry_without_import_meta_main(self):
        # Exercise the old runtime branch on newer Node releases too.
        probe = self.base.resolve() / "entry.mjs"
        common = (HERE / "replay_common.mjs").as_uri()
        source = (f"import {{ runReader }} from '{common}';\n"
                  "import { pathToFileURL } from 'node:url';\n"
                  "runReader({url: pathToFileURL(process.argv[2]).href}, () => ({ran: true}));\n")
        probe.write_text(source)
        for entry in (probe, HERE / "README.md", self.base / "missing"):
            direct = subprocess.check_output([NODE, probe, entry], cwd=self.base, timeout=15)
            self.assertEqual(direct, b'{"ran":true}\n' if entry == probe else b"")
        for flags in (["-e", source], ["--eval=" + source]):
            output = subprocess.check_output([NODE, "--input-type=module", *flags, probe, probe], timeout=15)
            self.assertEqual(output, b"")

    def test_manifest_and_originals_follow_the_same_directory_through_dotdot(self):
        for profile, fixture in (("es256", "status-replay"), ("ml-dsa-65", "ml-dsa-replay")):
            selected = self.base / fixture
            other = self.base / (fixture + "-other")
            for directory in (selected, other):
                shutil.copytree(HERE / "fixtures" / fixture, directory)
            # Removing "via/.." as text would select a different, valid excerpt.
            changed = json.loads((other / "input.json").read_bytes())
            if profile == "es256":
                del changed["notices"][1]
            else:
                changed["notices"][:2] = reversed(changed["notices"][:2])
            dump(other / "input.json", changed)
            child = selected / "child"
            child.mkdir()
            (other / "via").symlink_to(child, target_is_directory=True)
            manifest = selected / "input.json"
            through_link = other / "via" / ".." / "input.json"
            self.assertTrue(through_link.samefile(manifest))
            for reader in ("reference", "node"):
                with self.subTest(profile=profile, reader=reader):
                    expected = read_result(manifest, reader, profile)
                    if expected["exit"] == 0:
                        self.assertEqual(expected["input_sha256"], sha(manifest.read_bytes()))
                    else:
                        self.assertEqual(profile, "ml-dsa-65")
                        self.assertEqual(expected, {"exit": 2, "verified": False,
                                                    "error": "algorithm_unsupported", "algorithm": "ML-DSA-65"})
                    self.assertEqual(read_result(through_link, reader, profile), expected)
                    self.assertEqual(read_result(child / ".." / "input.json", reader, profile), expected)
            # A missing selection beside the manifest must not fall back to the other copy.
            (selected / changed["selection"]["path"]).unlink()
            for reader in ("reference", "node"):
                with self.subTest(profile=profile, reader=reader, missing="selection"):
                    self.assertEqual(read_result(through_link, reader, profile),
                                     {"exit": 1, "verified": False, "error": "invalid_input_or_history"})

    def test_manifest_directory_identity_is_not_a_spelling_comparison(self):
        # Use both aliases on folding volumes and actual distinct directories elsewhere.
        canonical = self.base / "Recipient-\u00e9"
        self.root.rename(canonical)
        saved = canonical / "saved"
        link = canonical / "receiver"
        link.rename(saved)
        link.symlink_to(saved, target_is_directory=True)
        for name in (canonical.name.lower(), unicodedata.normalize("NFD", canonical.name)):
            other = self.base / name
            if not other.exists():
                shutil.copytree(canonical, other, symlinks=True)
            same = other.samefile(canonical)
            for reader in ("reference", "node"):
                with self.subTest(name=name, same=same, reader=reader):
                    result = read_result(other / "input.json", reader)
                    self.assertEqual(result["exit"], 0 if same else 1)
        # A real sibling, even with identical bytes, is outside on every volume.
        sibling = self.base / "sibling"
        shutil.copytree(canonical, sibling, symlinks=True)
        for reader in ("reference", "node"):
            self.assertEqual(read_result(sibling / "input.json", reader)["exit"], 1)

    def test_node_directory_alias_and_identical_outside_copy(self):
        # Model a filesystem that preserves the manifest directory's spelling.
        # Only the name changes. Directory and file identities come from the OS.
        alias = self.base / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        self.assertTrue(alias.samefile(self.root))
        self.input = alias / "input.json"
        receiver = self.root / "receiver"
        saved = self.root / "saved"
        outside = self.base / "outside"
        receiver.rename(saved)
        shutil.copytree(saved, outside)
        preload = self.base / "spelling.mjs"
        preload.write_text("""
import fs from 'node:fs';
import { dirname } from 'node:path';
const native = fs.realpathSync.native, alias = dirname(process.argv[2]);
fs.realpathSync.native = (path, options) => {
  if (path !== alias) return native(path, options);
  return options?.encoding === 'buffer' ? Buffer.from(alias) : alias;
};
""")
        expected = json.loads((FIXED / "expected.json").read_bytes())["selected-sequence"]
        refused = {"exit": 1, "verified": False, "error": "invalid_input_or_history"}
        for target, result in ((saved, expected), (outside, refused), (saved, expected)):
            with self.subTest(target=target):
                receiver.symlink_to(target, target_is_directory=True)
                self.assertEqual(self.run_reader("reference"), result)
                self.assertEqual(self.run_reader("node", node_extra=("--import", preload)), result)
            receiver.unlink(missing_ok=True)

    def test_checker_does_not_replace_invalid_argument_bytes(self):
        literal = self.root / "\ufffd.json"
        shutil.copyfile(self.input, literal)
        invalid = os.fsdecode(os.fsencode(self.root) + b"/\xff.json")
        for reader in ("reference", "node"):
            self.assertEqual(read_result(literal, reader)["exit"], 0)
            with patch("check_status_replay.subprocess.run") as launch:
                self.assertEqual(read_result(Path(invalid), reader),
                                 {"verified": False, "exit": 1, "error": "invalid_input_or_history"})
                launch.assert_not_called()

    def test_native_filename_bytes_must_agree_with_utf8(self):
        # A legacy filesystem codec can encode a valid Unicode name as different bytes.
        with patch("os.fsencode", side_effect=lambda path: str(path).encode("latin-1")):
            for reader in ("reference", "node"):
                with patch("check_status_replay.subprocess.run", side_effect=AssertionError("unexpected launch")) as launch:
                    self.assertEqual(read_result(Path("é.json"), reader),
                                     {"verified": False, "exit": 1, "error": "invalid_input_or_history"})
                    launch.assert_not_called()
            ref = self.request["selection"]
            ref["path"] = "é.json"
            self.replace(ref, (self.root / "receiver/selection.json").read_bytes())
            with patch.object(sys, "argv", ["reader", str(self.input)]), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(reference_main(), 1)
                self.assertEqual(json.loads(output.getvalue()), {"verified": False, "error": "invalid_input_or_history"})

    def test_undecodable_directory_target_is_not_replaced(self):
        # Model an intermediate link whose destination cannot be decoded as UTF-8.
        # A literal U+FFFD in a real filename remains valid.
        (self.root / "receiver").rename(self.root / "\ufffd")
        (self.root / "receiver").symlink_to(self.root / "\ufffd", target_is_directory=True)
        before = self.both()
        preload = self.base / "undecodable.mjs"
        preload.write_text("""
import fs from 'node:fs';
const native = fs.realpathSync.native;
fs.realpathSync.native = (path, options) => {
  const name = native(path);
  if (!name.includes('\ufffd')) return native(path, options);
  const raw = Buffer.from(name.replace('\ufffd', '\u00ff'), 'latin1');
  return options?.encoding === 'buffer' ? raw : raw.toString();
};
""")
        refused = {"exit": 1, "verified": False, "error": "invalid_input_or_history"}
        self.assertEqual(self.run_reader("node", node_extra=("--import", preload)), refused)
        realpath = os.path.realpath

        def undecodable(path, **kwargs):
            return realpath(path, **kwargs).replace("\ufffd", "\udcff")

        with patch("os.path.realpath", undecodable), patch.object(sys, "argv", ["reader", str(self.input)]), \
                redirect_stdout(io.StringIO()) as output:
            code = reference_main()
        self.assertEqual({"exit": code, **json.loads(output.getvalue())}, refused)
        self.assertEqual(self.both(), before)

    def test_invalid_reference_cannot_select_a_replacement_character_filename(self):
        ref = self.request["selection"]
        literal = "\ufffd.json"
        shutil.copyfile(self.root / ref["path"], self.root / literal)
        for name, code in ((literal, 0), ("\ud800.json", 1), ("\udcff.json", 1), (literal, 0)):
            with self.subTest(name=name):
                ref["path"] = name
                self.save()
                self.both(code)

    def test_manifest_cannot_skip_a_missing_directory_or_file_or_follow_a_final_link(self):
        (self.root / "link").symlink_to("input.json")
        for name in ("missing/../input.json", "input.json/../input.json", "link"):
            for reader in ("reference", "node"):
                with self.subTest(name=name, reader=reader):
                    self.assertEqual(read_result(self.root / name, reader),
                                     {"exit": 1, "verified": False, "error": "invalid_input_or_history"})

    def test_socket_is_invalid_input_for_both_profiles(self):
        # Use a short path even when the user's TMPDIR exceeds the Unix socket path limit.
        with tempfile.TemporaryDirectory(dir="/tmp") as temp:
            for profile, fixture in (("es256", "status-replay"), ("ml-dsa-65", "ml-dsa-replay")):
                root = Path(temp) / fixture
                shutil.copytree(HERE / "fixtures" / fixture, root)
                manifest = root / "input.json"
                notice = json.loads(manifest.read_bytes())["notices"][1]
                for path in (manifest, root / notice["original"]["path"]):
                    with self.subTest(profile=profile, name=path.name):
                        saved = path.read_bytes()
                        path.unlink()
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                            sock.bind(str(path))
                            for reader in ("reference", "node"):
                                self.assertEqual(read_result(manifest, reader, profile),
                                                 {"verified": False, "error": "invalid_input_or_history", "exit": 1})
                        path.unlink()
                        path.write_bytes(saved)

    def test_compact_jws_length_and_canonical_signature_encoding(self):
        # A permissive decoder would produce the same signature from either spelling.
        notices = self.request["notices"]
        ref = notices[1]["original"]
        h, p, s = (self.root / ref["path"]).read_text().split(".")
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        variant = s[:-1] + alphabet[alphabet.index(s[-1]) + 1]
        self.assertEqual(base64.urlsafe_b64decode(variant + "=="), base64.urlsafe_b64decode(s + "=="))

        def entry(name, raw, at):
            (self.root / name).write_bytes(raw)
            return {"id": name, "at": at, "original": {"path": name, "sha256": sha(raw)}}

        alternate = ".".join((h, p, variant)).encode()
        notices.insert(1, entry("other-spelling", alternate, notices[1]["at"]))
        now = notices[-1]["at"]
        notices.append(entry("again", alternate, now))
        # Change signed whitespace without resigning. At the limit verification
        # must run and fail. One byte above it the format check must stop first.
        header, payload = (base64.urlsafe_b64decode(part + "===") for part in (h, p))
        for size in (65536, 65537):
            for pad in range(3):
                first = segment(header + b" " * pad)
                remaining = size - len(first) - len(s) - 2
                body = segment(payload.ljust(remaining * 3 // 4))
                if len(body) == remaining:
                    break
            raw = ".".join((first, body, s)).encode()
            self.assertEqual(len(raw), size)
            notices.append(entry(str(size), raw, now))
        self.save()
        rows = self.both()["observations"]
        self.assertEqual([r["signature"] for r in rows],
                         ["valid", "not_checked", "valid", "valid", "not_checked", "invalid", "not_checked"])
        self.assertEqual([r["first_revocation_sha256"] for r in rows], [None, None] + [ref["sha256"]] * 5)

    def test_bad_signature_is_reproduced_refusal_not_bad_storage(self):
        ref = self.request["notices"][1]["original"]
        parts = (self.root / ref["path"]).read_text().split(".")
        signature = bytearray(base64.urlsafe_b64decode(parts[2] + "=="))
        signature[0] ^= 1
        parts[2] = base64.urlsafe_b64encode(signature).decode().rstrip("=")
        self.replace(ref, ".".join(parts).encode())
        result = self.both()
        self.assertEqual([r["signature"] for r in result["observations"]], ["valid", "invalid", "valid"])
        self.assertEqual([r["outcome"] for r in result["observations"]], ["active", "status_invalid", "active"])
        self.assertTrue(all(r["first_revocation_sha256"] is None for r in result["observations"]))
        self.assertEqual(result["queries"][0]["revocation"], "none_observed")

    def test_es256_signature_format_precedes_verification(self):
        # Put all variants after an adopted revocation. None may clear the first reference.
        notices = self.request["notices"]
        last = notices.pop()
        signed = (self.root / last["original"]["path"]).read_bytes().rsplit(b".", 1)[0]
        one = (1).to_bytes(32, "big")
        # Use a boundary independent of either reader's constant.
        order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
        limit = order.to_bytes(32, "big")
        maximum = (order - 1).to_bytes(32, "big")
        malformed = {"short": one + one[1:], "long": one + one + b"x",
                     "zero-r": bytes(32) + one, "zero-s": one + bytes(32),
                     "limit-r": limit + one, "limit-s": one + limit}
        mismatches = {"ones": one + one, "max-r": maximum + one, "max-s": one + maximum}
        for name, signature in (malformed | mismatches).items():
            raw = signed + b"." + segment(signature).encode("ascii")
            (self.root / name).write_bytes(raw)
            notices.append({"id": name, "at": last["at"], "original": {"path": name, "sha256": sha(raw)}})
        self.save()
        report = self.both()
        for row in report["observations"][2:]:
            with self.subTest(name=row["id"]):
                self.assertEqual(row["signature"], "not_checked" if row["id"] in malformed else "invalid")
                self.assertIsNone(row["authenticated_header"])
                self.assertIsNone(row["authenticated_payload"])
                self.assertEqual(row["outcome"], "status_invalid")
                self.assertEqual(row["first_revocation_sha256"], notices[1]["original"]["sha256"])
        self.assertEqual(report["queries"][0]["revocation"], "key_revoked")

    def test_other_authority_and_other_receiver(self):
        original = json.loads((self.root / "receiver/selection.json").read_bytes())
        for mode in ("authority", "receiver"):
            with self.subTest(mode=mode):
                selected = deepcopy(original)
                if mode == "authority":
                    selected["status_authority"], selected["recovery_authority"] = selected["recovery_authority"], selected["status_authority"]
                else:
                    selected["receiver"] = "other-receiver"
                self.replace(self.request["selection"], json.dumps(selected).encode())
                result = self.both()
                self.assertEqual([r["outcome"] for r in result["observations"]], ["status_invalid"] * 3)
                self.assertEqual([r["signature"] for r in result["observations"]],
                                 ["invalid" if mode == "authority" else "valid"] * 3)

    def test_missing_and_swapped_originals_are_input_failures(self):
        path = self.root / self.request["notices"][1]["original"]["path"]
        path.write_bytes((self.root / self.request["notices"][2]["original"]["path"]).read_bytes())
        self.both(1)
        path.unlink()
        self.both(1)

    def test_selected_order_time_and_expired_revocation(self):
        # The current rule retains even an expired authentic revocation.
        for entry in self.request["notices"]:
            entry["at"] = 1792713700
        self.save()
        result = self.both()
        self.assertEqual([r["outcome"] for r in result["observations"]], ["status_stale", "key_revoked", "key_revoked"])
        # The recipient order is explicit; the reader does not sort by sequence.
        self.request["notices"] = list(reversed(self.request["notices"]))
        self.save()
        result = self.both()
        self.assertEqual([r["outcome"] for r in result["observations"]], ["status_stale", "key_revoked", "key_revoked"])
        self.request["notices"][1]["at"] -= 1
        self.save()
        self.both(1)

    def test_future_notice_does_not_change_state(self):
        self.request["notices"] = [self.request["notices"][1]]
        self.request["notices"][0]["at"] -= 1
        self.save()
        row = self.both()["observations"][0]
        self.assertEqual((row["signature"], row["outcome"], row["first_revocation_sha256"]),
                         ("valid", "status_invalid", None))

    def test_json_types_duplicates_and_unsafe_paths(self):
        original = self.input.read_bytes()
        variants = [original.replace(b'"at": 1792713600', b'"at": 1792713600.0'),
                    original.replace(b'"at": 1792713600', b'"at": true'),
                    original.replace(b'"at": 1792713600', b'"at": 1792713600, "at": 1792713600'),
                    original.replace(b'"queries": [', b'"unused": true, "queries": [')]
        for raw in variants:
            with self.subTest(raw=sha(raw)):
                self.input.write_bytes(raw)
                self.both(1)
        self.input.write_bytes(original)
        self.request["queries"][0]["role"] = "\U0001f600" * 128
        self.save()
        self.assertEqual(self.both()["queries"][0]["scope"], "outside")
        self.request["queries"][0]["role"] += "x"
        self.save()
        self.both(1)
        self.request = json.loads(original)
        self.request["selection"]["path"] = "../inputs/receiver/selection.json"
        self.save()
        self.both(1)

    def test_nesting_counts_containers_including_empty_arrays(self):
        ref = self.request["notices"][0]["original"]
        self.request["notices"] = self.request["notices"][:1]
        h, _, sig = (self.root / ref["path"]).read_text().split(".")
        for arrays, expected in [(31, "invalid"), (32, "not_checked")]:
            # A changed payload with the old signature reaches signature verification
            # only if the outer object plus these arrays fits the container limit.
            for leaf in ("", "0"):
                body = '{"context":' + "[" * arrays + leaf + "]" * arrays + "}"
                self.replace(ref, ".".join((h, segment(body.encode()), sig)).encode())
                row = self.both()["observations"][0]
                self.assertEqual((row["signature"], row["outcome"]), (expected, "status_invalid"))

    def test_receiver_files_have_the_same_container_limit_and_strict_utf8(self):
        # Keep one reference to the JWK so other pins cannot mask a depth error.
        self.request["queries"] = self.request["queries"][1:2]
        for ref, name in [(self.request["selection"], "policy"),
                          (self.request["queries"][0]["original"], "extra")]:
            original = (self.root / ref["path"]).read_bytes()
            data = json.loads(original)
            nested = []
            for _ in range(30):
                nested = [nested]
            self.replace(ref, json.dumps({**data, name: nested}).encode())
            report = self.both()
            self.assertEqual(report["queries"][0]["revocation"], "unresolved" if name == "extra" else "not_applied")
            self.replace(ref, json.dumps({**data, name: [nested]}).encode())
            self.both(1)
            self.replace(ref, b"\xef\xbb\xbf" + original)
            self.both(1)
            self.replace(ref, original)

    def test_pinned_file_conditions_and_notice_with_trailing_newline(self):
        ref = self.request["notices"][1]["original"]
        path = self.root / ref["path"]
        self.replace(ref, path.read_bytes() + b"\n")
        row = self.both()["observations"][1]
        self.assertEqual((row["signature"], row["outcome"]), ("not_checked", "status_invalid"))
        original_path = ref["path"]
        ref["path"] = str(path)
        self.save()
        self.both(1)
        ref["path"] = original_path
        self.save()
        other = path.with_suffix(".copy")
        os.link(path, other)
        self.both(1)
        path.unlink()
        path.symlink_to(other.name)
        self.both(1)
        path.unlink()
        # A loop must still yield the structured input error on Python 3.11–3.12.
        path.symlink_to(path.name)
        self.both(1)
        path.unlink()
        self.replace(ref, b"x" * (1024 * 1024))
        self.assertEqual(self.both()["observations"][1]["signature"], "not_checked")
        self.replace(ref, b"x" * (1024 * 1024 + 1))
        self.both(1)

    def test_small_originals_do_not_retain_the_file_size_limit(self):
        source = """
import { read } from './replay_common.mjs';
const raw = read(process.argv[1]);
console.log(JSON.stringify([raw.length, raw.buffer.byteLength]));
"""
        path = self.root / self.request["notices"][1]["original"]["path"]
        result = subprocess.check_output([NODE, "--input-type=module", "-e", source, path], cwd=HERE, timeout=15)
        size, retained = json.loads(result)
        self.assertEqual(size, path.stat().st_size)
        self.assertLess(retained, 1024 * 1024)

    def test_node_bounded_reads_with_inaccurate_size_metadata(self):
        script = """
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
import assert from 'node:assert/strict';
import {read} from './replay_common.mjs';
const path = process.argv[1], bytes = fs.readFileSync(path);
const stat = fs.fstatSync, pull = fs.readSync;
fs.readSync = (fd, b, offset, n, pos) => pull(fd, b, offset, Math.min(7, n), pos);
for (const size of [0, bytes.length - 1, bytes.length, bytes.length + 1, 1024 * 1024]) {
  fs.fstatSync = fd => ({...stat(fd), isFile: () => true, size});
  syncBuiltinESMExports();
  const copy = read(path);
  assert.deepEqual(copy, bytes);
  assert.ok(copy.buffer.byteLength < 1024 * 1024);
  assert.throws(() => read(path, bytes.length - 1), /oversized/);
}
let calls = 0;
fs.fstatSync = fd => ({...stat(fd), isFile: () => true, size: calls++ ? bytes.length : 0});
syncBuiltinESMExports();
assert.throws(() => read(path), /size changed/);
"""
        path = self.root / self.request["notices"][1]["original"]["path"]
        subprocess.run([NODE, "--input-type=module", "-e", script, path], cwd=HERE, check=True, timeout=15)

    def test_invalid_later_lookup_precedes_jwk_import_failure(self):
        fault = self.base / "import-fault.mjs"
        fault.write_text("import crypto from 'node:crypto';import {syncBuiltinESMExports} from 'node:module';\n"
                         "const original=crypto.createPublicKey;crypto.createPublicKey=(arg)=>{"
                         "if(arg.format==='jwk')throw new Error('test outage');return original(arg);};"
                         "syncBuiltinESMExports();\n")
        options = ("--import", str(fault))
        self.assertEqual(self.run_reader("node", node_extra=options),
                         {"verified": False, "exit": 2, "error": "verification_unavailable",
                          "reason": "crypto_operation_failed"})
        ref = self.request["queries"][2]["original"]
        data = json.loads((self.root / ref["path"]).read_bytes())
        self.replace(ref, json.dumps({**data, "x": "AA"}).encode())
        self.assertEqual(self.run_reader("node", node_extra=options), self.both(1))

    def test_jwk_constraints_and_invalid_points(self):
        self.request["queries"] = [self.request["queries"][1]]
        ref = self.request["queries"][0]["original"]
        original = json.loads((self.root / ref["path"]).read_bytes())
        for fields, constraint, application in [({"alg": "ES384"}, "incompatible", "not_applied"),
                                              ({"key_ops": []}, "incompatible", "not_applied"),
                                              ({"extra": "uninterpreted"}, "unresolved", "unresolved")]:
            self.replace(ref, json.dumps({**original, **fields}).encode())
            query = self.both()["queries"][0]
            self.assertEqual((query["identity"], query["constraints"], query["revocation"]),
                             ("same", constraint, application))
        for fields in ({"key_ops": None}, {"x": "AA"}, {"x": "A" * 43, "y": "A" * 43},
                       {"d": "private-input-not-supported"}, {"key_ops": ["verify", "verify"]},
                       {"kty": "oct", "k": "AA"}, {"kty": "RSA", "p": "AA"}):
            self.replace(ref, json.dumps({**original, **fields}).encode())
            self.both(1)

    def test_jwk_metadata_survives_unknown_members_and_unsupported_curves(self):
        self.request["queries"] = [self.request["queries"][6]]
        ref = self.request["queries"][0]["original"]
        encryption = json.loads((self.root / ref["path"]).read_bytes())
        unsupported = {"kty": "EC", "crv": "P-384"}
        for material, identity in (({**encryption, "extra": True}, "same"),
                                   ({**unsupported, "alg": "ES384", "use": "enc"}, "unresolved")):
            self.replace(ref, json.dumps(material).encode())
            row = self.both()["queries"][0]
            self.assertEqual((row["identity"], row["constraints"], row["revocation"]),
                             (identity, "incompatible", "not_applied"))
        self.replace(ref, json.dumps(unsupported).encode())
        self.assertEqual(self.both()["queries"][0]["constraints"], "unresolved")
        for change in ({"kid": ""}, {"alg": None}, {"use": 123}, {"key_ops": ["verify", "verify"]}):
            with self.subTest(change=change):
                self.replace(ref, json.dumps({**unsupported, **change}).encode())
                self.both(1)

    def test_unknown_jwk_numbers_use_the_same_finiteness_limit(self):
        self.request["queries"] = [self.request["queries"][1]]
        ref = self.request["queries"][0]["original"]
        raw = (self.root / ref["path"]).read_bytes().rstrip()[:-1]
        for number, code in [(b"1" + b"0" * 308, 0), (b"2" + b"0" * 308, 1),
                             (b"9" * 4300, 1), (b"1e309", 1), (b"1e-99999999999999999999", 0)]:
            with self.subTest(prefix=number[:20]):
                self.replace(ref, raw + b',"extra":[' + number + b']}')
                report = self.both(code)
                if not code:
                    self.assertEqual(report["queries"][0]["revocation"], "unresolved")
                    self.assertEqual(report["observations"][-1]["outcome"], "key_revoked")

    def test_digest_only_cannot_cross_fingerprint_families(self):
        self.request["queries"] = [self.request["queries"][5]]
        ref = self.request["queries"][0]["original"]
        digest = key_hash(json.loads((self.root / "receiver/selection.json").read_bytes())["initial_key"])
        self.replace(ref, json.dumps({"alg": "sha-256", "format": "jwk-thumbprint", "value": digest}).encode())
        row = self.both()["queries"][0]
        self.assertEqual((row["identity"], row["revocation"]), ("unresolved", "unresolved"))

    def test_crypto_outages_are_incomplete_and_recovery_is_identical(self):
        before = self.both()
        empty = self.base / "empty-path"
        empty.mkdir()
        outage = self.run_reader("reference", env={**os.environ, "PATH": str(empty)})
        self.assertEqual(outage, {"exit": 2, "verified": False, "error": "verification_unavailable", "reason": "executable_missing"})
        for code in ("ERR_OSSL_EVP_UNSUPPORTED", "ERR_CRYPTO_UNSUPPORTED_OPERATION", "TEST_OUTAGE"):
            fault = self.base / "fault.mjs"
            fault.write_text("import crypto from 'node:crypto'; import {syncBuiltinESMExports} from 'node:module';\n"
                             "crypto.verify=()=>{const e=new Error('fault');e.code=" + json.dumps(code) + ";throw e;};syncBuiltinESMExports();\n")
            row = self.run_reader("node", node_extra=("--import", str(fault)))
            self.assertEqual(row, {"exit": 2, "verified": False, "error": "verification_unavailable",
                                   "reason": "crypto_operation_failed"})
        self.assertEqual(self.both(), before)
        # Independent input contradictions still win over unavailable signature arithmetic.
        path = self.root / self.request["notices"][1]["original"]["path"]
        path.write_bytes(path.read_bytes() + b"\n")
        self.assertEqual(self.run_reader("reference", env={**os.environ, "PATH": str(empty)})["exit"], 1)
        self.assertEqual(self.run_reader("node", node_extra=("--import", str(fault)))["exit"], 1)

    def test_missing_verdict_is_not_a_bad_signature(self):
        fault = self.base / "no-verdict.mjs"
        fault.write_text("import crypto from 'node:crypto';import {syncBuiltinESMExports} from 'node:module';\n"
                         "crypto.verify=()=>undefined;syncBuiltinESMExports();\n")
        self.assertEqual(self.run_reader("node", node_extra=("--import", str(fault))),
                         {"exit": 2, "verified": False, "error": "verification_unavailable",
                          "reason": "crypto_operation_failed"})

    def test_unexpected_python_reader_failure_is_incomplete(self):
        before = self.both()
        for error in (RuntimeError, TypeError, KeyError):
            with self.subTest(error=error), patch.object(sys, "argv", ["read", str(self.input)]), \
                    redirect_stdout(io.StringIO()) as output:
                def failed(path):
                    raise error("internal failure")
                self.assertEqual(run_reader(failed, "test"), 2)
                self.assertEqual(json.loads(output.getvalue()), {"verified": False, "error": "verification_unavailable",
                                                                "reason": "reader_failed"})
        self.assertEqual(self.both(), before)

    def test_node_runtime_and_unexpected_reader_failures_are_incomplete(self):
        fault = self.base / "reader-fault.mjs"
        for profile, script, manifest in (
                ("es256", "replay_es256.mjs", self.input),
                ("ml-dsa-65", "replay_ml_dsa.mjs", HERE / "fixtures/ml-dsa-replay/input.json")):
            command = [HERE / script, manifest]
            before = read_result(manifest, "node", profile)
            for reason, source in (
                    ("unsupported_runtime", "Object.defineProperty(process.versions,'node',{value:'20.0.0'});"),
                    ("reader_failed", "import fs from 'node:fs';import {syncBuiltinESMExports} from 'node:module';"
                     "fs.lstatSync=()=>{throw new Error('unexpected reader failure');};syncBuiltinESMExports();")):
                with self.subTest(profile=profile, reason=reason):
                    fault.write_text(source)
                    proc = subprocess.run([NODE, "--import", fault, *command], stdout=subprocess.PIPE, timeout=15)
                    self.assertEqual(proc.returncode, 2)
                    self.assertEqual(json.loads(proc.stdout), {"verified": False, "error": "verification_unavailable",
                                                               "reason": reason})
                    self.assertEqual(read_result(manifest, "node", profile), before)

    def test_temporary_io_error_is_incomplete_not_a_bad_original(self):
        output = io.StringIO()
        with patch("read_status_sequence.safe_read", side_effect=OSError(errno.EIO, "test read error")), \
                patch.object(sys, "argv", ["reader", str(self.input)]), redirect_stdout(output):
            code = reference_main()
        expected = {"exit": 2, "verified": False, "error": "verification_unavailable", "reason": "io_failed"}
        self.assertEqual({"exit": code, **json.loads(output.getvalue())}, expected)
        fault = self.base / "read-error.mjs"
        fault.write_text("import fs from 'node:fs';import {syncBuiltinESMExports} from 'node:module';\n"
                         "const open=fs.openSync;fs.openSync=(name,...args)=>{if(name===process.argv[2]){"
                         "const e=new Error('test read error');e.code='EIO';throw e;}return open(name,...args);};"
                         "syncBuiltinESMExports();\n")
        self.assertEqual(self.run_reader("node", node_extra=("--import", str(fault))), expected)
        # A failed stat of a directory is not an attempt to read it as a file.
        real_stat = Path.stat

        def fail_directory(path, *args, **kwargs):
            if path == self.root:
                raise OSError(errno.EIO, "directory I/O", str(path))
            return real_stat(path, *args, **kwargs)

        with patch.object(Path, "stat", fail_directory), patch.object(sys, "argv", ["reader", str(self.input)]), \
                redirect_stdout(io.StringIO()) as output:
            code = reference_main()
        self.assertEqual({"exit": code, **json.loads(output.getvalue())}, expected)
        fault.write_text("""
import fs from 'node:fs';
import {syncBuiltinESMExports} from 'node:module';
fs.statSync = () => { throw Object.assign(new Error('directory I/O'), {code: 'EIO'}); };
syncBuiltinESMExports();
""")
        self.assertEqual(self.run_reader("node", node_extra=("--import", fault)), expected)
        self.assertEqual(self.both()["observations"][-1]["outcome"], "key_revoked")

    def generated(self, specs, *, headers=None, wrong_signers=(), header_encodings=None, payload_encodings=None,
                  raw_payloads=None):
        # Only the signing process sees the disposable private key. No key is saved.
        selected = json.loads((self.root / "receiver/selection.json").read_bytes())
        runtime = key_hash(selected["initial_key"])
        templates = [json.dumps({"context": "@context@", "runtime_key": runtime, "sequence": n + 1,
                                "state": "active", "issued_at": 100, "expires_at": 160, **spec},
                               sort_keys=True, separators=(",", ":")) for n, spec in enumerate(specs)]
        protected = []
        for i in range(len(specs)):
            header = {"alg": "ES256", "kid": "same-label", "typ": "vate-recovery-key-status+jws"}
            if headers:
                header.update(headers[i])
            encoding = header_encodings[i] if header_encodings else "utf-8"
            protected.append(segment(json.dumps(header, ensure_ascii=False).encode(encoding, "surrogatepass")))
        script = """
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
let input='';for await (const c of process.stdin) input+=c;
const {selected,templates,protectedHeaders,encodings,wrong_signers,segments}=JSON.parse(input);
const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
selected.status_authority=publicKey.export({type:'spki',format:'pem'});
const selection=JSON.stringify(selected), context=createHash('sha256').update(selection).digest('hex');
const alternate=generateKeyPairSync('ec',{namedCurve:'prime256v1'}).privateKey;
const notices=templates.map((raw,i)=>{const body=raw.replace('"@context@"',JSON.stringify(context));
const encoding=encodings?.[i]??'utf8';
const bytes=encoding==='utf8-bom'?Buffer.concat([Buffer.from([239,187,191]),Buffer.from(body)]):Buffer.from(body,encoding);
const input=protectedHeaders[i]+'.'+(segments[i] ?? bytes.toString('base64url'));
return input+'.'+sign('sha256',Buffer.from(input),{key:wrong_signers.includes(i)?alternate:privateKey,dsaEncoding:'ieee-p1363'}).toString('base64url');});
process.stdout.write(JSON.stringify({selection,notices}));
"""
        proc = subprocess.run([NODE, "--input-type=module", "-e", script],
                              input=json.dumps({"selected": selected, "templates": templates,
                                                "protectedHeaders": protected, "encodings": payload_encodings,
                                                "segments": {i: segment(b) for i, b in (raw_payloads or {}).items()},
                                                "wrong_signers": list(wrong_signers)}).encode(),
                              capture_output=True, check=True, timeout=30)
        material = json.loads(proc.stdout)
        self.replace(self.request["selection"], material["selection"].encode())
        self.request["notices"], self.request["queries"] = [], []
        for n, text in enumerate(material["notices"]):
            name = f"originals/generated-{n}.jws"
            raw = text.encode()
            (self.root / name).write_bytes(raw)
            self.request["notices"].append({"id": str(n), "at": 110,
                                            "original": {"path": name, "sha256": sha(raw)}})
        self.save()

    def test_signed_historical_encodings_retain_the_original_revocation(self):
        for encoding in ("utf8-bom", "utf16le"):
            with self.subTest(encoding=encoding):
                self.generated([{}, {"state": "revoked"}, {}], payload_encodings=["utf8", encoding, "utf8"])
                rows = self.both()["observations"]
                self.assertEqual([row["signature"] for row in rows], ["valid"] * 3)
                self.assertEqual([row["outcome"] for row in rows], ["active", "key_revoked", "key_revoked"])
                digest = self.request["notices"][1]["original"]["sha256"]
                self.assertEqual([row["first_revocation_sha256"] for row in rows], [None, digest, digest])

    def test_signed_member_names_must_stay_distinct_in_the_report(self):
        # A literal supplementary character and a raw high surrogate followed
        # by an escaped low surrogate can have the same JSON report spelling.
        collision = '{"\U00010000":1,"\ud800\\udc00":2}'
        control = '{"\ud800":1,"values":["\U00010000","\ud800\\udc00"]}'
        raw = {1: collision.encode("utf-16-le", "surrogatepass"),
               2: ('{"nested":[' + collision + ']}').encode("utf-32-be", "surrogatepass"),
               3: control.encode("utf-16-be", "surrogatepass")}
        self.generated([{"state": "revoked"}, {}, {}, {}, {}], raw_payloads=raw)
        for reader in ("reference", "node"):
            with self.subTest(reader=reader):
                report = read_result(self.input, reader)
                self.assertEqual(report["exit"], 0)
                rows = report["observations"]
                self.assertEqual([r["signature"] for r in rows],
                                 ["valid", "not_checked", "not_checked", "valid", "valid"])
                self.assertEqual([r["outcome"] for r in rows],
                                 ["key_revoked", "status_invalid", "status_invalid", "status_invalid", "key_revoked"])
                self.assertEqual(rows[3]["authenticated_payload"]["\ud800"], 1)
                first = self.request["notices"][0]["original"]["sha256"]
                self.assertEqual({r["first_revocation_sha256"] for r in rows}, {first})

    def test_utf16_isolated_labels_still_authenticate_revocations(self):
        encodings = ["utf-16-le", "utf-16-be", "utf-16"] * 2
        labels = ["\ud800"] * 3 + ["\udc00"] * 3
        self.generated([{"state": "revoked"}] * len(labels), headers=[{"kid": label} for label in labels],
                       header_encodings=encodings)
        rows = self.both()["observations"]
        self.assertEqual([r["authenticated_header"]["kid"] for r in rows], labels)
        self.assertTrue(all((r["signature"], r["outcome"]) == ("valid", "key_revoked") for r in rows))

    def test_archived_protected_header_encodings_and_key_labels(self):
        codecs = ["utf-8-sig", "utf-16", "utf-16-be", "utf-16-le", "utf-32", "utf-32-be", "utf-32-le", "utf-8"]
        headers = [{"kid": "鍵🔑"} for _ in codecs]
        headers[-1]["kid"] = "\ud800"
        self.generated([{} for _ in codecs], headers=headers, header_encodings=codecs)
        rows = self.both()["observations"]
        for row, header in zip(rows, headers, strict=True):
            self.assertEqual((row["signature"], row["outcome"]), ("valid", "active"))
            self.assertEqual(row["authenticated_header"]["kid"], header["kid"])

    def test_key_label_length_counts_original_code_points(self):
        # In the archived UTF-8 and UTF-32 forms, two raw surrogate values
        # count separately even if a UTF-16 string could pair them.
        labels = ["\U00010000" * 128, "\U00010000" * 129,
                  "a" * 126 + "\ud800\udc00", "a" * 127 + "\ud800\udc00"]
        headers = [{"kid": label} for label in labels] * 2
        self.generated([{} for _ in headers], headers=headers,
                       header_encodings=["utf-8"] * 4 + ["utf-32-be"] * 4)
        rows = self.both()["observations"]
        self.assertEqual([row["signature"] for row in rows], ["valid", "not_checked"] * 4)

    def test_header_reencoding_without_resigning_and_invalid_byte_sequences(self):
        self.request["notices"] = self.request["notices"][1:2]
        ref = self.request["notices"][0]["original"]
        header, body, sig = (self.root / ref["path"]).read_text().split(".")
        decoded = base64.urlsafe_b64decode(header + "=" * (-len(header) % 4))
        for raw, signature in [(b"\xef\xbb\xbf" + decoded, "invalid"),
                               (b"\xef\xbb\xbf" * 2 + decoded, "not_checked"),
                               (b"\xfe\xff\x00", "not_checked"), (b"\x00\x00\xfe\xff\x00\x11\x00\x00", "not_checked"),
                               (decoded.replace(b'"kid"', b'"ki\xffd"'), "not_checked")]:
            self.replace(ref, ".".join((segment(raw), body, sig)).encode())
            row = self.both()["observations"][0]
            self.assertEqual((row["signature"], row["outcome"]), (signature, "status_invalid"))

    def test_conflicts_stale_sequences_and_first_revocation(self):
        self.generated([{"sequence": 2, "state": "suspended"}, {"sequence": 1}, {"sequence": 2},
                        {"sequence": 3}, {"sequence": 4, "state": "revoked"},
                        {"sequence": 5, "state": "revoked"}, {"sequence": 6}])
        rows = self.both()["observations"]
        self.assertEqual([r["outcome"] for r in rows],
                         ["key_suspended", "status_stale", "status_conflict", "status_conflict",
                          "key_revoked", "key_revoked", "key_revoked"])
        first = self.request["notices"][4]["original"]["sha256"]
        self.assertEqual([r["first_revocation_sha256"] for r in rows[4:]], [first] * 3)

    def test_signed_target_time_and_integer_rules(self):
        self.generated([{"runtime_key": "0" * 64}, {"sequence": True}, {"sequence": 1.0},
                        {"expires_at": 161}, {"issued_at": 111}, {"state": "unknown"},
                        {"sequence": 9007199254740993}, {"sequence": 9007199254740992},
                        {"sequence": 9007199254740991}, {"sequence": 9007199254740990}])
        rows = self.both()["observations"]
        self.assertEqual([r["signature"] for r in rows],
                         ["valid", "valid", "not_checked", "valid", "valid", "valid", "not_checked", "not_checked", "valid", "valid"])
        self.assertEqual([r["outcome"] for r in rows], ["status_invalid"] * 8 + ["active", "status_stale"])

    def test_signed_limits_in_both_readers_and_checker(self):
        # The extra member is authenticated but inapplicable. Count the payload object too.
        nested = 9007199254740991
        for _ in range(31):
            nested = [nested]
        self.generated([{"extra": nested}, {"extra": [nested]}, {"extra": 9007199254740992},
                        {"expires_at": 160}, {"expires_at": 161}])
        report = self.both()
        rows = report["observations"]
        self.assertEqual([(r["signature"], r["outcome"]) for r in rows], [
            ("valid", "status_invalid"), ("not_checked", "status_invalid"), ("not_checked", "status_invalid"),
            ("valid", "active"), ("valid", "status_invalid")])
        report.pop("exit")
        for i, field, value in ((0, "extra", [nested]), (0, "extra", 9007199254740992), (3, "expires_at", 161)):
            with self.subTest(field=field, row=i):
                stale = deepcopy(report)
                stale["observations"][i]["authenticated_payload"][field] = value
                with self.assertRaises(ValueError):
                    validate_report(stale, 0)

    def transferred_readers(self):
        code = self.base / "transferred/reference/runtime-key-recovery"
        code.mkdir(parents=True)
        for name in ("read_status_sequence.py", "replay_es256.mjs", "replay_common.mjs",
                     "recovery.py", "revocation_sample.py",
                     "predecessor.py", "check_recovery_vectors.py"):
            shutil.copyfile(HERE / name, code / name)
        return code

    def copy_sample(self, code):
        sample = HERE.parent / "post-admission-revocation-sample"
        for path in sample.rglob("*.py"):
            target = code.parent / sample.name / path.relative_to(sample)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)

    def test_transfer_without_expected_files_source_journal_or_private_keys(self):
        before = self.both()
        code = self.transferred_readers()
        self.copy_sample(code)
        (self.root / "expected.json").unlink()
        (self.root / "mapping.json").unlink()
        for reader in ("reference", "node"):
            self.assertEqual(self.run_reader(reader, source=code), before)
        for path in self.root.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"PRIVATE KEY", path.read_bytes())

    def test_comparator_missing_sample_is_not_a_difference(self):
        code = self.transferred_readers()
        shutil.copyfile(HERE / "check_status_replay.py", code / "check_status_replay.py")
        for restored in (False, True):
            if restored:
                self.copy_sample(code)
            for reader in ("reference", "node"):
                with self.subTest(reader=reader, restored=restored):
                    out = self.base / (reader + ".json")
                    proc = subprocess.run([sys.executable, "-E", "-s", "-B", code / "check_status_replay.py",
                                           "--reader", reader, "--input", self.input, "--out", out,
                                           "--expectations", self.root / "expected.json"],
                                          cwd=self.base, capture_output=True, timeout=30)
                    self.assertEqual(proc.returncode, 0 if restored else 2, proc.stderr)
                    self.assertFalse(proc.stderr)
                    self.assertEqual(out.exists(), restored)
                    if restored:
                        self.assertIs(json.loads(proc.stdout)["matched"], True)
                    else:
                        self.assertEqual(json.loads(proc.stdout)["error"], "comparison_input_or_reader_failure")

    def test_direct_python_readers_with_incomplete_installation(self):
        code = self.transferred_readers()
        shutil.copyfile(HERE / "read_ml_dsa_approvals.py", code / "read_ml_dsa_approvals.py")
        for restored in (False, True):
            if restored:
                self.copy_sample(code)
            for script in ("read_status_sequence.py", "read_ml_dsa_approvals.py"):
                with self.subTest(script=script, restored=restored):
                    # An invalid input can only be diagnosed once the reader can run.
                    proc = subprocess.run([sys.executable, "-E", "-s", "-B", code / script, "missing.json"],
                                          cwd=self.base, capture_output=True, timeout=20)
                    self.assertEqual(proc.returncode, 1 if restored else 2)
                    self.assertFalse(proc.stderr)
                    expected = ({"verified": False, "error": "invalid_input_or_history"} if restored else
                                {"verified": False, "error": "verification_unavailable", "reason": "reader_failed"})
                    self.assertEqual(json.loads(proc.stdout), expected)

    def test_unsaved_incomplete_read_reports_reader_exit_separately(self):
        args = [sys.executable, "-E", "-s", "-B", HERE / "check_status_replay.py",
                "--reader", "node", "--input", self.input, "--expectations"]
        failure = {"exit": 2, "verified": False, "error": "verification_unavailable", "reason": "executable_missing"}
        absent = self.base / "absent.json"
        dump(absent, {"selected-sequence": failure})
        env = dict(os.environ, PATH=str(self.base))
        for expected, match in ((absent, True), (self.root / "expected.json", False)):
            result = subprocess.run([*args, expected], env=env, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0 if match else 1)
            self.assertEqual(json.loads(result.stdout), {"matched": match, "cases": 1,
                                                       "different_cases": [] if match else ["selected-sequence"]})
            self.assertEqual(json.loads(result.stderr), {"reader": failure})

    def test_normal_comparison_cli_and_recipient_difference(self):
        args = [sys.executable, "-E", "-s", "-B", str(HERE / "check_status_replay.py"),
                "--input", str(self.input), "--expectations", str(self.root / "expected.json")]
        for reader in ("reference", "node"):
            out = self.base / (reader + "-results.json")
            result = subprocess.run([*args, "--reader", reader, "--out", str(out)], capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout)
            self.assertEqual(json.loads(out.read_bytes()), json.loads((self.root / "expected.json").read_bytes()))
        out = self.base / "node-results.json"
        out.write_bytes(b"preserve")
        result = subprocess.run([*args, "--reader", "node", "--out", str(out)], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(out.read_bytes(), b"preserve")
        expected = json.loads((self.root / "expected.json").read_bytes())
        expected["selected-sequence"]["observations"][2]["first_revocation_sha256"] = None
        dump(self.root / "expected.json", expected)
        result = subprocess.run([*args, "--reader", "node"], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["different_cases"], ["selected-sequence"])

    def test_before_issue_example_through_comparison_cli(self):
        python = [sys.executable, "-E", "-s", "-B"]
        prepare = [*python, HERE / "prepare_replay_control.py", "--profile", "es256", self.root]
        chosen = self.root / "before-issue-input.json"
        expected = self.root / "before-issue-expected.json"
        baseline = json.loads((self.root / "expected.json").read_bytes())
        subprocess.run(prepare, check=True, timeout=15)
        self.request["notices"][0]["at"] -= 1
        self.assertEqual(json.loads(chosen.read_bytes()), self.request)
        for reader in ("reference", "node"):
            out = self.base / (reader + ".json")
            cmd = [*python, HERE / "check_status_replay.py", "--reader", reader, "--input", chosen,
                   "--expectations", expected, "--out", out]
            summary = subprocess.check_output(cmd, timeout=30)
            self.assertIs(json.loads(summary)["matched"], True)
            actual = json.loads(out.read_bytes())
            self.assertEqual(compare(baseline, actual), ["selected-sequence"])
            rows = actual["selected-sequence"]["observations"]
            self.assertEqual([r["signature"] for r in rows], ["valid"] * 3)
            self.assertEqual([r["outcome"] for r in rows], ["status_invalid", "key_revoked", "key_revoked"])
            self.assertEqual(rows[0]["at"] + 1, rows[0]["authenticated_payload"]["issued_at"])
            self.assertEqual(rows[2]["first_revocation_sha256"], rows[1]["original_sha256"])

    def test_control_preserves_existing_files_and_refuses_a_different_baseline(self):
        cmd = [sys.executable, "-E", "-s", "-B", HERE / "prepare_replay_control.py", "--profile", "es256", self.root]
        chosen = self.root / "before-issue-input.json"
        expected = self.root / "before-issue-expected.json"

        def refused(reason):
            proc = subprocess.run(cmd, capture_output=True, timeout=15)
            self.assertEqual(proc.returncode, 2)
            self.assertIn(reason, proc.stderr)

        for path, other in ((chosen, expected), (expected, chosen)):
            path.write_bytes(b"keep")
            refused(b"fresh copy")
            self.assertFalse(other.exists())
            self.assertEqual(path.read_bytes(), b"keep")
            path.unlink()
            path.symlink_to("absent")
            refused(b"fresh copy")
            self.assertTrue(path.is_symlink())
            self.assertFalse((self.root / "absent").exists())
            self.assertFalse(other.exists())
            path.unlink()
        self.request["notices"][0]["at"] += 1
        self.save()
        refused(b"does not match")
        # Even a mutually consistent pair may have a different initial observation time.
        base = self.root / "expected.json"
        report = json.loads(base.read_bytes())
        report["selected-sequence"]["input_sha256"] = sha(self.input.read_bytes())
        report["selected-sequence"]["observations"][0]["at"] += 1
        dump(base, report)
        refused(b"unmodified")
        self.assertFalse(chosen.exists())
        self.assertFalse(expected.exists())

    def test_control_second_output_failure_allows_retry(self):
        expected = self.root / "before-issue-expected.json"
        first = self.root / "before-issue-input.json"
        real_open = Path.open

        def fail_second(path, mode="r", *args, **kwargs):
            if path == expected and mode == "xb":
                raise OSError("test failure")
            return real_open(path, mode, *args, **kwargs)

        with patch.object(Path, "open", fail_second), self.assertRaises(OSError):
            prepare(self.root, "es256")
        self.assertFalse(first.exists())
        self.assertFalse(expected.exists())
        prepare(self.root, "es256")
        self.assertEqual(json.loads(expected.read_bytes())["selected-sequence"]["input_sha256"],
                         sha(first.read_bytes()))

    def test_output_binds_selected_values_and_authenticated_originals(self):
        result = self.both()
        selected = json.loads((self.root / "receiver/selection.json").read_bytes())
        self.assertEqual(result["status_authority_spki_sha256"], key_hash(selected["status_authority"]))
        self.assertNotEqual(result["status_authority_spki_sha256"], result["runtime_spki_sha256"])
        self.assertEqual(result["operation_authorization"], "not_evaluated")
        for row, entry in zip(result["observations"], self.request["notices"]):
            raw = (self.root / entry["original"]["path"]).read_text().split(".")
            unpack = lambda part: json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
            self.assertEqual(row["at"], entry["at"])
            self.assertEqual(row["authenticated_header"], unpack(raw[0]))
            self.assertEqual(row["authenticated_payload"], unpack(raw[1]))
        for row, entry in zip(result["queries"], self.request["queries"]):
            self.assertEqual((row["format"], row["selected_role"], row["selected_context_sha256"]),
                             (entry["format"], entry["role"], entry["context"]))

    def test_one_authenticated_predicate_at_a_time(self):
        changes = [("context", "0" * 64), ("runtime_key", "0" * 64), ("sequence", 0),
                   ("state", "unrecognized"), ("issued_at", 111), ("expires_at", 161)]
        self.generated([{"sequence": 1}] + [{"sequence": 1, key: value} for key, value in changes])
        rows = self.both()["observations"]
        self.assertEqual(rows[0]["outcome"], "active")
        for row, (key, value) in zip(rows[1:], changes):
            self.assertEqual((row["signature"], row["outcome"], row["first_revocation_sha256"]),
                             ("valid", "status_invalid", None))
            baseline, changed = rows[0]["authenticated_payload"], row["authenticated_payload"]
            self.assertEqual({k for k in baseline if baseline[k] != changed[k]}, {key})
            self.assertEqual(changed[key], value)
            self.assertEqual(row["at"], rows[0]["at"])
            self.assertEqual(row["authenticated_header"], rows[0]["authenticated_header"])

    def test_selected_clock_has_distinct_adoption_and_freshness_roles(self):
        entries = deepcopy(self.request["notices"])
        for entry, issued, expires, outcomes in [
            (entries[0], 1792713600, 1792713660, ["status_invalid", "active", "status_stale"]),
            (entries[1], 1792713601, 1792713661, ["status_invalid", "key_revoked", "key_revoked"])]:
            retained = None
            for at, expected in zip((issued - 1, issued, expires), outcomes):
                self.request["notices"] = [{**entry, "at": at}]
                self.request["queries"] = []
                self.save()
                row = self.both()["observations"][0]
                self.assertEqual((row["at"], row["signature"], row["outcome"]), (at, "valid", expected))
                same = {k: row[k] for k in ("original_sha256", "authenticated_header", "authenticated_payload")}
                if retained is not None:
                    self.assertEqual(same, retained)
                retained = same
                self.assertEqual(row["first_revocation_sha256"],
                                 entry["original"]["sha256"] if expected == "key_revoked" else None)

    def test_order_selects_first_revocation_but_labels_do_not(self):
        self.generated([{"state": "revoked"}, {"state": "revoked"}, {}])
        original = deepcopy(self.request["notices"])
        before = self.both()
        self.assertTrue(all(r["first_revocation_sha256"] == original[0]["original"]["sha256"]
                            for r in before["observations"]))
        self.request["notices"] = [original[1], original[0], original[2]]
        self.save()
        after = self.both()
        self.assertEqual([r["outcome"] for r in after["observations"]], ["key_revoked"] * 3)
        self.assertTrue(all(r["first_revocation_sha256"] == original[1]["original"]["sha256"]
                            for r in after["observations"]))
        for i, row in enumerate(self.request["notices"]):
            row["id"] = "label-" + str(i)
        self.save()
        labelled = self.both()
        for a, b in zip(after["observations"], labelled["observations"]):
            self.assertEqual({k: v for k, v in a.items() if k != "id"}, {k: v for k, v in b.items() if k != "id"})

    def test_kid_does_not_select_authority_or_replace_first_original(self):
        self.generated([{"sequence": 1, "state": "revoked"}] * 3,
                       headers=[{}, {"kid": "another-label"}, {}], wrong_signers=(2,))
        rows = self.both()["observations"]
        self.assertEqual([r["signature"] for r in rows], ["valid", "valid", "invalid"])
        self.assertEqual([r["outcome"] for r in rows], ["key_revoked", "key_revoked", "status_invalid"])
        self.assertEqual(rows[0]["authenticated_payload"], rows[1]["authenticated_payload"])
        self.assertNotEqual(rows[0]["authenticated_header"]["kid"], rows[1]["authenticated_header"]["kid"])
        self.assertNotEqual(rows[0]["original_sha256"], rows[1]["original_sha256"])
        self.assertTrue(all(r["first_revocation_sha256"] == rows[0]["original_sha256"] for r in rows))
        self.assertIsNone(rows[2]["authenticated_header"])
        self.assertIsNone(rows[2]["authenticated_payload"])

    def test_query_role_context_and_use_are_separate_from_key_identity(self):
        chosen = deepcopy(self.request["queries"][1])
        self.request["queries"] = [deepcopy(chosen)]
        self.save()
        baseline = self.both()
        selection = json.loads((self.root / self.request["selection"]["path"]).read_bytes())
        self.assertEqual(baseline["queries"][0]["selected_role"], "runtime")
        for field, value, scope in [("role", "status_authority", "outside"),
                                    ("role", selection["runtime"], "outside"), ("context", "0" * 64, "outside"),
                                    ("context", None, "unresolved"), ("role", None, "unresolved")]:
            self.request["queries"] = [{**chosen, field: value}]
            self.save()
            result = self.both()
            query = result["queries"][0]
            self.assertEqual(result["observations"], baseline["observations"])
            self.assertEqual((query["identity"], query["scope"], query["constraints"]), ("same", scope, "compatible"))
            self.assertEqual(query["original_sha256"], baseline["queries"][0]["original_sha256"])
            self.assertEqual(query["revocation"], "unresolved" if value is None else "not_applied")
        self.request["queries"] = [deepcopy(chosen)]
        ref = self.request["queries"][0]["original"]
        jwk = json.loads((self.root / ref["path"]).read_bytes())
        self.replace(ref, json.dumps({**jwk, "use": "enc"}).encode())
        result = self.both()
        query = result["queries"][0]
        self.assertEqual((query["identity"], query["scope"], query["constraints"], query["revocation"]),
                         ("same", "same", "incompatible", "not_applied"))
        for key in ("spki_sha256", "jwk_thumbprint_sha256"):
            self.assertEqual(query[key], baseline["queries"][0][key])
        self.assertEqual(result["observations"], baseline["observations"])

    def test_format_refusal_has_no_authenticated_data_or_operation_permission(self):
        self.generated([{"state": "revoked"}], headers=[{"typ": "another-notice+jws"}])
        report = self.both()
        row = report["observations"][0]
        self.assertEqual((report["verified"], report["operation_authorization"], row["signature"], row["outcome"]),
                         (True, "not_evaluated", "not_checked", "status_invalid"))
        self.assertIsNone(row["authenticated_header"])
        self.assertIsNone(row["authenticated_payload"])
        self.assertIsNone(row["first_revocation_sha256"])

    def test_midstream_outage_emits_no_partial_facts_and_restores(self):
        before = self.both()
        wrapper_dir = self.base / "crypto-wrapper"
        wrapper_dir.mkdir()
        counter = self.base / "signature-count"
        real = shutil.which("openssl")
        wrapper = wrapper_dir / "openssl"
        wrapper.write_text("#!" + sys.executable + "\n" +
                           "import os,sys\nfrom pathlib import Path\n" +
                           "p=Path(" + repr(str(counter)) + ")\n" +
                           "if sys.argv[1:2]==['pkeyutl']:\n" +
                           " n=int(p.read_text())+1 if p.exists() else 1\n p.write_text(str(n))\n" +
                           " if n==3:sys.exit(75)\n" +
                           "os.execv(" + repr(real) + ", [" + repr(real) + ",*sys.argv[1:]])\n")
        wrapper.chmod(0o700)
        report = self.run_reader("reference", env={**os.environ, "PATH": str(wrapper_dir) + os.pathsep + os.environ["PATH"]})
        self.assertEqual(counter.read_text(), "3")
        self.assertEqual(report, {"exit": 2, "verified": False, "error": "verification_unavailable", "reason": "process_failed"})
        for code in ("TEST_OUTAGE", "ERR_OSSL_EVP_UNSUPPORTED", "ERR_CRYPTO_UNSUPPORTED_OPERATION"):
            fault = self.base / "midstream.mjs"
            fault.write_text("import crypto from 'node:crypto';import {syncBuiltinESMExports} from 'node:module';\n"
                             "const original=crypto.verify;let calls=0;crypto.verify=(...args)=>{if(++calls===3){"
                             "const e=new Error('injected outage');e.code=" + json.dumps(code) + ";throw e;}"
                             "return original(...args);};syncBuiltinESMExports();\n")
            report = self.run_reader("node", node_extra=("--import", str(fault)))
            self.assertEqual(report, {"exit": 2, "verified": False, "error": "verification_unavailable",
                                      "reason": "crypto_operation_failed"})
        self.assertEqual(self.both(), before)

    def test_comparison_rejects_structural_only_or_mislabelled_report(self):
        good = self.both()
        good.pop("exit")
        validate_report(good, 0)
        unavailable = {"verified": False, "error": "algorithm_unsupported", "algorithm": "ES256"}
        validate_report(unavailable, 2)
        with self.assertRaises(ValueError):
            validate_report(unavailable, 2, "ml-dsa-65")
        absent_auth = deepcopy(good)
        absent_auth["observations"][0]["authenticated_payload"] = None
        unverified_auth = deepcopy(good)
        unverified_auth["observations"][0]["signature"] = "invalid"
        permission = deepcopy(good)
        permission["operation_authorization"] = "allow"
        reports = [(0, {"verified": True}), (0, absent_auth), (0, unverified_auth), (0, permission),
                   (2, {"verified": False, "error": "verification_unavailable", "reason": "timeout", "observations": []})]
        for section in ("observations", "queries"):
            duplicate = deepcopy(good)
            duplicate[section][1]["id"] = duplicate[section][0]["id"]
            reports.append((0, duplicate))
        unordered = deepcopy(good)
        unordered["observations"][1]["at"] = unordered["observations"][0]["at"] - 1
        reports.append((0, unordered))
        for section, index, digest in [("observations", 1, None), ("observations", 2, "0" * 64),
                                       ("queries", 0, None), ("queries", 2, "0" * 64)]:
            inconsistent = deepcopy(good)
            inconsistent[section][index]["first_revocation_sha256"] = digest
            reports.append((0, inconsistent))
        for code, report in reports:
            completed = subprocess.CompletedProcess([], code, json.dumps(report).encode(), b"")
            with patch("check_status_replay.subprocess.run", return_value=completed), self.assertRaises(ValueError):
                read_result(self.input, "reference")
        # Even an expectation tailored to a bare verified flag cannot make it a valid reader report.
        fake_dir = self.base / "fake-node"
        fake_dir.mkdir()
        fake = fake_dir / "node"
        fake.write_text("#!" + sys.executable + "\nprint(" + repr(json.dumps({"verified": True})) + ")\n")
        fake.chmod(0o700)
        expected = self.base / "structural-only-expected.json"
        dump(expected, {"selected-sequence": {"exit": 0, "verified": True}})
        run = subprocess.run([sys.executable, "-E", "-s", "-B", str(HERE / "check_status_replay.py"),
                              "--input", str(self.input), "--reader", "node", "--expectations", str(expected)],
                             env={**os.environ, "PATH": str(fake_dir) + os.pathsep + os.environ["PATH"]},
                             capture_output=True, timeout=30)
        self.assertEqual(run.returncode, 2)
        self.assertEqual(json.loads(run.stdout)["error"], "comparison_input_or_reader_failure")

    def test_documented_unsupported_example_in_results_only_comparison(self):
        section = (HERE / "STATUS-REPLAY.md").read_text().split("## Supply your own expectations")[1]
        supplied = self.base / "external.json"
        supplied.write_text(section.split("```json\n")[1].split("```")[0])
        expectation = self.base / "chosen.json"
        for algorithm, exit_code in (("ES256", 0), ("ML-DSA-65", 1)):
            dump(expectation, {"selected-sequence": {"exit": 2, "verified": False,
                                                      "error": "algorithm_unsupported", "algorithm": algorithm}})
            p = subprocess.run([sys.executable, "-E", "-s", "-B", HERE / "check_recovery_vectors.py",
                                "--results", supplied, "--expectations", expectation], capture_output=True, timeout=15)
            self.assertEqual(p.returncode, exit_code)
            self.assertEqual(json.loads(p.stdout)["matched"], exit_code == 0)

    def test_completed_report_must_describe_the_chosen_manifest(self):
        for profile, fixture, name in (("es256", "status-replay", "expected.json"),
                                       ("ml-dsa-65", "ml-dsa-replay", "expected-supported.json")):
            root = HERE / "fixtures" / fixture
            original = json.loads((root / "input.json").read_bytes())
            report = next(iter(json.loads((root / name).read_bytes()).values()))
            report.pop("exit")
            # Even a refreshed input digest cannot make the old rows describe these choices.
            changed = self.base / "another.json"
            if profile == "es256":
                changes = [(("queries", 0, "role"), "status_authority", "wrong lookup selection"),
                           (("queries", 0, "context"), None, "wrong lookup selection"),
                           (("notices", 0, "at"), original["notices"][0]["at"] - 1, "wrong observation time")]
            else:
                a, b, *rest = original["notices"]
                changes = [(("notices",), [b, a, *rest], "wrong statement"),
                           (("notices", 0, "target"), "replacement", "wrong status target"),
                           (("approvals", 1, "at"), original["approvals"][1]["at"] + 1, "wrong observation time"),
                           (("store_id",), "00000000-0000-4000-8000-000000000001", "wrong approval selection")]
            for path, value, reason in changes:
                selected = deepcopy(original)
                target = selected
                for part in path[:-1]:
                    target = target[part]
                target[path[-1]] = value
                dump(changed, selected)
                for refresh in (False, True):
                    reply = dict(report, input_sha256=sha(changed.read_bytes())) if refresh else report
                    stale = subprocess.CompletedProcess([], 0, json.dumps(reply).encode(), b"")
                    with self.subTest(path=path, refresh=refresh), \
                            patch("check_status_replay.subprocess.run", return_value=stale), \
                            self.assertRaisesRegex(ValueError, reason if refresh else "different manifest"):
                        read_result(changed, "reference", profile)

    def test_report_rejects_inconsistent_applications_and_queries(self):
        good = self.both()
        good.pop("exit")
        for changes in ({"revocation": "not_applied", "first_revocation_sha256": None},
                        {"revocation": "unresolved", "first_revocation_sha256": None},
                        {"spki_sha256": "0" * 64}, {"selected_role": "status_authority"},
                        {"selected_context_sha256": None}, {"jwk_thumbprint_sha256": "0" * 64}):
            report = deepcopy(good)
            report["queries"][0].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_report(report, 0)
        for index, changes in ((0, {"state": "revoked"}), (0, {"sequence": True}),
                               (1, {"sequence": 0}), (1, {"unexpected": 1}),
                               (1, {"issued_at": good["observations"][1]["at"] + 1}),
                               (2, {"context": "0" * 64}), (2, {"runtime_key": "0" * 64})):
            report = deepcopy(good)
            report["observations"][index]["authenticated_payload"].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_report(report, 0)

    def test_authenticated_but_inapplicable_payload_still_requires_signed_json(self):
        report = self.both()
        report.pop("exit")
        row = report["observations"][0]
        row["outcome"] = "status_invalid"
        nested = 9007199254740991
        for _ in range(31):
            nested = [nested]
        # An extra member makes the statement inapplicable, even with a valid signature.
        row["authenticated_payload"]["extra"] = nested
        validate_report(report, 0)
        for value in ([nested], 9007199254740992, -9007199254740992, 1.0):
            row["authenticated_payload"]["extra"] = value
            with self.assertRaises(ValueError):
                validate_report(report, 0)

    def test_query_ids_are_separate_and_observation_times_can_tie(self):
        self.request["queries"][0]["id"] = self.request["notices"][0]["id"]
        self.request["notices"][0]["at"] = self.request["notices"][1]["at"]
        self.save()
        self.assertEqual(self.both()["queries"][0]["revocation"], "key_revoked")


if __name__ == "__main__":
    unittest.main()

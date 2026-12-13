"""Recipient-chosen expectations, zero-output contrast and transfer without signer keys."""
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from check_recovery_vectors import compare, read_vectors
from run_recovery_contrast import run
from contract import decode, encode, sha, unb64
from migration_fixture import ml_dsa_test_capability
from test_pq_recovery import openssl_outage

HERE = Path(__file__).resolve().parent
FIXED = HERE / "fixtures/recovery-comparison"
CAPABLE = ml_dsa_test_capability() == "supported"


def copy_vectors(destination):
    """Copy the fixed bytes into a writable test tree, including from a read-only archive."""
    for source in FIXED.rglob("*"):
        if source.is_file():
            target = destination / source.relative_to(FIXED)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)


class FixedRecoveryVectors(unittest.TestCase):
    def test_fixed_inputs_match_recipient_selected_expectations(self):
        expected_file = FIXED / ("expected-supported.json" if CAPABLE else "expected-unsupported.json")
        with tempfile.TemporaryDirectory() as tmp:
            moved = Path(tmp) / "recipient inputs"
            shutil.copytree(FIXED, moved)
            expected = json.loads(expected_file.read_bytes())
            self.assertEqual(compare(expected, read_vectors(moved)), [])
            before = {p.relative_to(moved): sha(p.read_bytes()) for p in moved.rglob("*") if p.is_file()}
            directories = [moved, *(p for p in moved.rglob("*") if p.is_dir())]
            try:
                for path in before:
                    (moved / path).chmod(0o444)
                for path in directories:
                    path.chmod(0o555)
                cmd = [sys.executable, "-E", "-s", "-B", HERE / "check_recovery_vectors.py",
                       "--vectors", moved, "--expectations", expected_file]
                report = subprocess.run(cmd, cwd=tmp, capture_output=True, check=True, timeout=120)
                self.assertEqual(decode(report.stdout), {"matched": True, "cases": 7, "different_cases": []})
                self.assertEqual({p.relative_to(moved): sha(p.read_bytes()) for p in moved.rglob("*") if p.is_file()},
                                 before)
            finally:
                for path in directories:
                    path.chmod(0o700)

    @unittest.skipUnless(CAPABLE, "ML-DSA-65 required")
    def test_fixed_outage_and_restoration_never_hide_swapped_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = openssl_outage(root, "pkey", "-pubin")
            cmd = [sys.executable, "-E", "-s", "-B", HERE / "check_recovery_vectors.py",
                   "--vectors", FIXED, "--expectations"]
            for mode, environment in (("key-outage", env), ("supported", os.environ)):
                result = subprocess.run([*cmd, FIXED / ("expected-" + mode + ".json")],
                                        env=environment, capture_output=True, cwd=root)
                self.assertEqual(result.returncode, 0, result.stdout or result.stderr)
                self.assertEqual(json.loads(result.stdout), {"matched": True, "cases": 7, "different_cases": []})

    def test_checkpoint_selection_bytes_and_file_identity_after_transfer(self):
        case = FIXED / "refused"
        own = case / "receiver/journal.checkpoint.json"
        other = FIXED / "accepted-unknown/receiver/journal.checkpoint.json"
        command = [sys.executable, "-E", "-s", "-B", HERE / "read_journal.py",
                   case / "provider/journal.jsonl", "--selection", case / "receiver/selection.json", "--checkpoint"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copied, changed, linked = (root / name for name in ("copy", "changed", "link"))
            shutil.copyfile(own, copied)
            pin = decode(copied.read_bytes())
            pin["journal_sha256"] = decode(other.read_bytes())["journal_sha256"]
            changed.write_bytes(json.dumps(pin).encode())

            def read(path, env):
                result = subprocess.run([*command, path], cwd=root, env=env, capture_output=True, timeout=30)
                self.assertEqual(result.stderr, b"")
                return result.returncode, decode(result.stdout).get("detail")

            stopped = {**os.environ, "PATH": str(root)}
            self.assertEqual(read(copied, os.environ), (0 if CAPABLE else 2, None))
            self.assertEqual(read(copied, stopped), (2, None))
            linked.hardlink_to(copied)
            for env in (os.environ, stopped):
                self.assertEqual(read(other, env), (1, "invalid receiver checkpoint"))
                self.assertEqual(read(changed, env), (1, "history differs from selected checkpoint"))
                self.assertEqual(read(linked, env), (1, "unsafe or oversized file"))
            linked.unlink()
            self.assertEqual(read(copied, os.environ), (0 if CAPABLE else 2, None))

    def test_comparison_uses_the_recipients_values_and_types(self):
        expected = json.loads((FIXED / "expected-supported.json").read_bytes())
        for mutate in (lambda r: r["refused"].update(acceptance_count=2),
                       lambda r: r["accepted-unknown"].update(operation_outcome="effect_observed"),
                       lambda r: r["refused"].update(acceptance_count=True),
                       lambda r: r["refused"].update(first_receipt_sha256="0" * 64),
                       lambda r: r.pop("wrong-checkpoint")):
            actual = deepcopy(expected)
            mutate(actual)
            self.assertTrue(compare(expected, actual))

    def test_modified_original_does_not_become_a_new_expected_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            moved = Path(tmp) / "inputs"
            copy_vectors(moved)
            original = moved / "refused/provider/journal.jsonl"
            original.write_bytes(original.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "fixed input digest mismatch"):
                read_vectors(moved)

    def cli(self, expected, actual, root, *extra):
        wanted, results = root / "wanted.json", root / "actual.json"
        wanted.write_text(expected, encoding="utf-8")
        results.write_text(actual, encoding="utf-8")
        process = subprocess.run([sys.executable, "-E", "-s", "-B", HERE / "check_recovery_vectors.py",
                                  "--expectations", wanted, "--results", results, *extra],
                                 capture_output=True, timeout=30)
        self.assertEqual(process.stderr, b"")
        return process.returncode, json.loads(process.stdout)

    def test_comparison_cli_rejects_ambiguous_and_non_json_numbers(self):
        valid = '{"case":{"accepted":1}}'
        invalid = ('{"case":{"accepted":2},"case":{"accepted":1}}',
                   '{"case":{"accepted":2,"accepted":1}}',
                   *('{"case":{"accepted":' + value + '}}' for value in
                     ("NaN", "Infinity", "-Infinity", "1e999")),
                   '[]', '1', '{"case":[]}')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for text in invalid:
                # Neither side may redefine JSON, including when both sides agree.
                for expected, actual in ((valid, text), (text, valid), (text, text)):
                    with self.subTest(text=text, expected=expected == text, actual=actual == text):
                        output = root / "observed.json"
                        code, report = self.cli(expected, actual, root, "--out", output)
                        self.assertEqual(code, 2)
                        self.assertEqual(report["error"], "comparison_input_or_reader_failure")
                        self.assertFalse(output.exists())
            self.assertEqual(self.cli(valid, valid, root)[0], 0)
            self.assertEqual(self.cli(valid, '{"case":{"accepted":2}}', root)[0], 1)
            # Finite JSON numbers retain their original typed comparison semantics.
            self.assertEqual(self.cli(valid, '{"case":{"accepted":1.0}}', root)[0], 1)

    def test_custom_decimal_comparison_and_observed_output_preserve_precision(self):
        def results(value):
            return '{"case":{"items":[{"value":' + value + '}]}}'

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for wanted, observed, code in (
                ("0.1", "0.10000000000000001", 1), ("0.0", "1e-400", 1),
                ("1.0", "1.00000000000000000000000000000000001", 1),
                ("1.0", "1.00", 0), ("0.1", "1e-1", 0), ("1", "1e0", 1),
                ("true", "1", 1), ('"0.1"', "0.1", 1), ("-0.0", "0.0", 1),
            ):
                with self.subTest(wanted=wanted, observed=observed):
                    output = root / "observed.json"
                    output.unlink(missing_ok=True)
                    actual = results(observed)
                    exit_code, report = self.cli(results(wanted), actual, root, "--out", output)
                    self.assertEqual(exit_code, code)
                    self.assertEqual(report["different_cases"], ["case"] if code else [])
                    self.assertEqual(output.read_bytes(), actual.encode("utf-8"))
                    self.assertEqual(self.cli(results(wanted), output.read_text(), root)[0], code)

    def test_comparison_requires_at_least_one_case_and_a_result_in_every_row(self):
        valid = '{"case":{"accepted":false}}'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for empty in ('{}', '{"case":{}}', '{"case":{"accepted":false},"another":{}}'):
                for expected, actual in ((empty, empty), (empty, valid), (valid, empty)):
                    with self.subTest(expected=expected, actual=actual):
                        output = root / "observed.json"
                        output.unlink(missing_ok=True)
                        code, report = self.cli(expected, actual, root, "--out", output)
                        self.assertEqual(code, 2)
                        self.assertEqual(report["error"], "comparison_input_or_reader_failure")
                        self.assertFalse(output.exists())
            self.assertEqual(self.cli(valid, valid, root)[0], 0)
            code, report = self.cli('{"case":{"accepted":false},"another":{"exit":0}}', valid, root)
            self.assertEqual((code, report["different_cases"]), (1, ["another"]))

    def test_malformed_manifest_has_a_structured_input_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            moved = Path(tmp) / "inputs"
            copy_vectors(moved)
            original = json.loads((moved / "manifest.json").read_bytes())
            mutations = (lambda m: m.update(files=[]), lambda m: m.update(cases={}),
                         lambda m: m["cases"].append(deepcopy(m["cases"][0])),
                         lambda m: m["cases"][0].update(unrecognized=True),
                         lambda m: m["cases"][0].update(inputs=[]),
                         lambda m: m["cases"][0]["inputs"].update(journal=[]))
            for mutate in mutations:
                manifest = deepcopy(original)
                mutate(manifest)
                (moved / "manifest.json").write_text(json.dumps(manifest))
                result = subprocess.run([sys.executable, "-E", "-s", "-B", HERE / "check_recovery_vectors.py",
                                         "--vectors", moved, "--expectations", FIXED / "expected-supported.json"],
                                        capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 2, result.stdout or result.stderr)
                self.assertEqual(json.loads(result.stdout)["error"], "comparison_input_or_reader_failure")
                self.assertEqual(result.stderr, b"")

    def test_inventoried_observations_and_journal_lines_require_valid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            moved = Path(tmp) / "inputs"
            copy_vectors(moved)
            manifest = json.loads((moved / "manifest.json").read_bytes())
            for name, raw in (("refused/operator-observations.json", b'{"files":0,"files":1}'),
                              ("additional.jsonl", b'{"files":0}\n{"files":NaN}\n')):
                with self.subTest(name=name):
                    (moved / name).write_bytes(raw)
                    changed = {**manifest, "files": {**manifest["files"], name: sha(raw)}}
                    (moved / "manifest.json").write_text(json.dumps(changed))
                    result = subprocess.run([sys.executable, "-E", "-s", "-B", HERE / "check_recovery_vectors.py",
                                             "--vectors", moved, "--expectations", FIXED / "expected-supported.json"],
                                            capture_output=True, timeout=30)
                    self.assertEqual(result.returncode, 2, result.stdout or result.stderr)
                    self.assertEqual(json.loads(result.stdout)["error"], "comparison_input_or_reader_failure")
                    self.assertIn("JSON", json.loads(result.stdout)["detail"])
                    if (FIXED / name).is_file():
                        shutil.copyfile(FIXED / name, moved / name)

    def test_fixed_pair_submits_identical_work_even_on_refusal(self):
        manifest = json.loads((FIXED / "manifest.json").read_bytes())
        mapping = json.loads((FIXED / "mapping.json").read_bytes())
        cases = {c["id"]: c for c in manifest["cases"]}
        operations = set()
        for name in ("refused", "accepted-unknown"):
            case = cases[name]
            path = FIXED / case["inputs"]["journal"]
            submitted = [e["input"]["operation"] for e in map(decode, path.read_bytes().splitlines())
                         if e["kind"] == "submit"]
            self.assertEqual(len(submitted), 8)
            for operation in submitted:
                self.assertEqual(operation["operation_key"], case["operation_key"])
                raw = encode(operation)
                self.assertEqual(sha(raw), mapping[name]["operation_sha256"])
                operations.add(raw)
        self.assertEqual(len(operations), 1)

    def test_out_requires_a_new_file_even_on_a_comparison_difference(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "observed.json"
            expected = FIXED / "expected-supported.json"
            cmd = [sys.executable, "-E", "-s", "-B", HERE / "check_recovery_vectors.py",
                   "--expectations", expected, "--out", output, "--results"]
            subprocess.run([*cmd, expected], check=True, capture_output=True)
            for supplied in (expected, FIXED / "expected-unsupported.json"):
                result = subprocess.run([*cmd, supplied], capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stdout)["error"], "comparison_input_or_reader_failure")
                self.assertEqual(output.read_bytes(), expected.read_bytes())

    def test_mapping_must_describe_the_originals_even_with_updated_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            moved = Path(tmp) / "inputs"
            copy_vectors(moved)
            original = json.loads((moved / "mapping.json").read_bytes())
            mutations = (lambda m: m["refused"].update(registration_event=18),
                         lambda m: m["refused"].update(registration_status_event=27),
                         lambda m: m["refused"].update(acceptance_event=37),
                         lambda m: m["refused"].update(first_receipt_sha256="0" * 64),
                         lambda m: m["refused"].update(operation_sha256="0" * 64),
                         lambda m: m["refused"].update(revocation_sha256="0" * 64),
                         lambda m: m["accepted-unknown"].update(retry_events=[29]),
                         lambda m: m["cutover"].update(acceptance_event=True),
                         lambda m: m["inner-runtime"].update(unchanged_spki_fingerprint="sha256:" + "0" * 64),
                         lambda m: m["inner-authority"].update(unrecognized="role"),
                         lambda m: m.pop("refused"))
            for mutate in mutations:
                mapping = deepcopy(original)
                mutate(mapping)
                raw = json.dumps(mapping).encode()
                (moved / "mapping.json").write_bytes(raw)
                manifest = json.loads((moved / "manifest.json").read_bytes())
                manifest["files"]["mapping.json"] = sha(raw)
                (moved / "manifest.json").write_text(json.dumps(manifest))
                with self.assertRaisesRegex(ValueError, "mapping"):
                    read_vectors(moved)


@unittest.skipUnless(CAPABLE, "ML-DSA-65 required")
class ZeroOutputRecovery(unittest.TestCase):
    def test_same_operation_has_different_recovery_decisions_after_transfer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            produced = root / "producer"
            results = run(produced)
            self.assertEqual(results["refused"]["operation"], results["accepted-unknown"]["operation"])
            self.assertEqual(results["refused"]["operation_sha256"], results["accepted-unknown"]["operation_sha256"])
            for name, accepted_generation, outcome, writers, files in (
                ("refused", 1, "effect_observed", 1, 2),
                ("accepted-unknown", 0, "accepted_effect_unknown", 0, 0),
            ):
                case, answer = produced / name, results[name]
                self.assertEqual(answer["registration_files"], 0)
                self.assertEqual(answer["before"]["files"], 0)
                self.assertEqual(answer["before"]["completed_writes"], 0)
                self.assertEqual(answer["after"], {"completed_writes": writers, "writer_calls": writers, "files": files})
                self.assertEqual(answer["retry_writes"], {"writer_calls": 0, "completed_writes": 0})
                events = [decode(line) for line in (case / "journal.jsonl").read_bytes().splitlines()]
                accepted, = [e for e in events if e["result"].get("outcome") == "accepted"]
                self.assertEqual(accepted["input"]["operation"], answer["operation"])
                self.assertEqual(sha(unb64(accepted["result"]["admission_receipt"])), answer["first_receipt_sha256"])
                entry = answer["replay"]["operations"][answer["operation"]["operation_key"]]
                self.assertEqual((entry["generation"], entry["outcome"]), (accepted_generation, outcome))
                self.assertEqual(entry["receipt_sha256"], answer["first_receipt_sha256"])
                self.assertNotEqual(answer["first_receipt_sha256"], answer["retry_receipt_sha256"])
                retries = [e["result"] for e in events if e["result"].get("outcome") == "operation_already_accepted"]
                self.assertTrue(retries)
                self.assertTrue(all("first_receipt_sha256" not in r for r in retries))
                recipient = root / ("recipient " + name)
                recipient.mkdir()
                for file in ("journal.jsonl", "selection.json", "journal.checkpoint.json", "before-recovery.checkpoint.json"):
                    shutil.copyfile(case / file, recipient / file)
            # All private keys were scoped to the generator's temporary dirs.
            # Remove its store, status source and observations before either read.
            shutil.rmtree(produced)
            for name in results:
                recipient = root / ("recipient " + name)
                result = subprocess.run([sys.executable, "-E", "-s", "-B", HERE / "read_journal.py", "journal.jsonl",
                                         "--selection", "selection.json", "--checkpoint", "journal.checkpoint.json",
                                         "--earlier-checkpoint", "before-recovery.checkpoint.json"],
                                        cwd=recipient, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stdout or result.stderr)
                self.assertEqual(decode(result.stdout), results[name]["replay"])


if __name__ == "__main__":
    unittest.main()

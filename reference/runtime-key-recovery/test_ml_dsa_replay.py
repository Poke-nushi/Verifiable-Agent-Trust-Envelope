"""Compare the ML-DSA-65 approval gate, including refusals and incomplete reads."""
import base64
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from check_recovery_vectors import compare
from check_status_replay import validate_report
from prepare_replay_control import prepare
from recovery import GRANT, PQ, STATUS, encode, key_hash
from migration_fixture import PqKeys, ml_dsa_test_capability

HERE = Path(__file__).resolve().parent
FIXED = HERE / "fixtures/ml-dsa-replay"
SAMPLE = HERE.parent / "post-admission-revocation-sample"
VECTOR = Path("fixtures/ml-dsa-65/known-answer.json")
NODE = shutil.which("node")
PYTHON = [sys.executable, "-E", "-s", "-B"]
CASE = "selected-approvals"
UNSUPPORTED = {"exit": 2, "verified": False, "error": "algorithm_unsupported", "algorithm": PQ}
INVALID = {"exit": 1, "verified": False, "error": "invalid_input_or_history"}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode_part(raw, index):
    return json.loads(base64.urlsafe_b64decode(raw.split(b".")[index] + b"==="))


def node_support():
    if not NODE:
        raise RuntimeError("Node.js 22 or later is required for independent replay")
    script = """
import {checkCapability} from './replay_ml_dsa.mjs';
if (Number(process.versions.node.split('.')[0]) < 22) throw new Error('Node.js 22 or later required');
try { checkCapability(); } catch (e) {
  if (e.error !== 'algorithm_unsupported') throw e;
  console.log(e.error);
  process.exitCode = 2;
}
"""
    proc = subprocess.run([NODE, "--input-type=module", "-"], input=script.encode(), cwd=HERE,
                          stdout=subprocess.PIPE, timeout=15)
    if (proc.returncode, proc.stdout) not in ((0, b""), (2, b"algorithm_unsupported\n")):
        raise RuntimeError(f"Node ML-DSA-65 capability check failed (exit {proc.returncode})")
    if proc.returncode and os.environ.get("VATE_SAMPLE_ML_DSA_65") == "required":
        raise RuntimeError("Node ML-DSA-65 verification is required for this run")
    return proc.returncode == 0


class ApprovalReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.support = {"reference": ml_dsa_test_capability() == "supported", "node": node_support()}

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="vate-approval-")
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.root = self.directory / "inputs"
        shutil.copytree(FIXED, self.root)
        self.path = self.root / "input.json"
        self.request = json.loads(self.path.read_bytes())
        self.selection = json.loads((self.root / self.request["selection"]["path"]).read_bytes())

    def pin(self, ref, raw):
        (self.root / ref["path"]).write_bytes(raw)
        ref["sha256"] = sha(raw)

    def read(self, who, *, source=HERE, env=None, preload=None):
        if who == "reference":
            cmd = [*PYTHON, source / "read_ml_dsa_approvals.py"]
        else:
            cmd = [NODE, *(["--import", preload] if preload else []), source / "replay_ml_dsa.mjs"]
        proc = subprocess.run([*cmd, self.path], cwd=self.directory, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE if who == "reference" else None, timeout=45)
        if who == "reference":
            self.assertFalse(proc.stderr, proc.stderr.decode(errors="replace"))
        report = json.loads(proc.stdout)
        validate_report(report, proc.returncode, "ml-dsa-65")
        return {"exit": proc.returncode, **report}

    def compare_readers(self, *, invalid=False):
        self.path.write_bytes(encode(self.request))
        completed = []
        for who, supported in self.support.items():
            report = self.read(who)
            if invalid:
                self.assertEqual(report, INVALID)
            elif not supported:
                self.assertEqual(report, UNSUPPORTED)
            else:
                self.assertEqual(report["exit"], 0, report)
                completed.append({CASE: report})
        if invalid:
            return
        if not completed:
            self.skipTest("No ML-DSA-65 backend available for this decision")
        if len(completed) == 2:
            self.assertEqual(compare(*completed), [])
        return completed[0][CASE]

    def test_exact_sources_and_receiver_choices(self):
        mapping = json.loads((self.root / "mapping.json").read_bytes())
        journal = HERE / "fixtures/recovery-comparison/refused/provider/journal.jsonl"
        selection = journal.parents[1] / "receiver/selection.json"
        self.assertEqual(mapping["source_journal"], journal.relative_to(HERE.parents[1]).as_posix())
        self.assertEqual(mapping["source_selection"], selection.relative_to(HERE.parents[1]).as_posix())
        self.assertEqual(sha(journal.read_bytes()), mapping["source_journal_sha256"])
        self.assertEqual(selection.read_bytes(), (self.root / self.request["selection"]["path"]).read_bytes())
        events = [json.loads(line) for line in journal.read_bytes().splitlines()]
        self.assertEqual(mapping["store_events"], [1, 6])
        self.assertEqual(mapping["replacement_events"], [16, 19])
        for n in mapping["store_events"]:
            self.assertEqual(events[n - 1]["input"]["store_id"], self.request["store_id"])
        for n in mapping["replacement_events"]:
            self.assertEqual(events[n - 1]["input"]["public_key"].encode("ascii"),
                             (self.root / self.request["replacement"]["path"]).read_bytes())
        for n, src, entry in zip((3, 5, 8, 11, 16, 19), mapping["sources"],
                                 self.request["notices"] + self.request["approvals"], strict=True):
            key = "status" if n <= 11 else "grant"
            self.assertEqual(src, {"id": entry["id"], "event_index": n, "field": "input." + key})
            event = events[n - 1]
            self.assertEqual((event["index"], event["at"]), (n, entry["at"]))
            raw = (self.root / entry["original"]["path"]).read_bytes()
            self.assertEqual(raw, event["input"][key].encode("ascii"))
            self.assertEqual(sha(raw), entry["original"]["sha256"])
        first, second = [entry["original"]["sha256"] for entry in self.request["notices"][:2]]
        self.assertNotEqual(first, second)
        grants = [decode_part((self.root / entry["original"]["path"]).read_bytes(), 1)
                  for entry in self.request["approvals"]]
        self.assertEqual([g.pop("revocation_sha256") for g in grants], [second, first])
        self.assertEqual(*grants)

    def test_cli_and_opposite_expectations(self):
        for who, supported in self.support.items():
            result = self.directory / (who + ".json")
            for match in (True, False):
                name = "supported" if supported == match else "unsupported"
                cmd = [*PYTHON, HERE / "check_status_replay.py", "--profile", "ml-dsa-65",
                       "--reader", who, "--input", self.path, "--expectations", self.root / f"expected-{name}.json"]
                proc = subprocess.run(cmd + (["--out", result] if match else []), capture_output=True, timeout=45)
                self.assertEqual(proc.returncode, 0 if match else 1, (proc.stdout, proc.stderr))
                self.assertEqual(json.loads(proc.stdout), {"matched": match, "cases": 1,
                                                         "different_cases": [] if match else [CASE]})
            self.assertEqual(json.loads(result.read_bytes()), {CASE: self.read(who)})

    def test_transfer_without_results_or_source_history(self):
        code = self.directory / "reference/runtime-key-recovery"
        code.mkdir(parents=True)
        for name in ("read_ml_dsa_approvals.py", "read_status_sequence.py", "replay_ml_dsa.mjs",
                     "replay_common.mjs", "recovery.py", "revocation_sample.py", "predecessor.py",
                     "check_recovery_vectors.py"):
            shutil.copyfile(HERE / name, code / name)
        for path in [*SAMPLE.rglob("*.py"), SAMPLE / VECTOR]:
            dest = code.parent / SAMPLE.name / path.relative_to(SAMPLE)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest)
        expected = {who: self.read(who) for who in self.support}
        for filename in ("expected-supported.json", "expected-unsupported.json", "mapping.json"):
            (self.root / filename).unlink()
        for who in self.support:
            self.assertEqual(self.read(who, source=code), expected[who])
        vector = code.parent / SAMPLE.name / VECTOR
        alias = self.directory / "second-link"
        alias.hardlink_to(vector)
        for label in ("linked", "missing"):
            if label == "missing":
                vector.unlink()
            for who in self.support:
                with self.subTest(vector=label, reader=who):
                    self.assertEqual(self.read(who, source=code), {"exit": 2, "verified": False,
                                     "error": "verification_unavailable", "reason": "io_failed"})
        alias.rename(vector)
        for who in self.support:
            self.assertEqual(self.read(who, source=code), expected[who])

    def test_first_revocation_selected_by_observation_order(self):
        notices = self.request["notices"]
        first, second = [entry["original"]["sha256"] for entry in notices[:2]]
        for reversed_order, retained, matches in [(False, first, 1), (True, second, 0)]:
            if reversed_order:
                notices[:2] = reversed(notices[:2])
            result = self.compare_readers()
            statuses, grants = result["observations"], result["approvals"]
            self.assertEqual([r["signature"] for r in statuses + grants], ["valid"] * 6)
            self.assertEqual([r["outcome"] for r in statuses], ["key_revoked"] * 3 + ["active"])
            self.assertEqual([r["first_revocation_sha256"] for r in statuses], [retained] * 3 + [None])
            self.assertEqual(grants[matches]["outcome"], "approval_matches")
            self.assertEqual(grants[1 - matches]["outcome"], "recovery_approval_invalid")
            self.assertEqual(result["registration"], "not_evaluated")
            self.assertEqual(result["operation_authorization"], "not_evaluated")

    def test_reversed_example_through_comparison_cli(self):
        subprocess.run([*PYTHON, HERE / "prepare_replay_control.py", "--profile", "ml-dsa-65", self.root],
                       check=True, timeout=15)
        chosen = self.root / "reversed.json"
        expected = self.root / "expected-reversed.json"
        baseline = json.loads((self.root / "expected-supported.json").read_bytes())
        self.request["notices"][:2] = reversed(self.request["notices"][:2])
        self.assertEqual(json.loads(chosen.read_bytes()), self.request)
        retained = self.request["notices"][0]["original"]["sha256"]
        # Check the prepared pair even when neither backend can verify the signatures.
        prepared = json.loads(expected.read_bytes())[CASE]
        self.assertEqual(prepared["input_sha256"], sha(chosen.read_bytes()))
        self.assertEqual([row["id"] for row in prepared["observations"]],
                         [row["id"] for row in self.request["notices"]])
        self.assertEqual([g["first_revocation_sha256"] for g in prepared["approvals"]], [retained, retained])
        self.assertEqual([g["outcome"] for g in prepared["approvals"]],
                         ["approval_matches", "recovery_approval_invalid"])
        validate_report({k: v for k, v in prepared.items() if k != "exit"}, prepared["exit"], "ml-dsa-65")
        for who, supported in self.support.items():
            out = self.directory / (who + ".json")
            cmd = [*PYTHON, HERE / "check_status_replay.py", "--profile", "ml-dsa-65", "--reader", who,
                   "--input", chosen, "--expectations", expected, "--out", out]
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, timeout=45)
            self.assertEqual(proc.returncode, 0 if supported else 1, proc.stdout)
            self.assertIs(json.loads(proc.stdout)["matched"], supported)
            actual = json.loads(out.read_bytes())
            if not supported:
                self.assertEqual(actual, {CASE: UNSUPPORTED})
                continue
            self.assertEqual(compare(baseline, actual), [CASE])
            grants = actual[CASE]["approvals"]
            self.assertEqual([g["first_revocation_sha256"] for g in grants], [retained, retained])
            self.assertEqual([g["outcome"] for g in grants], ["approval_matches", "recovery_approval_invalid"])

    def test_control_rejects_an_already_reversed_pair(self):
        prepare(self.root, "ml-dsa-65")
        (self.root / "reversed.json").replace(self.path)
        (self.root / "expected-reversed.json").replace(self.root / "expected-supported.json")
        with self.assertRaisesRegex(ValueError, "unmodified"):
            prepare(self.root, "ml-dsa-65")
        self.assertFalse((self.root / "reversed.json").exists())

    def test_clock_and_store_are_independent_of_signature(self):
        grant = self.request["approvals"][-1]
        grant["at"] += 59
        self.assertEqual(self.compare_readers()["approvals"][-1]["outcome"], "approval_matches")
        grant["at"] += 1
        expired = self.compare_readers()["approvals"][-1]
        self.assertEqual((expired["signature"], expired["outcome"]), ("valid", "recovery_approval_invalid"))
        grant["at"] -= 60
        self.request["store_id"] = self.selection["lineage"]
        other = self.compare_readers()["approvals"][-1]
        self.assertEqual((other["signature"], other["outcome"]), ("valid", "recovery_approval_invalid"))

    def test_valid_signature_without_applicable_revocation(self):
        self.request["notices"][0]["at"] -= 1
        report = self.compare_readers()
        self.assertEqual(report["observations"][0]["outcome"], "status_invalid")
        self.assertEqual(report["approvals"][0]["outcome"], "approval_matches")
        self.request["notices"][0]["at"] += 1
        self.pin(self.request["selection"], encode(self.selection) + b"  \n")
        report = self.compare_readers()
        for approval in report["approvals"]:
            self.assertEqual((approval["signature"], approval["outcome"], approval["first_revocation_sha256"]),
                             ("valid", "confirmed_revocation_required", None))

    def test_status_and_recovery_signers_are_distinct(self):
        for role in ("status_authority", "recovery_authority"):
            data = dict(self.selection)
            data[role], data["permit_authority"] = data["permit_authority"], data[role]
            self.pin(self.request["selection"], encode(data))
            result = self.compare_readers()
            for key, group in [("status_authority", "observations"), ("recovery_authority", "approvals")]:
                self.assertEqual({row["signature"] for row in result[group]}, {"invalid" if role == key else "valid"})
            self.assertNotIn("approval_matches", [r["outcome"] for r in result["approvals"]])

    def test_wrong_candidate_reserved_roles_and_invalid_spki(self):
        ref = self.request["replacement"]
        for role in ("initial_key", "status_authority", "recovery_authority", "permit_authority"):
            self.pin(ref, self.selection[role].encode("ascii"))
            self.assertEqual(self.compare_readers()["approvals"][-1]["outcome"], "replacement_key_ineligible")
        unrelated = json.loads((SAMPLE / VECTOR).read_bytes())["public_key_pem"].encode("ascii")
        self.pin(ref, unrelated)
        report = self.compare_readers()
        self.assertEqual(report["approvals"][-1]["outcome"], "recovery_approval_invalid")
        self.assertEqual(report["observations"][-1]["outcome"], "status_invalid")
        for wrong in (unrelated.replace(b"\n", b"\r\n"), unrelated + unrelated,
                      (HERE / "fixtures/status-replay/lookups/runtime.spki.pem").read_bytes()):
            self.pin(ref, wrong)
            self.compare_readers(invalid=True)

    def test_bad_signature_and_wrong_algorithm_are_reproduced_refusals(self):
        ref = self.request["approvals"][-1]["original"]
        original = (self.root / ref["path"]).read_bytes()
        prefix, sig = original.rsplit(b".", 1)
        raw = bytearray(base64.urlsafe_b64decode(sig + b"==="))
        raw[0] ^= 1
        self.pin(ref, prefix + b"." + base64.urlsafe_b64encode(raw).rstrip(b"="))
        row = self.compare_readers()["approvals"][-1]
        self.assertEqual((row["signature"], row["outcome"]), ("invalid", "recovery_approval_invalid"))
        self.assertIsNone(row["authenticated_payload"])
        # Change only alg. The signature length, purpose and claims are unchanged.
        header = {**decode_part(original, 0), "alg": "ES256"}
        self.pin(ref, base64.urlsafe_b64encode(encode(header)).rstrip(b"=") + b"." + original.split(b".", 1)[1])
        row = self.compare_readers()["approvals"][-1]
        self.assertEqual((row["signature"], row["outcome"]), ("not_checked", "recovery_approval_invalid"))
        self.pin(self.request["notices"][0]["original"],
                 (HERE / "fixtures/status-replay/originals/status-5.jws").read_bytes())
        self.assertEqual(self.compare_readers()["observations"][0]["signature"], "not_checked")

    def test_wrong_profile_bad_order_duplicate_id_and_missing_input(self):
        before = deepcopy(self.request)
        for name in ("format", "order", "id", "target", "at", "predecessor", "missing"):
            self.request = deepcopy(before)
            if name == "format":
                self.request["format"] = "vate-es256-status-replay-1"
            elif name == "order":
                self.request["approvals"][0]["at"] -= 1
            elif name == "id":
                self.request["approvals"][1]["id"] = self.request["notices"][0]["id"]
            elif name == "target":
                self.request["notices"][0]["target"] = "permit"
            elif name == "at":
                self.request["notices"][0]["at"] = True
            elif name == "predecessor":
                cutover = HERE / "fixtures/recovery-comparison/cutover/receiver/selection.json"
                self.pin(self.request["selection"], cutover.read_bytes())
            else:
                shutil.copyfile(FIXED / "receiver/selection.json", self.root / "receiver/selection.json")
                (self.root / self.request["approvals"][-1]["original"]["path"]).unlink()
            with self.subTest(name=name):
                self.compare_readers(invalid=True)

    def node_fault(self, body):
        path = self.directory / "fault.mjs"
        path.write_text("import crypto from 'node:crypto'; import {syncBuiltinESMExports} from 'node:module';\n"
                        "const real=crypto.verify;let calls=0;crypto.verify=(...args)=>{calls++;" + body +
                        "};syncBuiltinESMExports();\n")
        return path

    def openssl_fault(self, body):
        path = self.directory / "openssl"
        path.write_text("#!/bin/sh\n" + body + '\nexec "$REAL_OPENSSL" "$@"\n')
        path.chmod(0o700)
        return {**os.environ, "REAL_OPENSSL": shutil.which("openssl"), "PATH": str(self.directory)}

    def test_unsupported_and_missing_verifier_never_downgrade_or_hide_a_bad_pin(self):
        fault = self.node_fault("throw Object.assign(new Error('test'),{code:'ERR_OSSL_EVP_UNSUPPORTED'});")
        env = self.openssl_fault("echo unsupported >&2\nexit 1")
        self.assertEqual(self.read("node", preload=fault), UNSUPPORTED)
        self.assertEqual(self.read("reference", env=env), UNSUPPORTED)
        self.assertEqual(self.read("reference", env={**os.environ, "PATH": str(self.root)}),
                         {"exit": 2, "verified": False, "error": "verification_unavailable",
                          "reason": "executable_missing"})
        # The last approval contradicts its pin. Do not let the first crypto call mask it.
        path = self.root / self.request["approvals"][-1]["original"]["path"]
        path.write_bytes(path.read_bytes() + b"\n")
        self.assertEqual(self.read("node", preload=fault), INVALID)
        self.assertEqual(self.read("reference", env=env), INVALID)

    def test_public_key_import_unavailable_in_probe_and_during_replay(self):
        before = self.read("node")
        fault = self.directory / "key-import.mjs"
        # Two key imports are for the known-answer probe. Later imports are for the excerpt.
        for call in ([1, 3, 6] if self.support["node"] else [1]):
            fault.write_text("import crypto from 'node:crypto';import {syncBuiltinESMExports} from 'node:module';\n"
                             "const real=crypto.createPublicKey;let calls=0;crypto.createPublicKey=(...args)=>{"
                             f"if(++calls==={call})throw Object.assign(new Error('test'),"
                             "{code:'ERR_OSSL_UNSUPPORTED'});return real(...args);};syncBuiltinESMExports();\n")
            expected = UNSUPPORTED if call == 1 else {
                "exit": 2, "verified": False, "error": "verification_unavailable", "reason": "crypto_operation_failed"}
            self.assertEqual(self.read("node", preload=fault), expected)
            self.assertEqual(self.read("node"), before)

    def test_constant_answers_to_capability_probe_are_not_signature_results(self):
        if not self.support["node"]:
            self.skipTest("Requires a Node build that can import ML-DSA-65 public keys")
        for value in ("true", "false"):
            result = self.read("node", preload=self.node_fault("return " + value + ";"))
            self.assertEqual(result, {"exit": 2, "verified": False, "error": "verification_unavailable",
                                      "reason": "self_test_failed"})

    def test_final_approval_verification_fault_discards_all_findings_then_restores(self):
        # Two capability probes, four statuses, two approvals. Fail only the last verification.
        fault = self.node_fault("if(calls===8)throw Object.assign(new Error('outage'),"
                                "{code:'ERR_OSSL_EVP_UNSUPPORTED'});return real(...args);")
        env = self.openssl_fault('count=0\nif [ -f "$COUNT" ]; then read count < "$COUNT"; fi\n'
                                 'count=$((count+1))\necho "$count" > "$COUNT"\nif [ "$count" = 8 ]; then exit 7; fi')
        env["COUNT"] = str(self.directory / "count")
        for who, supported in self.support.items():
            if not supported:
                continue
            before = self.read(who)
            options = {"preload": fault} if who == "node" else {"env": env}
            result = self.read(who, **options)
            reason = "crypto_operation_failed" if who == "node" else "process_failed"
            self.assertEqual(result, {"exit": 2, "verified": False,
                                      "error": "verification_unavailable", "reason": reason})
            self.assertEqual(self.read(who), before)
        if not any(self.support.values()):
            self.skipTest("A capable verifier is needed for a midstream outage")

    def test_checker_refuses_partial_or_unbound_positive_reports(self):
        good = json.loads((self.root / "expected-supported.json").read_bytes())[CASE]
        code = good.pop("exit")
        validate_report(good, code, "ml-dsa-65")
        grant = good["approvals"][1]
        for path, value in [(("approvals", 1, "at"), grant["authenticated_payload"]["expires_at"]),
                            (("approvals", 1, "authenticated_payload", "issued_at"), grant["at"] + 1),
                            (("approvals", 1, "authenticated_payload", "expires_at"),
                             grant["authenticated_payload"]["issued_at"] + 61),
                            (("observations", 3, "outcome"), "status_conflict"),
                            (("observations", 1, "authenticated_payload", "runtime_key"), "0" * 64),
                            (("registration",), "replacement_registered"), (("operation_authorization",), "allow"),
                            (("algorithm",), "ES256"), (("approvals", 0, "outcome"), "approval_matches"),
                            (("approvals", 1, "signature"), "invalid"), (("approvals", 1, "first_revocation_sha256"), None),
                            (("observations", 3, "first_revocation_sha256"), good["observations"][0]["original_sha256"]),
                            (("observations", 0, "authenticated_payload", "context"), "0" * 64),
                            (("approvals", 1, "authenticated_payload", "to_generation"), True),
                            (("approvals", 1, "authenticated_payload", "receiver"), None),
                            (("approvals", 1, "authenticated_payload", "replacement_key"), "0" * 64),
                            (("approvals", 1, "authenticated_header", "typ"), STATUS)]:
            with self.subTest(path=path):
                report = deepcopy(good)
                obj = report
                for part in path[:-1]:
                    obj = obj[part]
                obj[path[-1]] = value
                with self.assertRaises(ValueError):
                    validate_report(report, 0, "ml-dsa-65")
        with self.assertRaises(ValueError):
            validate_report({"verified": False, "algorithm": PQ, "error": "algorithm_unsupported",
                             "observations": good["observations"]}, 2, "ml-dsa-65")

    def test_retained_revocation_cannot_hide_a_conflict_in_a_positive_report(self):
        report = json.loads((self.root / "expected-supported.json").read_bytes())[CASE]
        report.pop("exit")
        first, second = report["observations"][:2]
        second["authenticated_payload"]["sequence"] = first["authenticated_payload"]["sequence"]
        second["authenticated_payload"]["state"] = "active"
        with self.assertRaises(ValueError):
            validate_report(report, 0, "ml-dsa-65")

    def generate(self, notices, changes):
        """Sign synthetic variants with disposable status and approval keys."""
        if not self.support["reference"]:
            self.skipTest("ML-DSA-65 issuance needs the capable OpenSSL test lane")
        keys = PqKeys(self.directory, ("status", "recovery"))
        data = dict(self.selection)
        for role in ("status", "recovery"):
            data[role + "_authority"] = keys.items[role]["public_pem"].decode("ascii")
        self.pin(self.request["selection"], encode(data))
        old = key_hash(data["initial_key"], PQ)
        new = key_hash((self.root / self.request["replacement"]["path"]).read_text(), PQ)
        context = sha(encode(data))
        self.request["notices"], self.request["approvals"] = [], []

        def append(group, raw, **extra):
            name = group + str(len(self.request[group]))
            ref = {"path": "originals/" + name + ".jws"}
            self.pin(ref, raw)
            self.request[group].append({"id": name, "at": 100, "original": ref, **extra})
            return sha(raw)

        for index, (target, sequence, state) in enumerate(notices):
            claims = {"context": context, "runtime_key": old if target == "old" else new,
                      "issued_at": 100, "expires_at": 160, "sequence": sequence, "state": state}
            raw = keys.jws(encode(claims), "status", STATUS, kid=str(index))
            digest = append("notices", raw, target=target)
            if index == 0:
                self.assertEqual((target, state), ("old", "revoked"))
                first = digest
        grant = {"context": context, "store_id": self.request["store_id"], "agent": data["agent"],
                 "receiver": data["receiver"], "previous_key": old, "replacement_key": new,
                 "revocation_sha256": first, "issued_at": 100, "expires_at": 160,
                 "from_generation": 0, "to_generation": 1}
        for change in changes:
            raw = keys.jws(encode({**grant, **change}), "recovery", GRANT)
            append("approvals", raw)
        return keys

    def test_ambiguous_signed_member_names_do_not_hide_a_later_approval(self):
        keys = self.generate([("old", 1, "revoked")], [{}])
        raw = '{"nested":[{"\U00010000":1,"\ud800\\udc00":2}]}'.encode("utf-8", "surrogatepass")
        for group, role, typ in (("notices", "status", STATUS), ("approvals", "recovery", GRANT)):
            name = "ambiguous-" + group
            ref = {"path": "originals/" + name + ".jws"}
            self.pin(ref, keys.jws(raw, role, typ))
            extra = {"target": "old"} if group == "notices" else {}
            self.request[group].insert(1 if extra else 0, {"id": name, "at": 100, "original": ref, **extra})
        report = self.compare_readers()
        first = self.request["notices"][0]["original"]["sha256"]
        self.assertEqual([(r["signature"], r["outcome"]) for r in report["observations"] + report["approvals"]],
                         [("valid", "key_revoked"), ("not_checked", "status_invalid"),
                          ("not_checked", "recovery_approval_invalid"), ("valid", "approval_matches")])
        self.assertTrue(all(r["first_revocation_sha256"] == first
                            for r in report["observations"] + report["approvals"]))

    def test_validly_signed_approval_size_and_unused_bits(self):
        keys = self.generate([("old", 1, "revoked")], [{}])
        original = self.request["approvals"].pop()
        template = (self.root / original["original"]["path"]).read_bytes()
        header, payload, signature = template.split(b".")
        header, payload = (base64.urlsafe_b64decode(part + b"===") for part in (header, payload))

        def segment(raw):
            return base64.urlsafe_b64encode(raw).rstrip(b"=")

        def padded(size):
            # Vary only trailing JSON whitespace to reach the exact compact size.
            for spaces in range(3):
                first = segment(header + b" " * spaces)
                remaining = size - len(first) - len(signature) - 2
                second = segment(payload.ljust(remaining * 3 // 4))
                if len(second) == remaining:
                    return [first, second]
            self.fail(f"cannot construct {size} bytes")

        def add(name, parts, size):
            # Sign even the alternate spellings so only the format check can reject them.
            content = b".".join(parts)
            raw = content + b"." + segment(keys.sign(content, "recovery"))
            self.assertEqual(len(raw), size)
            ref = {"path": f"originals/{name}.jws"}
            self.pin(ref, raw)
            self.request["approvals"].append({"id": name, "at": original["at"], "original": ref})

        for size in (65535, 65536, 65537):
            add(str(size), padded(size), size)
        # The 3,309-byte signature has no unused bits. Both other segments have them here.
        alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        for index in (0, 1):
            parts = padded(65535)
            part = parts[index]
            alternate = alphabet.index(part[-1]) + 1
            parts[index] = part[:-1] + alphabet[alternate:alternate + 1]
            self.assertEqual(base64.urlsafe_b64decode(parts[index] + b"==="),
                             base64.urlsafe_b64decode(part + b"==="))
            add(f"noncanonical-{index}", parts, 65535)
        self.request["approvals"].append(original)
        report = self.compare_readers()
        accepted = ("valid", "approval_matches")
        rejected = ("not_checked", "recovery_approval_invalid")
        self.assertEqual([(row["signature"], row["outcome"]) for row in report["approvals"]],
                         [accepted, accepted, rejected, rejected, rejected, accepted])
        first = self.request["notices"][0]["original"]["sha256"]
        self.assertEqual({r["first_revocation_sha256"] for r in report["approvals"]}, {first})

    def test_authenticated_but_misbound_grants(self):
        changes = [{"context": "0" * 64}, {"agent": "other"}, {"receiver": "other"},
                   {"store_id": self.selection["lineage"]}, {"previous_key": "1" * 64},
                   {"replacement_key": "2" * 64}, {"revocation_sha256": "3" * 64},
                   {"from_generation": False}, {"to_generation": True}, {"to_generation": 2},
                   {"issued_at": 101}, {"expires_at": 161}, {"expires_at": 100}, {"extra": "ignored?"}]
        self.generate([("old", 1, "revoked"), ("old", 1, "revoked")], [{}, *changes])
        result = self.compare_readers()
        one, two = result["observations"]
        self.assertNotEqual(one["original_sha256"], two["original_sha256"])
        self.assertEqual(two["first_revocation_sha256"], one["original_sha256"])
        self.assertEqual({r["signature"] for r in result["approvals"]}, {"valid"})
        self.assertEqual([r["outcome"] for r in result["approvals"]],
                         ["approval_matches"] + ["recovery_approval_invalid"] * len(changes))

    def test_old_conflict_and_candidate_history_gate_the_approval(self):
        if not self.support["reference"]:
            self.skipTest("ML-DSA-65 issuance needs the capable OpenSSL test lane")
        for other, outcome in [
            ([("old", 1, "active"), ("old", 2, "active")], "confirmed_revocation_required"),
            ([("replacement", 1, "revoked"), ("replacement", 2, "active")], "replacement_key_ineligible"),
            ([("replacement", 1, "active"), ("replacement", 1, "suspended")], "replacement_key_ineligible"),
            ([("replacement", 1, "suspended")], "approval_matches"),
        ]:
            with self.subTest(other=other):
                self.generate([("old", 1, "revoked"), *other], [{}])
                result = self.compare_readers()
                approval = result["approvals"][0]
                self.assertEqual((approval["outcome"], approval["signature"]), (outcome, "valid"))
                self.assertEqual(approval["first_revocation_sha256"], result["observations"][0]["original_sha256"])
                self.assertEqual(result["registration"], "not_evaluated")


if __name__ == "__main__":
    unittest.main()

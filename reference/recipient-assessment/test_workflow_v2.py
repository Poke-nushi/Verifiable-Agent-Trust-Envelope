"""Integration tests for the v2 proof, frozen reports and recipient front door."""
import ast
import base64
from copy import deepcopy
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
import pickle
import shutil
import subprocess
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
_PACKAGE = "_vate_workflow_" + sha256(str(HERE).encode()).hexdigest()[:16]
if _PACKAGE not in sys.modules:
    sys.modules[_PACKAGE] = ModuleType(_PACKAGE)
    sys.modules[_PACKAGE].__path__ = [str(HERE)]
api = import_module(".vate_recipient", _PACKAGE)
vectors = import_module(".workflow_parity_vectors", _PACKAGE)
comparison = import_module(".workflow_comparison", _PACKAGE)
w, jcs = vectors.reader, vectors.jcs
TABLE = comparison.scenarios()
CASES = TABLE["cases"]
REPORT = json.loads((HERE / "comparisons/expected-workflow-comparison.json").read_bytes())


class SubError(api.AssessmentError):
    def __init__(self, code, detail):
        super().__init__(code, detail)


class WorkflowTests(unittest.TestCase):
    def test_two_argument_error_pickle(self):
        error = SubError("TEST_ERROR", "two arguments")
        error.api_contract = api.API_CONTRACT_V2
        restored = pickle.loads(pickle.dumps(error))
        self.assertIsInstance(restored, SubError)
        self.assertEqual(restored.as_dict(), error.as_dict())
        del restored.api_contract
        self.assertEqual(restored.as_dict()["api_contract"], api.API_CONTRACT)

    def test_cli_exact_options(self):
        cli = [sys.executable, "-I", "-B", "-S", str(HERE / "vate_recipient.py")]
        for args, contract in [
            (["--api-cont", api.API_CONTRACT_V2, "capabilities"], api.API_CONTRACT),
            (["--api-contract=" + api.API_CONTRACT_V2, "workflow", "--scen", "missing"], api.API_CONTRACT_V2),
            (["--api-contract", api.API_CONTRACT_V2, "receipts", "--adm", "missing"], api.API_CONTRACT_V2),
            (["--api-contract", api.API_CONTRACT_V2, "receipts", "--", "--api-contract=" + api.API_CONTRACT], api.API_CONTRACT_V2),
            (["--source-root", ".", "--timeout", "1", "--api-contract=" + api.API_CONTRACT_V2,
              "capabilities", "--api-contract", api.API_CONTRACT], api.API_CONTRACT_V2),
            (["--api-contract", api.API_CONTRACT_V2, "--", "--api-contract", api.API_CONTRACT], api.API_CONTRACT_V2),
            (["--api-contract", api.API_CONTRACT, "invalid", "--api-contract=" + api.API_CONTRACT_V2], api.API_CONTRACT),
        ]:
            result = subprocess.run([*cli, *args], capture_output=True)
            self.assertEqual(result.returncode, 64)
            response = json.loads(result.stdout)
            self.assertEqual((response["api_contract"], response["error"]["code"]), (contract, "CLI_USAGE_ERROR"))
        result = subprocess.run([*cli, "--api-contract", api.API_CONTRACT_V2, "receipts",
                                 "--check=--api-contract=" + api.API_CONTRACT], capture_output=True)
        self.assertEqual(result.returncode, 64)
        response = json.loads(result.stdout)
        self.assertEqual((response["api_contract"], response["error"]["code"]), (api.API_CONTRACT_V2, "UNKNOWN_CHECK"))

    def test_ml_response_boundary(self):
        kat = json.loads((HERE.parent / "post-admission-revocation-sample/fixtures/ml-dsa-65/known-answer.json").read_bytes())
        sig = bytearray(base64.b64decode(kat["signature"]))
        for coefficient in (524091, -524091, 524092, -524092):
            packed = ((1 << 19) - coefficient) | ((sig[50] & 0xf0) << 16)
            sig[48:51] = packed.to_bytes(3, "little")
            decoded = jcs._decode_response(sig)
            if abs(coefficient) == 524091:
                self.assertEqual(decoded[0][0], coefficient)
            else:
                self.assertIsNone(decoded)

        def hints(indices, counts):
            raw = bytearray(base64.b64decode(kat["signature"]))
            raw[-61:] = bytes(indices).ljust(55, b"\0") + bytes(counts)
            return jcs._decode_response(raw)

        self.assertIsNotNone(hints([3, 4], [2]*6))
        self.assertIsNotNone(hints(range(55), [55]*6))
        self.assertIsNone(hints([4, 3], [2]*6))
        self.assertIsNone(hints([4, 4], [2]*6))
        self.assertIsNone(hints([1], [1, 0, 1, 1, 1, 1]))
        self.assertIsNone(hints([0]*54 + [1], [0]*6))
        self.assertIsNone(hints(range(55), [55]*5 + [56]))

    def test_registry_and_signed_controls(self):
        registry = json.loads((HERE.parents[1] / "registries/evidence-vocabulary.v0.3.json").read_bytes())
        self.assertEqual(w.EVIDENCE_HINTS, {i["id"]: tuple(i["allowed_protocol_hints"]) for i in registry["evidence_types"]})
        for row in vectors.signed_cases(CASES):
            with self.subTest(name=row["name"]):
                case = row["input"]
                keys = case["current_revision"]["authority_policy"]["verification_keys"]
                for e in case["deliveries"]:
                    source, proof = (case["objects"][e[k]].encode() for k in ("payload_sha256", "proof_sha256"))
                    sig = jcs.verify_jcs_agile(source, proof, w.expected_type(e["record_kind"]), keys)
                    self.assertEqual(sig["status"], "verified")
                if row["invalid"]:
                    for check in (w.assess_workflow, comparison.ledgers.ledger_inputs):
                        with self.assertRaisesRegex(ValueError, "SCHEMA_INVALID"):
                            check(case)
                    continue
                report = w.assess_workflow(case)
                for r in report["requirements"]:
                    if r["event_id"] is not None:
                        self.assertEqual(r["issuer_authority"]["status"], "authorized_under_policy")
                selected = next(r for r in report["requirements"] if r["requirement_id"] == row["target"])
                self.assertEqual(selected["primary_reason"], row["reason"])
                full, _ = comparison.ledgers.ledger_inputs(case)
                self.assertEqual(comparison.ledgers.plain_ledger_full(full), report["review_disposition"])

    def test_known_answer(self):
        kat = json.loads((HERE.parent / "post-admission-revocation-sample/fixtures/ml-dsa-65/known-answer.json").read_bytes())
        decode = base64.b64decode
        der = decode("".join(kat["public_key_pem"].splitlines()[1:-1]))
        self.assertEqual(der[:22], jcs.ML_PREFIX)
        pk, msg, sig = der[22:], decode(kat["message"]), decode(kat["signature"])
        self.assertTrue(jcs.verify_ml_dsa_65(pk, msg, sig))
        self.assertFalse(jcs.verify_ml_dsa_65(pk, decode(kat["altered_message"]), sig))
        for offset, data in ((0, bytes([sig[0] ^ 1])), (48, bytes([196, 0, 0])), (-61, b"\x04\x03"),
                             (-6, b"\x38"), (-6, b"\x00"*6)):
            altered = bytearray(sig)
            altered[offset:offset + len(data) if offset + len(data) else None] = data
            self.assertFalse(jcs.verify_ml_dsa_65(pk, msg, bytes(altered)))

    def test_proof_precedence(self):
        data = vectors.crypto_vectors()
        self.assertGreaterEqual(len(data["crypto"]), 57)
        keys = data["keys"]
        for row in data["crypto"]:
            with self.subTest(name=row["name"]):
                raw = [None if row[k] is None else base64.b64decode(row[k]) for k in ("source", "proof")]
                self.assertEqual(jcs.verify_jcs_agile(*raw, row["typ"], keys, row["enabled"]), row["expected"])
        self.assertEqual(jcs.verify_jcs_agile(bytes(1048577), None, "t", keys)["reason"], "INPUT_TOO_LARGE")
        self.assertEqual(jcs.verify_jcs_agile(b"{}", bytes(16384), "t", keys)["reason"], "INVALID_DETACHED_JWS")
        self.assertEqual(jcs.canonicalize_jcs_json('{"\ue000":1,"😀":-0}'.encode()), '{"😀":0,"\ue000":1}'.encode())
        self.assertNotEqual(w.canonical_json_bytes({"\ue000": 1, "😀": 0}), '{"😀":0,"\ue000":1}'.encode())

    def test_fixed_decisions(self):
        self.assertEqual(comparison.comparison(TABLE), REPORT)
        self.assertEqual(REPORT["summary"]["L-Full"], dict(match_count=16, false_satisfaction_count=0, unnecessary_hold_count=0))
        self.assertEqual(REPORT["summary"]["L-Conventional"]["unnecessary_hold_count"], 0)
        expected = [w.SATISFIED, w.SATISFIED, w.AUTHORITY, w.AUTHORITY, w.AUTHORITY, w.LINKAGE, w.HANDOFF,
                    w.HANDOFF, w.HANDOFF, w.LINKAGE, w.LINKAGE, w.MISSING, w.WAIT, w.AUTHORITY, w.SATISFIED, w.HISTORY]
        for i, expected_disposition in enumerate(expected, 1):
            row = REPORT["cases"][f"W{i:02}"]
            self.assertEqual(row["VATE"]["review_disposition"], expected_disposition)
            self.assertEqual(row["L-Full"], expected_disposition)
            if i in (3, 6, 8, 12):
                self.assertEqual(row["L-Conventional"], w.SATISFIED)
        for key, reason in zip(list(CASES)[2:14], [
            "ALG_NOT_ALLOWED", "UNSUPPORTED_ALGORITHM", "NO_MATCHING_GRANT", "CALLER_ACCEPTANCE_MISSING",
            "INVALID_REAUTHORIZATION_LINEAGE", "UNSAFE_PREDECESSOR_HANDOFF", "PREDECESSOR_ALREADY_ACCEPTED",
            "POST_EXEC_DERIVED_EFFECT_UNSATISFIED", "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED",
            "REQUIRED_RECORD_MISSING", "DUE_TIME_NOT_PASSED", "UNVERIFIED_ADMISSION_FOR_LINKAGE",
        ]):
            self.assertIn(reason, [r["primary_reason"] for r in REPORT["cases"][key]["VATE"]["requirements"]])
        legacy = REPORT["cases"]["W04"]["VATE"]["requirements"][1]["signature"]
        self.assertEqual((legacy["status"], legacy["claimed_alg"]), ("not_assessed", "ML-DSA-65"))
        self.assertTrue(legacy["key_sha256"])
        full, limited = comparison.ledgers.ledger_inputs(CASES["W02"])
        for batch, evaluate in ((full, comparison.ledgers.plain_ledger_full), (limited, comparison.ledgers.plain_ledger_conventional)):
            batch["records"].clear()
            with self.assertRaisesRegex(ValueError, "LEDGER_TAG_MISMATCH"):
                evaluate(batch)

    def test_all_stored_proofs(self):
        # Check the proof itself even when the scenario disables the algorithm,
        # denies the signer's grant or waives the collection row.
        proofs = set()
        for case in [*CASES.values(), *comparison.fixtures.examples().values()]:
            keys = case["current_revision"]["authority_policy"]["verification_keys"]
            for event in case["deliveries"]:
                if event["proof_sha256"] is None:
                    continue
                proof = case["objects"][event["proof_sha256"]].encode()
                source = case["objects"][event["payload_sha256"]].encode()
                sig = jcs.verify_jcs_agile(source, proof, w.expected_type(event["record_kind"]), keys)
                self.assertEqual(sig["status"], "verified")
                if sig["claimed_alg"] == "ML-DSA-65":
                    self.assertGreater(len(proof), 4096)
                proofs.add(event["proof_sha256"])
        self.assertGreaterEqual(len(proofs), 17)

    def test_replay_and_controls(self):
        sample = vectors.cases()
        for row in sample["invalid"]:
            with self.subTest(name=row["name"]), self.assertRaisesRegex(ValueError, "SCHEMA_INVALID"):
                w.assess_workflow(row["input"])
        reports = {row["name"]: row["expected"] for row in sample["valid"]}
        for key, expected in [("previous", "PREVIOUS_REPORT_CHAIN_BROKEN"), ("basis", "REVISION_BASIS_REQUIRED"),
                              ("basis-omitted", "REVISION_BASIS_REQUIRED"), ("cutoff", "REVISION_CUTOFF_REGRESSED"),
                              ("evaluation", "REVISION_EVALUATION_TIME_REGRESSED"), ("count", "REVISION_DELIVERY_COUNT_REGRESSED"),
                              ("removed", "REQUIREMENT_REMOVED"), ("prefix-tamper", "HISTORICAL_REPORT_TAMPERED"),
                              ("append-old-arrival", "VERIFIED"), ("third-revision", "VERIFIED")]:
            self.assertEqual(reports[key]["archive_integrity"]["reason"], expected, key)
        self.assertEqual(reports["third-revision"]["history_summary"]["preserved_report_count"], 2)
        for key in ("clock-not-committed", "open-route", "unmanaged", "unknown-outcome", "held-unsigned", "lineage-self"):
            self.assertEqual(reports[key]["review_disposition"], w.HANDOFF, key)
        for key in ("clock-microsecond", "explicit", "inclusive-deadline", "redelivery", "equal-time-offset"):
            self.assertEqual(reports[key]["review_disposition"], w.SATISFIED, key)
        for key in ("grant-end", "grant-start", "grant-operation", "cutover-equality", "waived-ungranted"):
            self.assertEqual(reports[key]["review_disposition"], w.AUTHORITY, key)
        for key in ("partial", "unavailable", "unknown", "late", "ambiguous", "no-parent"):
            self.assertEqual(reports[key]["review_disposition"], w.MISSING, key)
        for key in ("amount", "tool", "wrong-after", "violation", "runtime", "hash", "digest"):
            self.assertEqual(reports[key]["review_disposition"], w.LINKAGE, key)
        self.assertEqual(reports["waived-parent-effect"]["requirements"][1]["primary_reason"],
                         "POST_EXEC_DERIVED_EFFECT_UNSATISFIED")
        c = CASES["W15"]
        saved = c["prior_saved_reports"][0]
        replay = w.assess_workflow(dict(c, prior_saved_reports=[], current_revision=saved["selection_snapshot"]))
        self.assertEqual(w.canonical_json_bytes(saved), w.canonical_json_bytes(replay))
        self.assertEqual(w.report_sha256(saved), c["current_revision"]["previous_report_sha256"])

    def test_invalid_domain_and_amounts(self):
        for raw in (b'{"x":1,"x":1}', b'{"x":"\\ud800"}', b'\xef\xbb\xbf{}', b'1.0', b'9007199254740992'):
            with self.assertRaisesRegex(ValueError, "SCHEMA_INVALID"):
                w.decode(raw)
        for bad in ({"\ud800": 1}, {"x": "\udfff"}):
            with self.assertRaisesRegex(ValueError, "SCHEMA_INVALID"):
                w.assess_workflow(dict(CASES["W01"], objects=bad))
        limits = dict(max_amount=dict(value="999999999999999999.99999999", currency="USD"))
        effects = [dict(amount=limits["max_amount"])]
        self.assertTrue(w.within_limits(limits, effects))
        self.assertFalse(w.within_limits(limits, effects + [dict(amount=dict(currency="USD", value="0.00000001"))]))
        self.assertFalse(w.effects_satisfied(dict(required_state_transitions=[dict(target="x", before="a", after="b")]),
                                            [dict(target="x", before="a", after="b")]))
        parent = json.loads(CASES["W02"]["objects"][CASES["W02"]["deliveries"][0]["payload_sha256"]])
        ctx = CASES["W02"]["current_revision"]["requirements"][0]["expected_context"]
        self.assertEqual(w.admission_reason(parent, ctx, True), "POST_EXEC_ADMISSION_DENIED")

    def test_external_levels(self):
        external = comparison.reader_results(REPORT)
        for level, fields in comparison.LEVELS.items():
            sample = deepcopy(external)
            sample["cases"] = {k: {name: row[name] for name in fields} for k, row in sample["cases"].items()}
            self.assertEqual(comparison.compare(w.canonical_json_bytes(sample), REPORT, level)["match_count"], 16)
            row = sample["cases"]["W01"]
            for field in fields:
                saved = row.pop(field)
                with self.assertRaises(ValueError):
                    comparison.compare(w.canonical_json_bytes(sample), REPORT, level)
                row[field] = saved
            row[fields[-1]] = {"disposition": w.HISTORY, "reasons": {"A-admission": "RECEIVER_WAIVER"}, "full": "0"*64}[level]
            self.assertEqual(comparison.compare(w.canonical_json_bytes(sample), REPORT, level)["match_count"], 15)

    def test_external_cli(self):
        command = [sys.executable, "-I", "-B", "-S", str(HERE / "workflow_comparison.py")]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "export.json"
            subprocess.run([*command, "--inputs", str(path)], check=True, cwd=folder)
            self.assertEqual(json.loads(path.read_bytes()), TABLE)
            for level, fields in comparison.LEVELS.items():
                data = comparison.reader_results(REPORT)
                data["cases"] = {k: {name: row[name] for name in fields} for k, row in data["cases"].items()}
                path.write_bytes(w.canonical_json_bytes(data))
                cmd = [*command, "--compare", str(path), "--level", level]
                self.assertEqual(json.loads(subprocess.check_output(cmd, cwd=folder))["match_count"], 16)
            cmd = cmd[:-2]
            data["cases"]["W01"]["report_sha256"] = "0"*64
            path.write_bytes(w.canonical_json_bytes(data))
            failure = subprocess.run(cmd, capture_output=True, cwd=folder)
            self.assertEqual(failure.returncode, 1)
            self.assertEqual(json.loads(failure.stdout)["match_count"], 15)

    def test_front_door(self):
        raw = w.canonical_json_bytes(CASES["W02"])
        old = api.RecipientAssessor(expected_api_contract=api.API_CONTRACT)
        new = api.RecipientAssessor(expected_api_contract=api.API_CONTRACT_V2)
        with self.assertRaisesRegex(api.AssessmentError, "UNSUPPORTED_FOR_API_CONTRACT"):
            old.assess_workflow(raw)
        self.assertEqual(set(new.capabilities()["evaluators"]), {"receipt_pair", "s3_observation", "unified_workflow"})
        result = new.assess_workflow(raw, requested_checks=["receipt_linkage", "current_permission_to_execute"])
        self.assertEqual(result["api_contract"], api.API_CONTRACT_V2)
        self.assertEqual(result["requested_checks"]["unsupported"], ["current_permission_to_execute"])
        self.assertEqual(result["inputs"]["scenario"], api._raw_identity(raw))
        self.assertEqual(result["native_result"], REPORT["cases"]["W02"]["VATE"])
        for value, code in [(None, "INPUT_TYPE_ERROR"), (bytes(w.MAX_BYTES+1), "INPUT_SIZE_ERROR"), (b"{}", "SCHEMA_INVALID")]:
            with self.assertRaisesRegex(api.AssessmentError, code) as raised:
                new.assess_workflow(value)
            error = raised.exception
            error.context = "x"
            restored = pickle.loads(pickle.dumps(error))
            self.assertEqual((restored.context, restored.as_dict()["api_contract"]), ("x", api.API_CONTRACT_V2))
        for contract in api.SUPPORTED_API_CONTRACTS:
            cli = [sys.executable, "-I", "-B", "-S", str(HERE / "vate_recipient.py"), "--api-contract", contract, "workflow"]
            failed = subprocess.run(cli, capture_output=True)
            self.assertEqual(failed.returncode, 64)
            self.assertEqual(json.loads(failed.stdout)["api_contract"], contract)
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "workflow.json"
                path.write_bytes(raw)
                run = subprocess.run([*cli, "--scenario", str(path)], capture_output=True)
                self.assertEqual(run.returncode, 0 if contract == api.API_CONTRACT_V2 else 64)
                self.assertEqual(json.loads(run.stdout)["api_contract"], contract)

    def test_source_pins(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in api._native_identity(HERE.parents[1], "unified_workflow")["source_files"]:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(HERE.parents[1] / name, root / name)
            source = root / "reference/recipient-assessment/workflow_engine.py"
            new = api.RecipientAssessor(expected_api_contract=api.API_CONTRACT_V2, source_root=root)
            run = subprocess.run

            def after(*args, **kwargs):
                self.assertEqual(args[0][1:4], ["-I", "-B", "-X"])
                self.assertTrue(args[0][4].startswith("pycache_prefix="))
                result = run(*args, **kwargs)
                source.write_bytes(b"changed")
                return result

            for request in (w.canonical_json_bytes(CASES["W01"]), b"{}"):
                shutil.copyfile(HERE / source.name, source)
                with patch.object(api.subprocess, "run", side_effect=after), self.assertRaisesRegex(api.AssessmentError, "SOURCE_MISMATCH"):
                    new.assess_workflow(request)
            with patch.object(api.subprocess, "run") as mock, self.assertRaisesRegex(api.AssessmentError, "SOURCE_MISMATCH"):
                new.assess_workflow(b"{}")
            mock.assert_not_called()

    def test_python_310_syntax(self):
        for path in HERE.glob("*.py"):
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 10))


if __name__ == "__main__":
    unittest.main()

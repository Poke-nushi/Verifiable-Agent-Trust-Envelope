"""Contrast receipt ingestion, a separate direct call and the supplied fields."""

import hashlib
import json
from pathlib import Path
import sys
import unittest

if __spec__ and __spec__.parent:
    from .vate_recipient import RecipientAssessor
else:
    from vate_recipient import RecipientAssessor

ROOT = Path(__file__).resolve().parents[2]
PURCHASE = ROOT / "reference/request-binding/examples/purchase-cap"
R17 = ROOT / "reference/receipt-linkage-example/inputs/R17"
DENIAL = ROOT / "conformance/request-binding-v1/fixtures/deny-over-cap/admission-receipt.json"

sys.path.insert(0, str(ROOT / "reference/vate-verifier-core"))
from vate_verifier_core import VateVerifier
sys.path.pop(0)

HASH = "effective_request_hash"
HASH_FAILURE = "POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH"
OTHER_HASH = "sha-256:" + "0" * 64


def encoded(value):
    """Use the compact JSON encoding shared by the purchase and admission examples."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def rebind(post, admission):
    # Keep the digest valid when the control changes the admission itself.
    post["admission"]["digest"]["value"] = hashlib.sha256(encoded(admission)).hexdigest()


class ReceiptDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.recipient = RecipientAssessor(expected_api_contract="vate-recipient-assessment-api-v1")
        self.core = VateVerifier(verifier_id="urn:example:receipt-reader")
        self.admission_raw = (PURCHASE / "admission-receipt.json").read_bytes()
        self.post_raw = (PURCHASE / "post-execution.json").read_bytes()
        self.admission = json.loads(self.admission_raw)
        self.post = json.loads(self.post_raw)

    def check_pair(self, admission, post, linkage, *failures, issue=None):
        """Check the recipient verdict and the direct call's ordered failures separately."""
        assessment = self.recipient.assess_receipts(admission, post, requested_checks=("receipt_linkage",))
        native = assessment["native_result"]
        self.assertEqual(native["record_linkage"], linkage)
        for role, raw in (("admission", admission), ("post", post)):
            self.assertEqual(assessment["inputs"][role]["byte_length"], len(raw))
            self.assertEqual(assessment["inputs"][role]["raw_sha256"], hashlib.sha256(raw).hexdigest())

        # This call bypasses the recipient's input checks, even for a rejected pair.
        direct = self.core.validate_post_execution_linkage(json.loads(admission), json.loads(post))
        if failures:
            self.assertEqual(direct, {"outcome": "failed", "reason_codes": list(failures)})
        else:
            self.assertEqual(direct["outcome"], "success")
            self.assertIn("EFFECTIVE_REQUEST_HASH_MATCH", direct["reason_codes"])

        if issue is not None:
            role, path = issue
            self.assertEqual([(i["input"], i["kind"], i["path"]) for i in native["input_issues"]],
                             [(role, "schema_invalid", path)])
            self.assertEqual(native["linkage_checks_run"], [])
            self.assertIsNone(native["core_result"])
            self.assertEqual(native["side_effect_check_failures"], [])
        else:
            self.assertEqual(native["input_issues"], [])
            self.assertIn("transaction_runtime_and_effective_request_hash_fields", native["linkage_checks_run"])
            self.assertEqual(native["core_result"], direct)
        return direct

    def test_three_purchase_references(self):
        def request_hash(filename):
            raw = (PURCHASE / filename).read_bytes()
            # The published files already use the purchase profile's JSON encoding.
            self.assertEqual(raw, encoded(json.loads(raw)))
            return "sha-256:" + hashlib.sha256(raw).hexdigest()

        original = request_hash("original.json")
        effective = request_hash("effective.json")
        self.assertNotEqual(original, effective)
        self.assertEqual(self.admission["decision"]["outcome"], "attenuate")
        self.assertEqual(self.admission["request"]["input_hash"], original)
        self.assertEqual(self.admission["attenuation"][HASH], effective)

        # Pin both raw inputs. The two edits leave the admission reference intact.
        self.assertEqual(hashlib.sha256(self.admission_raw).hexdigest(),
                         "78fb3a547428a3a67bc2a597e37decc5bcbbd0fad85618df60d2c5a908ac64c1")
        with self.subTest(reference="effective"):
            self.assertEqual(self.post["execution"][HASH], effective)
            self.assertEqual(hashlib.sha256(self.post_raw).hexdigest(),
                             "3d3ccbf865f05dc3bb109c54360450c79ed0dac86b47f217f91382ff7da5b3c7")
            self.check_pair(self.admission_raw, self.post_raw, "matched")

        with self.subTest(reference="missing"):
            missing = json.loads(self.post_raw)
            del missing["execution"][HASH]
            raw = encoded(missing)
            self.assertEqual(hashlib.sha256(raw).hexdigest(),
                             "ad209b7ee44c0344bf82df0e3600d6b1eabc4b32aee1922083e78d386937bac2")
            self.check_pair(self.admission_raw, raw, "not_assessed", HASH_FAILURE,
                            issue=("post", ["execution"]))

        with self.subTest(reference="original"):
            conflicting = json.loads(self.post_raw)
            conflicting["execution"][HASH] = self.admission["request"]["input_hash"]
            raw = encoded(conflicting)
            self.assertEqual(conflicting["execution"][HASH], original)
            self.assertEqual(hashlib.sha256(raw).hexdigest(),
                             "6398960135a1b3c5ee6e3be686301656524503b2e4927f884ffc43f1fe440d22")
            self.check_pair(self.admission_raw, raw, "mismatch", HASH_FAILURE)

    def test_reformatted_admission_changes_input_identity_but_still_links(self):
        # A trailing newline changes the saved input bytes, but not the JSON object.
        reformatted = self.admission_raw + b"\n"
        self.assertEqual(json.loads(reformatted), self.admission)
        self.assertNotEqual(hashlib.sha256(reformatted).digest(), hashlib.sha256(self.admission_raw).digest())
        self.assertEqual(self.post["admission"]["digest"]["value"],
                         hashlib.sha256(encoded(self.admission)).hexdigest())
        self.check_pair(reformatted, self.post_raw, "matched")

    def test_missing_report_hash_with_and_without_transaction_mismatch(self):
        execution = self.post["execution"]
        del execution[HASH]
        self.assertEqual(execution["transaction_id"], self.admission["request"]["transaction_id"])
        self.check_pair(self.admission_raw, encoded(self.post), "not_assessed", HASH_FAILURE,
                        issue=("post", ["execution"]))

        # The recipient still stops at the same input issue. Only the separate
        # direct call reports the transaction mismatch in its failure list.
        execution["transaction_id"] = "op-other-002"
        self.assertNotEqual(execution["transaction_id"], self.admission["request"]["transaction_id"])
        self.check_pair(self.admission_raw, encoded(self.post), "not_assessed",
                        "POST_EXEC_TRANSACTION_MISMATCH", HASH_FAILURE, issue=("post", ["execution"]))

    def test_malformed_report_hash_stops_at_input(self):
        self.post["execution"][HASH] = "invalid"
        self.check_pair(self.admission_raw, encoded(self.post), "not_assessed", HASH_FAILURE,
                        issue=("post", ["execution", HASH]))

    def test_different_hash_need_not_identify_the_original_request(self):
        self.assertNotIn(OTHER_HASH, (self.admission["request"]["input_hash"], self.admission["attenuation"][HASH]))
        self.post["execution"][HASH] = OTHER_HASH
        self.check_pair(self.admission_raw, encoded(self.post), "mismatch", HASH_FAILURE)

    def test_missing_admission_hash_cannot_fall_back_to_original(self):
        del self.admission["attenuation"][HASH]
        rebind(self.post, self.admission)
        # Also try a report that would match if the original request were substituted.
        for value in (self.post["execution"][HASH], self.admission["request"]["input_hash"]):
            with self.subTest(report_hash=value):
                self.post["execution"][HASH] = value
                self.check_pair(encoded(self.admission), encoded(self.post), "not_assessed", HASH_FAILURE,
                                issue=("admission", ["attenuation"]))

    def test_different_transaction_with_and_without_hash_conflict(self):
        execution = self.post["execution"]
        execution["transaction_id"] = "op-other-002"
        self.assertNotEqual(execution["transaction_id"], self.admission["request"]["transaction_id"])
        self.assertEqual(execution[HASH], self.admission["attenuation"][HASH])
        transaction = "POST_EXEC_TRANSACTION_MISMATCH"
        self.check_pair(self.admission_raw, encoded(self.post), "mismatch", transaction)

        execution[HASH] = self.admission["request"]["input_hash"]
        self.assertNotEqual(execution[HASH], self.admission["attenuation"][HASH])
        self.check_pair(self.admission_raw, encoded(self.post), "mismatch", transaction, HASH_FAILURE)

    def test_missing_runtime_stops_recipient_even_with_hash_conflict(self):
        execution = self.post["execution"]
        del execution["runtime"]
        runtime = "POST_EXEC_RUNTIME_MISMATCH"
        self.check_pair(self.admission_raw, encoded(self.post), "not_assessed", runtime,
                        issue=("post", ["execution"]))

        execution[HASH] = self.admission["request"]["input_hash"]
        self.assertNotEqual(execution[HASH], self.admission["attenuation"][HASH])
        self.check_pair(self.admission_raw, encoded(self.post), "not_assessed", runtime, HASH_FAILURE,
                        issue=("post", ["execution"]))

    def test_missing_result_and_different_receipt_id_share_a_direct_result(self):
        missing = json.loads(self.post_raw)
        del missing["result"]
        generic = "POST_EXEC_LINKAGE_MISMATCH"
        first = self.check_pair(self.admission_raw, encoded(missing), "not_assessed", generic,
                                issue=("post", []))
        self.post["admission"]["receipt_id"] = "admrec-areq-other"
        second = self.check_pair(self.admission_raw, encoded(self.post), "mismatch", generic)
        self.assertEqual(first, second)

    def test_allow_selects_input_hash(self):
        admission = (R17 / "admission.json").read_bytes()
        post = (R17 / "post.json").read_bytes()
        receipt, report = json.loads(admission), json.loads(post)
        self.assertEqual(receipt["decision"]["outcome"], "allow")
        self.assertEqual(report["execution"][HASH], receipt["request"]["input_hash"])
        self.check_pair(admission, post, "matched")
        report["execution"][HASH] = OTHER_HASH
        self.check_pair(admission, encoded(report), "mismatch", HASH_FAILURE)

    def test_equal_hash_does_not_override_denial(self):
        raw = DENIAL.read_bytes()
        denied = json.loads(raw)
        self.assertEqual(denied["decision"]["outcome"], "deny")
        # Build a report claiming allow for the denied request. Align the other
        # references so a stale digest, transaction or runtime cannot explain it.
        self.post["admission"].update(decision="allow", receipt_id=denied["receipt_id"],
                                      uri="urn:vate:example:denied-control")
        rebind(self.post, denied)
        self.post["execution"].update(transaction_id=denied["request"]["transaction_id"],
                                      runtime=denied["subject"]["runtime"],
                                      effective_request_hash=denied["request"]["input_hash"])
        self.check_pair(raw, encoded(self.post), "mismatch", "POST_EXEC_ADMISSION_DENIED")

    def test_equal_hash_does_not_override_new_permit_requirement(self):
        self.admission["attenuation"]["require_new_permit"] = True
        rebind(self.post, self.admission)
        self.assertEqual(self.post["execution"][HASH], self.admission["attenuation"][HASH])
        self.check_pair(encoded(self.admission), encoded(self.post), "mismatch", "POST_EXEC_ADMISSION_DENIED")

    def test_time_failure_is_not_specific_to_late_completion(self):
        for label, field, value, issue in (
            ("invalid", "finished_at", "invalid", ("post", ["execution", "finished_at"])),
            ("before issuance", "started_at", "2026-11-12T00:00:00Z", None),
            ("before start", "finished_at", "2026-11-12T00:00:01Z", None),
            ("after expiry", "finished_at", "2026-11-12T00:07:00Z", None),
        ):
            with self.subTest(condition=label):
                post = json.loads(self.post_raw)
                post["execution"][field] = value
                self.check_pair(self.admission_raw, encoded(post), "not_assessed" if issue else "mismatch",
                                "POST_EXEC_ADMISSION_EXPIRED", issue=issue)


if __name__ == "__main__":
    unittest.main()

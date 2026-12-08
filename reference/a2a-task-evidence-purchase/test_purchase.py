"""Regression checks for receipt delivery, task identity and receiver-selected trust."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from capture import capture
from receive import (ADMISSION, HERE, POSTS, assess, citation_in, payload_digests_match,
                     reference_matches, select_source, sha, split_task, task_blocker)


class PurchaseEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = os.environ.get("CAPSULE_EVIDENCE_SOURCE")
        if not source:
            raise RuntimeError("set CAPSULE_EVIDENCE_SOURCE to the pinned capsule-evidence checkout")
        cls.source = Path(source).resolve()
        select_source(cls.source)
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        original = Path(temporary.name) / "original"
        cls.results = capture(cls.source, original)
        cls.packet = Path(temporary.name) / "relocated purchase"
        shutil.move(original, cls.packet)
        cls.receiver = json.loads((cls.packet / "receiver.json").read_bytes())
        cls.task = (cls.packet / "within-task.json").read_bytes()
        cls.admission = ADMISSION.read_bytes()
        cls.within = POSTS["within"].read_bytes()

    def receive_cli(self, *args, receiver=None):
        return subprocess.run(
            [sys.executable, "-IB", str(HERE / "receive.py"), "--upstream", str(self.source),
             "--receiver", str(receiver or self.packet / "receiver.json"), *map(str, args)],
            capture_output=True, text=True,
        )

    def test_two_amounts_one_limit(self):
        for name, amount, finding in (("within", "24.50", "within_limit"), ("over", "30.00", "over_limit")):
            with self.subTest(name=name):
                row = self.results[name]
                self.assertEqual("PASS", row["upstream"]["taskBinding"])
                self.assertTrue(row["receipt_task_matches"])
                self.assertTrue(row["received_receipt_matches"])
                self.assertEqual({"value": "25.00", "currency": "USD"}, row["limit"])
                self.assertEqual({"value": amount, "currency": "USD"}, row["receipt_amount"])
                self.assertEqual(finding, row["reported_amount"])
                self.assertIsNone(row["not_assessed_reason"])
                self.assertTrue(row["receipt_supplied"])
                self.assertIn("signatures_and_issuer_authority", row["vate"]["not_checked"])
        over = self.results["over"]["vate"]
        self.assertEqual(["POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED"], over["core"]["reason_codes"])
        self.assertTrue(over["amount_failures"])

    def test_late_receipt_replays_after_moving_packet(self):
        before = assess(self.task, self.receiver, self.admission, None)
        after = assess(self.task, self.receiver, self.admission, self.within)
        self.assertIsNone(before["vate"])
        self.assertEqual({"value": "25.00", "currency": "USD"}, before["limit"])
        self.assertIsNone(before["receipt_amount"])
        self.assertEqual("not_assessed", before["reported_amount"])
        self.assertEqual("awaiting_receipt", before["not_assessed_reason"])
        self.assertFalse(before["receipt_supplied"])
        self.assertEqual("within_limit", after["reported_amount"])
        self.assertIsNone(after["not_assessed_reason"])
        for key in ("task_file_sha256", "evidence_id", "upstream", "cited_receipt_sha256"):
            self.assertEqual(before[key], after[key])
        self.assertEqual(before, self.results["before_delivery"])
        self.assertEqual(after, self.results["after_delivery"])

    def test_only_the_cited_file_is_accepted(self):
        for raw in (POSTS["over"].read_bytes(), self.within + b"\n"):
            row = assess(self.task, self.receiver, self.admission, raw)
            self.assertEqual("PASS", row["upstream"]["taskBinding"])
            self.assertIs(row["received_receipt_matches"], False)
            self.assertIsNone(row["vate"])
            self.assertEqual("not_assessed", row["reported_amount"])
            self.assertTrue(row["receipt_supplied"])
            self.assertEqual("receipt_digest_mismatch", row["not_assessed_reason"])

    def test_receiver_selects_the_admission(self):
        row = assess(self.task, self.receiver, self.admission + b"\n", self.within)
        self.assertTrue(row["received_receipt_matches"])
        self.assertFalse(row["selected_purchase"])
        self.assertIsNone(row["vate"])
        self.assertEqual("purchase_selection_mismatch", row["not_assessed_reason"])

    def test_references_belong_to_one_purchase_history(self):
        within = json.loads(self.task)
        over = json.loads((self.packet / "over-task.json").read_bytes())
        within_bundle, within_evidence, _ = split_task(within)
        over_bundle, over_evidence, over_business = split_task(over)
        transaction = json.loads(self.admission)["request"]["transaction_id"]
        self.assertIsNone(citation_in(within_bundle, over_business, transaction))
        self.assertFalse(reference_matches(within, over_evidence, over_bundle))
        # An artifact or reference from the other saved history cannot establish a pending delivery.
        for field, replacement, reason in (
            ("artifacts", [*over_business, within_evidence], "receipt_citation_unverified"),
            ("metadata", over["metadata"], "task_evidence_unverified"),
        ):
            with self.subTest(field=field):
                task = json.dumps({**within, field: replacement}).encode()
                row = assess(task, self.receiver, self.admission, None)
                self.assertEqual(reason, row["not_assessed_reason"])

    def test_recorder_authority_is_required_with_or_without_the_receipt(self):
        another_selection = {**self.receiver, "producer_key": "ab" * 32}
        for post in (None, self.within, POSTS["over"].read_bytes()):
            with self.subTest(receipt_supplied=post is not None, is_cited=post == self.within):
                row = assess(self.task, another_selection, self.admission, post)
                self.assertEqual("PASS", row["upstream"]["producerSignature"])
                self.assertEqual("FAIL", row["upstream"]["identityAuthorityBinding"])
                self.assertEqual("not_assessed", row["reported_amount"])
                self.assertEqual("trust_not_verified", row["not_assessed_reason"])
                self.assertEqual(post is not None, row["receipt_supplied"])

    def test_unicode_recording_policy_binds_both_digests(self):
        with tempfile.TemporaryDirectory() as work, patch("capture.CAPTURE_POLICY", "purchase-購入記録-v1"):
            packet = Path(work) / "purchase"
            results = capture(self.source, packet)
            task = json.loads((packet / "within-task.json").read_bytes())
            bundle, _, _ = split_task(task)
            capsule_input = bundle["capsule"]["model_attestation"]["compute_attestation"]["agent_input_digest"]
            self.assertNotEqual(bundle["evidenceId"], capsule_input)
            for case, amount in (("within", "within_limit"), ("over", "over_limit")):
                row = results[case]
                self.assertTrue(row["task_reference"])
                self.assertTrue(row["received_receipt_matches"])
                self.assertEqual(amount, row["reported_amount"])

    def test_missing_task_or_artifact_reference_is_reported(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "task.json"
            for location in ("task", "evidence_artifact"):
                with self.subTest(location=location):
                    task = json.loads(self.task)
                    _, evidence, _ = split_task(task)
                    container = task if location == "task" else evidence
                    del container["metadata"]
                    path.write_text(json.dumps(task), encoding="utf-8")
                    response = self.receive_cli("--task", path, "--post", POSTS["within"])
                    self.assertEqual(0, response.returncode, response.stderr)
                    row = json.loads(response.stdout)
                    self.assertFalse(row["task_reference"])
                    self.assertTrue(row["received_receipt_matches"])
                    self.assertEqual("task_evidence_unverified", row["not_assessed_reason"])
                    self.assertEqual("not_assessed", row["reported_amount"])

    def test_payload_must_match_its_evidence_id_and_signed_capsule(self):
        within, _, _ = split_task(json.loads(self.task))
        over, _, _ = split_task(json.loads((self.packet / "over-task.json").read_bytes()))
        for record in (within, over):
            self.assertTrue(payload_digests_match(
                record["taskEvidencePayload"], record["evidenceId"], record["capsule"],
            ))

        payload = within["taskEvidencePayload"]
        self.assertFalse(payload_digests_match(payload, within["evidenceId"], over["capsule"]))
        self.assertFalse(payload_digests_match(payload, over["evidenceId"], within["capsule"]))

    def test_failed_capsule_input_check_blocks_a_matching_receipt(self):
        with patch("capsule_emit.verify.verify_input_digest") as capsule_check:
            capsule_check.return_value.ok = False
            row = assess(self.task, self.receiver, self.admission, self.within)
        verified = self.results["within"]
        self.assertEqual("within_limit", verified["reported_amount"])
        self.assertEqual(verified["upstream"], row["upstream"])
        self.assertTrue(row["received_receipt_matches"])
        self.assertFalse(row["task_reference"])
        self.assertEqual("task_evidence_unverified", row["not_assessed_reason"])
        self.assertEqual("not_assessed", row["reported_amount"])
        self.assertIsNone(row["vate"])

    def test_cli_reports_amount_and_next_step(self):
        task = ["--task", self.packet / "within-task.json"]
        for case, args in (
            ("before_delivery", task),
            ("after_delivery", [*task, "--post", POSTS["within"]]),
            ("other_receipt", [*task, "--post", POSTS["over"]]),
            ("over", ["--task", self.packet / "over-task.json", "--post", POSTS["over"]]),
        ):
            with self.subTest(case=case):
                run = self.receive_cli(*args)
                self.assertEqual(0, run.returncode, run.stderr)
                self.assertEqual(self.results[case], json.loads(run.stdout))

        wrong_admission = ADMISSION.with_name("admission-allow-mcp-oauth-resource-indicator-aligned.example.json")
        for delivery_args, supplied in (([], False), (["--post", POSTS["within"]], True)):
            run = self.receive_cli(*task, "--admission", wrong_admission, *delivery_args)
            self.assertEqual(0, run.returncode, run.stderr)
            report = json.loads(run.stdout)
            self.assertEqual("purchase_selection_mismatch", report["not_assessed_reason"])
            self.assertEqual(supplied, report["receipt_supplied"])
            self.assertIsNone(report["received_receipt_matches"])

        unreadable = self.receive_cli("--task", self.packet / "missing-task.json")
        self.assertEqual(2, unreadable.returncode)
        self.assertEqual("", unreadable.stdout)

    def test_cli_requires_the_selected_witness_before_waiting(self):
        settings = {**self.receiver, "ts_url": "urn:example:unselected-witness"}
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "another-receiver.json"
            path.write_text(json.dumps(settings), encoding="utf-8")
            for args in ([], ["--post", POSTS["within"]]):
                run = self.receive_cli("--task", self.packet / "within-task.json", *args, receiver=path)
                self.assertEqual(0, run.returncode, run.stderr)
                report = json.loads(run.stdout)
                self.assertEqual("PASS", report["upstream"]["identityAuthorityBinding"])
                self.assertEqual("INCONCLUSIVE", report["upstream"]["externalRegistration"])
                self.assertEqual("trust_not_verified", report["not_assessed_reason"])

    def test_unusable_selected_admission_is_not_ready_to_wait(self):
        for change, reason in (
            ({"require_new_permit": True}, "admission_not_usable"),
            ({"effective_constraints": {}}, "admission_not_usable"),
            ({"effective_constraints": {"tool_allowlist": ["merchant.checkout.confirm"]}}, "amount_not_comparable"),
            ({"effective_constraints": {"max_amount": {"currency": "USD", "value": "0.000000001"}}},
             "amount_not_comparable"),
        ):
            with self.subTest(change=change):
                admission = json.loads(self.admission)
                admission["attenuation"].update(change)
                raw = json.dumps(admission).encode()
                recipient = {**self.receiver, "admission_file_sha256": sha(raw)}
                row = assess(self.task, recipient, raw, None)
                self.assertEqual(reason, row["not_assessed_reason"])
                self.assertIsNone(row["vate"])

    def test_each_required_upstream_check_blocks_waiting(self):
        report = self.results["before_delivery"]
        groups = {
            "task_evidence_unverified": ("contentBinding", "taskBinding", "producerSignature",
                                         "localInclusion", "checkpointSignature"),
            "trust_not_verified": ("identityAuthorityBinding", "externalRegistration"),
        }
        for reason, checks in groups.items():
            for name in checks:
                with self.subTest(check=name):
                    states = {**report["upstream"], name: "INCONCLUSIVE"}
                    self.assertEqual(reason, task_blocker({**report, "upstream": states}))

    def test_cited_inputs_with_unresolved_linkage_or_amount(self):
        receipts = {
            "vate_inputs_invalid": ADMISSION,
            "receipt_task_mismatch": ADMISSION.with_name("post-execution-linkage-mismatch.example.json"),
            "vate_linkage_mismatch": ADMISSION.with_name("post-execution-runtime-mismatch.example.json"),
            "amount_not_comparable": ADMISSION.with_name("post-execution-effective-constraints-aggregate-exceeded.example.json"),
        }
        with tempfile.TemporaryDirectory() as work:
            packet = Path(work) / "purchase"
            with patch.dict(POSTS, receipts):
                capture(self.source, packet)
            for reason, receipt_path in receipts.items():
                with self.subTest(reason=reason):
                    run = self.receive_cli("--task", packet / f"{reason}-task.json", "--post", receipt_path,
                                           receiver=packet / "receiver.json")
                    self.assertEqual(0, run.returncode, run.stderr)
                    row = json.loads(run.stdout)
                    self.assertTrue(row["received_receipt_matches"])
                    self.assertEqual("not_assessed", row["reported_amount"])
                    self.assertEqual(reason, row["not_assessed_reason"])

    def test_published_vector_uses_observed_artifact_ids(self):
        row = self.results["upstream_positive_vector"]
        self.assertEqual("PASS", row["archived_taskBinding"])
        self.assertEqual("FAIL", row["observed_taskBinding"])
        self.assertNotEqual(row["observed_artifact_ids"], row["projected_artifact_ids"])

    def test_cited_unreadable_receipt_keeps_the_delivery_finding(self):
        originals = {"array": b"[]", "plain_text": b"receipt pending", "duplicate_key": b'{"a":1,"a":2}'}
        with tempfile.TemporaryDirectory() as work:
            packet = Path(work) / "purchase"
            paths = {}
            for name, raw in originals.items():
                paths[name] = Path(work) / f"{name}.json"
                paths[name].write_bytes(raw)
            with patch.dict(POSTS, paths):
                capture(self.source, packet)
            for name, path in paths.items():
                with self.subTest(original=name):
                    response = self.receive_cli("--task", packet / f"{name}-task.json", "--post", path,
                                                receiver=packet / "receiver.json")
                    self.assertEqual(0, response.returncode, response.stderr)
                    row = json.loads(response.stdout)
                    self.assertTrue(row["receipt_supplied"])
                    self.assertTrue(row["received_receipt_matches"])
                    self.assertEqual("not_assessed", row["reported_amount"])
                    self.assertEqual("vate_inputs_invalid", row["not_assessed_reason"])
                    self.assertEqual([("post", "invalid_input")],
                                     [(issue["input"], issue["kind"]) for issue in row["vate"]["input_issues"]])


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() and result.testsRun > len(result.skipped) else 1)

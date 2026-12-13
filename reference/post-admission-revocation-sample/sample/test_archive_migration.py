"""Re-read synthetic post-cutover originals, with independently selected archive and receiver policies."""
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from audit_notice import audit
from contract import ROOT, VerificationUnavailable, b64, decode, encode, sha, unb64, unurl64, url64
from legacy_selection import decoded_fingerprint
from migration_fixture import ml_dsa_test_capability
from status_migration import ES, PQ, key_label, parse_notice
from test_archive_audit import check_timestamp_paths, set_witness_interval, utc

FIXTURE = ROOT / "fixtures/archive-audit/cutover"
CASE = "synthetic-post-cutover-revocation"
BOUND = 1796636714
CAPABLE = ml_dsa_test_capability() == "supported"


class Cutover(unittest.TestCase):
    def setUp(self):
        self.raw = (FIXTURE / "notice.jws").read_bytes()
        self.selection = (FIXTURE / "selection.json").read_bytes()
        self.packet = decode((FIXTURE / "packet.json").read_bytes())
        self.trust = decode((FIXTURE / "trust.json").read_bytes())
        self.migration = self.trust["migration"]
        self.key = self.migration["issuer_key"]
        self.policy = decode(self.object(self.migration["policy"]))
        self.generated = parse_notice(self.raw).payload["generated_at"]

    def object(self, ref):
        return unb64(self.packet["objects"][ref["sha256"]])

    def store(self, raw, at):
        self.packet["objects"][sha(raw)] = b64(raw)
        return {"sha256": sha(raw), "known_at": at}

    def read(self, *, by=BOUND, at=BOUND + 1):
        return audit(self.raw, self.selection, encode(self.packet), encode(self.trust), CASE, utc(by), utc(at))

    def choose_predecessor(self):
        self.migration["issuer_key"] = self.policy["predecessor"]["key"]
        self.migration["registration"] = None
        self.trust["issuer_history"] = {key_label(self.migration["issuer_key"]): []}

    def preselect(self, start, end):
        public = self.object(self.migration["registration"]["public_key"])
        self.policy["successor"] = {"mode": "preselected", "key": self.key, "public_pem": b64(public),
                                    "not_before": start, "expires_at": end}
        self.migration["policy"] = self.store(encode(self.policy), self.migration["policy"]["known_at"])
        self.migration["registration"] = None

    def test_documented_cli_after_cutover(self):
        args = [sys.executable, "-E", "-s", "-B", str(ROOT / "sample/audit_notice.py")]
        for flag, name in (("notice", "notice.jws"), ("selection", "selection.json"),
                           ("packet", "packet.json"), ("trust", "trust.json")):
            args.extend(["--" + flag, str(FIXTURE / name)])
        with TemporaryDirectory() as working:
            result = subprocess.run([*args, "--case", CASE, "--deadline", utc(BOUND), "--as-of", utc(BOUND + 1)],
                                    check=True, capture_output=True, cwd=working, timeout=30)
            self.assertEqual(list(Path(working).iterdir()), [])
        r = decode(result.stdout)
        self.assertEqual((r["existence"]["by_deadline"], r["existence"]["earliest_supported_upper"]),
                         ("established", utc(BOUND)))
        self.assertEqual(r["case_link"]["status"], "matched")
        self.assertEqual(r["operation_stopped"], "not_assessed")
        if CAPABLE:
            self.assertEqual(r["selected_notice"]["signature_key"], self.key)
            self.assertEqual(r["signing"]["issuer_grant"]["source"], "registration")
            self.assertEqual([v["use"] for v in r["receiver_decisions"]["attempts"]], ["held", "adopted"])
        else:
            self.assertEqual(r["selected_notice"]["basis"], "signature_algorithm_unsupported")
            self.assertEqual(r["receiver_decisions"]["status"], "unproven")

    def test_temporary_paths_preserve_the_selected_timestamp_certificate(self):
        check_timestamp_paths(self, BOUND)

    def test_receiver_key_outages_do_not_block_the_selected_successor(self):
        baseline = self.read()
        selected = decode(self.selection)
        for role in ("runtime", "authority"):
            blocked = unb64(selected[role + "_public_pem"])

            def convert(key):
                if key == blocked:
                    raise ValueError("OpenSSL operation failed")
                return decoded_fingerprint(key)

            with self.subTest(role=role), patch("legacy_selection.decoded_fingerprint", side_effect=convert):
                report = self.read()
                for finding in ("selected_notice", "signing", "existence"):
                    self.assertEqual(report[finding], baseline[finding])
                if CAPABLE:
                    self.assertEqual(report["selected_notice"]["status"], "matched")
                    self.assertEqual(report["signing"]["status"], "witnessed_within_grant")
                    self.assertEqual(report["receiver_decisions"], {
                        "status": "unproven", "basis": "verifier_unavailable", "reason": "process_failed"})
                else:
                    self.assertEqual(report["selected_notice"]["basis"], "signature_algorithm_unsupported")
                    self.assertEqual(report["receiver_decisions"]["status"], "unproven")
        self.assertEqual(self.read(), baseline)

    def test_unavailable_predecessor_cannot_be_replaced_by_a_dual_signer(self):
        self.raw = (FIXTURE / "resigned.jws.json").read_bytes()
        self.choose_predecessor()
        baseline = self.read()
        self.assertEqual(baseline["selected_notice"]["signature_key"]["alg"], ES)
        with patch.dict(self.trust, native=None), patch("status_migration.pq_verify") as unselected:
            self.assertEqual(self.read()["selected_notice"], baseline["selected_notice"])
            unselected.assert_not_called()
        with patch("legacy_selection.decoded_fingerprint", side_effect=ValueError("OpenSSL operation failed")):
            report = self.read()
        for finding in ("selected_notice", "receiver_decisions"):
            self.assertEqual(report[finding], {"status": "unproven", "basis": "verifier_unavailable",
                                              "reason": "process_failed"})
        self.assertEqual(report["existence"], baseline["existence"])
        self.assertEqual(self.read(), baseline)

    def test_unknown_legacy_encoding_preserves_other_audit_findings(self):
        selected = decode(self.selection)
        pem = unb64(selected["runtime_public_pem"])
        der = unb64(b"".join(pem.splitlines()[1:-1]).decode("ascii"))
        body = b64(bytes((der[0], der[1] + 1, der[2], 0x81)) + der[3:])
        changed = ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) +
                   "\n-----END PUBLIC KEY-----\n").encode()
        selected["runtime_public_pem"] = b64(changed)
        self.selection = encode(selected)
        self.trust["selection_sha256"] = sha(self.selection)
        self.policy["selection_sha256"] = sha(self.selection)
        self.migration["policy"] = self.store(encode(self.policy), self.migration["policy"]["known_at"])
        baseline = self.read()
        def convert(key):
            if key == changed:
                raise ValueError("OpenSSL operation failed")
            return decoded_fingerprint(key)
        with patch("legacy_selection.decoded_fingerprint", side_effect=convert):
            report = self.read()
        self.assertEqual(report["selected_notice"], baseline["selected_notice"])
        if CAPABLE:
            self.assertEqual(report["selected_notice"]["status"], "matched")
        # The export still embeds the original selection, so this mismatch is
        # independently knowable even while the replacement encoding is unresolved.
        self.assertEqual(baseline["receiver_decisions"],
                         {"status": "unproven", "basis": "invalid_or_mismatched_evidence"})
        self.assertEqual(report["receiver_decisions"], baseline["receiver_decisions"])
        self.assertEqual(report["existence"], baseline["existence"])
        self.assertEqual(report["case_link"], baseline["case_link"])
        self.assertEqual(self.read(), baseline)

    def test_signer_selection_reasons_precede_legacy_key_decoding(self):
        def check(basis):
            expected = {"status": "unproven", "basis": basis}
            self.assertEqual(self.read()["selected_notice"], expected)
            with patch("legacy_selection.decoded_fingerprint", side_effect=ValueError("OpenSSL operation failed")):
                self.assertEqual(self.read()["selected_notice"], expected)

        registration = self.migration["registration"]
        with patch.dict(self.migration, registration=None):
            check("successor_key_unselected")
        ref = registration["public_key"]
        for replacement, basis in ((None, "record_missing"),
                                   ({**ref, "known_at": BOUND + 2}, "not_yet_available"),
                                   ({**ref, "sha256": "0" * 64}, "object_missing"),
                                   (self.migration["policy"], "invalid_or_mismatched_evidence")):
            with self.subTest(basis=basis), patch.dict(registration, public_key=replacement):
                check(basis)
        with patch.dict(self.packet["objects"], {ref["sha256"]: b64(b"other original")}):
            check("invalid_or_mismatched_evidence")
        registrar = self.policy["successor"]["registrar"]
        with patch.dict(self.migration, issuer_key=registrar["key"]), patch.dict(
                self.trust, issuer_history={key_label(registrar["key"]): []}):
            with patch.dict(registration, public_key=self.store(unb64(registrar["public_pem"]), BOUND)):
                check("invalid_or_mismatched_evidence")
        self.preselect(self.generated - 1, self.generated + 1)
        with patch.dict(self.migration, issuer_key=registrar["key"]), patch.dict(
                self.trust, issuer_history={key_label(registrar["key"]): []}):
            check("invalid_or_mismatched_evidence")
        self.choose_predecessor()
        check("selected_signature_missing")

    def test_custody_must_name_the_export_even_when_its_verifier_is_unavailable(self):
        # Both records are signed originals from the packet, for different purposes.
        records = self.trust["records"]
        with patch("audit_notice.decode_key", side_effect=VerificationUnavailable("timeout")):
            self.assertEqual(self.read()["receiver_decisions"]["basis"], "verifier_unavailable")
            with patch.dict(records, custody=records["sign"]):
                self.assertEqual(self.read()["receiver_decisions"],
                                 {"status": "unproven", "basis": "invalid_or_mismatched_evidence"})

    def test_inner_export_conflict_precedes_custody_verifier_outage(self):
        native = self.trust["native"]
        export = decode(self.object(native["export"]))
        records = self.trust["records"]
        custody = decode(self.object(records["custody"]))
        decision = next(e["body"] for e in reversed(export["events"]) if e["kind"] == "decision")
        with patch("audit_notice.decode_key", side_effect=VerificationUnavailable("timeout")):
            original = self.read()
            self.assertEqual(original["receiver_decisions"]["basis"], "verifier_unavailable")
            decision["proof_sha256"] = "0" * 64
            native["export"] = self.store(encode(export), native["export"]["known_at"])
            # Let the outer references agree. The signature remains unverified.
            custody["body"]["export"] = native["export"]["sha256"]
            records["custody"] = self.store(encode(custody), records["custody"]["known_at"])
            changed = self.read()
            self.assertEqual(changed["receiver_decisions"],
                             {"status": "unproven", "basis": "invalid_or_mismatched_evidence"})
            for independent in ("case_link", "existence", "selected_notice"):
                self.assertEqual(changed[independent], original[independent])

    def test_attempt_substitution_changes_only_the_receiver_finding_during_custody_outage(self):
        native, records = self.trust["native"], self.trust["records"]
        export = decode(self.object(native["export"]))
        earlier, *_, last = [e["body"] for e in export["events"] if e["kind"] == "decision"]
        self.assertEqual(last["reason"], "revoked")
        self.assertNotEqual(last["attempt_id"], earlier["attempt_id"])
        with patch("audit_notice.decode_key", side_effect=VerificationUnavailable("timeout")):
            original = self.read()
            self.assertEqual(original["receiver_decisions"]["basis"], "verifier_unavailable")
            last.update({k: earlier[k] for k in ("proof", "proof_sha256")})
            native["export"] = self.store(encode(export), native["export"]["known_at"])
            custody = decode(self.object(records["custody"]))
            custody["body"]["export"] = native["export"]["sha256"]
            records["custody"] = self.store(encode(custody), records["custody"]["known_at"])
            changed = self.read()
            self.assertEqual(changed["receiver_decisions"],
                             {"status": "unproven", "basis": "invalid_or_mismatched_evidence"})
            for independent in ("case_link", "existence", "selected_notice"):
                self.assertEqual(changed[independent], original[independent])

    def test_timestamp_selection_error_survives_missing_timestamp_tool(self):
        import archive_time
        with patch.object(archive_time, "OPENSSL", None):
            original = self.read()
            with patch.dict(self.trust["authorities"]["archive"], control=""):
                changed = self.read()
            self.assertEqual(original["existence"]["stamps"][0]["basis"], "verifier_unavailable")
            self.assertEqual(changed["existence"]["stamps"][0]["basis"], "invalid_authority")
            self.assertEqual(original["selected_notice"], changed["selected_notice"])

    def test_unselected_timestamp_authority_is_known_without_a_verifier(self):
        import archive_time
        # A verifier without historical-time options starts in the same
        # state as a stopped tool. Check a selected root on this host first.
        control = self.read()["existence"]["stamps"][0]["basis"]
        self.assertIn(control, ("supported", "verifier_unavailable"))
        original = self.trust["stamps"][0]
        self.trust["stamps"].append({**original, "id": "child", "parent": original["id"]})
        original["tsa"] = "unselected"
        baseline = self.read()
        with patch.object(archive_time, "OPENSSL", None):
            stopped = self.read()
            with patch.dict(original, known_at=BOUND + 2):
                future = self.read()
        for report in (baseline, stopped, self.read()):
            evidence = report["existence"]
            self.assertEqual(evidence["stamps"][0]["basis"], "authority_or_parent_unavailable")
            self.assertEqual(evidence["by_deadline"], "unproven")
            self.assertEqual(report["selected_notice"], baseline["selected_notice"])
        # The child selects a real authority, but its parent has not been verified.
        self.assertEqual(stopped["existence"]["stamps"][1]["basis"], "verifier_unavailable")
        expected = "authority_or_parent_unavailable" if control == "supported" else "verifier_unavailable"
        self.assertEqual(baseline["existence"]["stamps"][1]["basis"], expected)
        self.assertEqual([s["id"] for s in future["existence"]["stamps"]], ["child"])

    def test_missing_signature_verdict_leaves_the_notice_unproven(self):
        import contract
        self.raw = (FIXTURE / "resigned.jws.json").read_bytes()
        self.choose_predecessor()
        self.trust["native"] = None
        baseline = self.read()
        self.assertEqual(baseline["selected_notice"]["status"], "matched")
        installed = contract.openssl

        def stopped(*cmd, **kwargs):
            if cmd[0] == "dgst":
                return subprocess.CompletedProcess(cmd, 0, b"", b"")
            return installed(*cmd, **kwargs)

        with patch("contract.openssl", stopped):
            changed = self.read()
        self.assertEqual(changed["selected_notice"], {"status": "unproven", "basis": "verifier_unavailable",
                                                      "reason": "process_failed"})
        self.assertEqual(changed["existence"], baseline["existence"])
        self.assertEqual(self.read(), baseline)

    def test_timestamp_key_conversion_failure_is_not_a_policy_verdict(self):
        import archive_time
        run = archive_time.run

        def stopped(*args, **kwargs):
            if args[:2] == ("pkey", "-pubin"):
                return subprocess.CompletedProcess(args, 1, b"", b"")
            return run(*args, **kwargs)

        baseline = self.read()
        with patch("archive_time.run", side_effect=stopped):
            result = self.read()
            with patch.dict(self.trust["authorities"]["archive"], control=""):
                invalid = self.read()
        self.assertEqual(invalid["existence"]["stamps"][0]["basis"], "invalid_authority")
        self.assertEqual(baseline["existence"]["by_deadline"], "established")
        self.assertEqual(result["existence"]["by_deadline"], "unproven")
        self.assertEqual(result["existence"]["stamps"][0]["basis"], "verifier_unavailable")
        self.assertEqual(result["selected_notice"], baseline["selected_notice"])
        self.assertEqual(result["receiver_decisions"], baseline["receiver_decisions"])
        self.assertEqual(self.read(), baseline)

    def test_missing_and_contradictory_inputs_survive_a_key_decoder_outage(self):
        original_trust, original_packet = deepcopy(self.trust), deepcopy(self.packet)
        original_raw = self.raw
        runtime = unb64(decode(self.selection)["runtime_public_pem"])

        def convert(key):
            if key == runtime:
                raise ValueError("OpenSSL operation failed")
            return decoded_fingerprint(key)

        for condition, basis in (("export_missing", "export_missing"),
                                 ("future", "not_yet_available"), ("absent", "object_missing"),
                                 ("digest", "invalid_or_mismatched_evidence"),
                                 ("anchor", "invalid_or_mismatched_evidence"),
                                 ("policy", "invalid_or_mismatched_evidence"),
                                 ("notice", "invalid_or_mismatched_evidence"),
                                 ("sequence", "invalid_or_mismatched_evidence")):
            with self.subTest(condition=condition):
                self.trust, self.packet, self.raw = deepcopy(original_trust), deepcopy(original_packet), original_raw
                native = self.trust["native"]
                if condition == "export_missing":
                    self.trust["native"] = None
                elif condition == "future":
                    native["export"]["known_at"] = BOUND + 2
                elif condition == "absent":
                    self.packet["objects"].pop(native["export"]["sha256"])
                elif condition == "digest":
                    self.packet["objects"][native["export"]["sha256"]] = b64(b"{}")
                elif condition in ("anchor", "policy"):
                    native[condition] = b64(b"{}")
                elif condition == "notice":
                    self.raw = b"corrupt"
                else:
                    self.trust["sequence"] = 999
                normal = self.read()
                with patch("legacy_selection.decoded_fingerprint", side_effect=convert):
                    outage = self.read()
                self.assertEqual(normal["receiver_decisions"], {"status": "unproven", "basis": basis})
                self.assertEqual(outage["receiver_decisions"], normal["receiver_decisions"])
                for finding in ("existence", "case_link"):
                    self.assertEqual(outage[finding], normal[finding])
                if condition in ("notice", "sequence"):
                    self.assertEqual(outage["selected_notice"],
                                     {"status": "unproven", "basis": "invalid_or_mismatched_evidence"})
                self.assertEqual(outage["selected_notice"], normal["selected_notice"])
                self.assertEqual(self.read(), normal)

    def test_archived_binary_key_on_a_pem_only_decoder(self):
        self.raw = (FIXTURE / "resigned.jws.json").read_bytes()
        self.choose_predecessor()
        self.trust["native"] = None
        selection = decode(self.selection)
        pem = unb64(selection["authority_public_pem"])
        binary = unb64(b"".join(pem.splitlines()[1:-1]).decode("ascii"))
        selection["authority_public_pem"] = b64(binary)
        self.selection = encode(selection)
        self.trust["selection_sha256"] = sha(self.selection)
        self.policy["selection_sha256"] = sha(self.selection)
        self.migration["policy"] = self.store(encode(self.policy), self.migration["policy"]["known_at"])

        def pem_only(key):
            if key == binary:
                raise ValueError("OpenSSL operation failed")
            return decoded_fingerprint(key)

        with patch("legacy_selection.decoded_fingerprint", side_effect=pem_only):
            report = self.read()
        self.assertEqual(report["selection_sha256"], sha(self.selection))
        self.assertEqual(report["selected_notice"]["status"], "matched")
        self.assertEqual(report["receiver_decisions"]["basis"], "export_missing")

    def test_unsupported_or_failed_signature_tool_preserves_timestamp(self):
        for issue, basis in (("unsupported", "signature_algorithm_unsupported"),
                             (VerificationUnavailable("timeout"), "verifier_unavailable")):
            with self.subTest(issue=str(issue)), patch("status_migration.pq_verify") as verify:
                if isinstance(issue, Exception):
                    verify.side_effect = issue
                else:
                    verify.return_value = issue
                r = self.read()
                expected = {"status": "unproven", "basis": basis}
                if isinstance(issue, VerificationUnavailable):
                    expected["reason"] = issue.code
                self.assertEqual(r["selected_notice"], expected)
                if issue == "unsupported":
                    self.assertEqual(r["receiver_decisions"], {
                        "status": "unproven", "basis": "verifier_unavailable",
                        "reason": "algorithm_unsupported", "algorithm": PQ})
                self.assertEqual(r["selected_issuer_key"]["alg"], PQ)
                self.assertEqual(r["signing"]["status"], "unproven")
                self.assertEqual(r["existence"]["by_deadline"], "established")

    def test_typed_history_cannot_follow_a_different_key(self):
        self.migration["issuer_key"] = self.policy["predecessor"]["key"]
        with self.assertRaises(ValueError):
            self.read()

    def test_dual_original_can_be_read_for_the_predecessor(self):
        self.raw = (FIXTURE / "resigned.jws.json").read_bytes()
        self.choose_predecessor()
        r = self.read()
        self.assertEqual((r["selected_notice"]["serialization"], r["selected_notice"]["signature_key"]["alg"]),
                         ("general", ES))
        self.assertEqual(r["signing"]["status"], "unproven")
        self.assertEqual(r["existence"]["by_deadline"], "unproven")

    def test_one_good_signature_cannot_stand_in_for_the_chosen_signer(self):
        dual = decode((FIXTURE / "resigned.jws.json").read_bytes())
        for entry in dual["signatures"]:
            if decode(unurl64(entry["protected"]))["alg"] == PQ:
                entry["signature"] = url64(b"short")
        self.raw = encode(dual)
        self.assertEqual(self.read()["selected_notice"]["status"], "unproven")
        self.choose_predecessor()
        self.assertEqual(self.read()["selected_notice"]["signature_key"]["alg"], ES)

    @unittest.skipUnless(CAPABLE, "real ML-DSA-65 verification required")
    def test_later_audit_replays_held_and_adopted_after_grant_expiry(self):
        r = self.read(by=BOUND - 1, at=self.trust["through"])
        self.assertGreater(self.trust["through"], r["signing"]["issuer_grant"]["expires_at"])
        self.assertEqual(r["signing"]["status"], "witnessed_within_grant")
        self.assertEqual(r["signing"]["issuer_grant"]["registration_sha256"],
                         self.migration["registration"]["statement"]["sha256"])
        self.assertEqual(r["existence"]["by_deadline"], "unproven")
        self.assertEqual(r["existence"]["earliest_supported_upper"], utc(BOUND))
        self.assertEqual([(v["use"], v["reason"]) for v in r["receiver_decisions"]["attempts"]],
                         [("held", "status_key_not_authorized"), ("adopted", "revoked")])

    @unittest.skipUnless(CAPABLE, "real ML-DSA-65 verification required")
    def test_received_history_survives_issuer_and_receiver_clock_skew(self):
        received = self.generated - 2
        self.trust["native"]["export"]["known_at"] = received
        self.trust["records"]["custody"]["known_at"] = received
        self.migration["policy"]["known_at"] = received
        self.migration["registration"]["public_key"]["known_at"] = received
        before = self.read(by=received, at=self.generated - 1)
        at_generation = self.read(by=received, at=self.generated)
        self.assertEqual(before["selected_notice"], {"status": "unproven", "basis": "issuer_generation_after_as_of"})
        self.assertEqual(before["signing"]["status"], "unproven")
        self.assertEqual(at_generation["selected_notice"]["status"], "matched")
        self.assertEqual(at_generation["signing"]["earlier_evidence"], {"export_known_at": received})
        history = before["receiver_decisions"]
        self.assertEqual(history, at_generation["receiver_decisions"])
        self.assertEqual(history["status"], "matched")
        self.assertEqual(history["clock_note"], "notice_generation_after_export_known_at")
        self.assertEqual(history["notice_claimed_generated_at"], self.generated)
        self.assertEqual([a["use"] for a in history["attempts"]], ["held", "adopted"])
        self.assertTrue(all(a["clock_note"] == "provider_time_after_export_known_at" for a in history["attempts"]))
        self.assertEqual(self.read(by=received - 1, at=received - 1)["receiver_decisions"]["basis"],
                         "not_yet_available")
        self.trust["records"]["custody"]["known_at"] = self.generated
        self.assertEqual(self.read(by=received, at=self.generated - 1)["receiver_decisions"]["basis"],
                         "not_yet_available")
        self.trust["records"]["custody"]["known_at"] = received
        self.choose_predecessor()
        unverified = self.read(by=received, at=self.generated - 1)
        self.assertEqual(unverified["selected_notice"]["basis"], "selected_signature_missing")
        self.assertEqual(unverified["receiver_decisions"], history)
        self.trust["sequence"] += 1
        self.assertEqual(self.read(by=received, at=self.generated - 1)["receiver_decisions"]["status"], "unproven")

    @unittest.skipUnless(CAPABLE, "real ML-DSA-65 verification required")
    def test_missing_export_or_custody_does_not_strengthen_signing(self):
        start = BOUND - 2
        set_witness_interval(self.trust, self.packet, start, BOUND - 1, BOUND + 1)
        baseline = self.read()
        self.assertEqual(baseline["signing"]["earlier_evidence"], {"export_known_at": self.generated})
        objects = self.packet["objects"]
        export = self.trust["native"]["export"]
        for ref in (self.trust["records"]["custody"], export):
            with self.subTest(digest=ref["sha256"]), patch.dict(objects):
                del objects[ref["sha256"]]
                for reason in ("object_missing", "invalid_or_mismatched_evidence"):
                    report = self.read()
                    self.assertEqual(report["receiver_decisions"], {"status": "unproven", "basis": reason})
                    signing = report["signing"]
                    self.assertEqual((signing["status"], signing["basis"], signing["exclusive_key_attribution"]),
                                     ("unproven", "earlier_export_unverified", "unproven"))
                    self.assertNotIn("earlier_evidence", signing)
                    with patch.dict(export, known_at=start):
                        self.assertEqual(self.read()["signing"]["status"], "witnessed_within_grant")
                    objects[ref["sha256"]] = b64(b"other object")
        with patch.dict(self.trust, native=None):
            self.assertEqual(self.read()["signing"]["status"], "witnessed_within_grant")
        self.assertEqual(self.read(), baseline)

    @unittest.skipUnless(CAPABLE, "real ML-DSA-65 verification required")
    def test_key_outage_cannot_clear_a_possible_earlier_export(self):
        runtime = unb64(decode(self.selection)["runtime_public_pem"])

        def convert(key):
            if key == runtime:
                raise ValueError("OpenSSL operation failed")
            return decoded_fingerprint(key)

        at = BOUND + 2
        start = BOUND + 1
        set_witness_interval(self.trust, self.packet, start, start, at)
        with patch("legacy_selection.decoded_fingerprint", side_effect=convert):
            # A verified timestamp still settles the conflict by itself.
            self.assertEqual(self.read(at=at)["signing"]["earlier_evidence"], {"rfc3161_upper": utc(BOUND)})
            self.trust["stamps"][0]["known_at"] = at + 1
            pending = self.read(at=at)
            self.assertEqual(pending["selected_notice"]["status"], "matched")
            self.assertEqual(pending["receiver_decisions"]["basis"], "verifier_unavailable")
            self.assertEqual(pending["signing"]["status"], "unproven")
            self.assertEqual(pending["signing"]["basis"], "earlier_export_unverified")
            self.assertNotIn("earlier_evidence", pending["signing"])
            with patch.dict(self.trust["native"]["export"], known_at=start):
                self.assertEqual(self.read(at=at)["signing"]["status"], "witnessed_within_grant")
        self.assertEqual(self.read(at=at)["signing"]["earlier_evidence"], {"export_known_at": self.generated})

        # The same payload signed again is a different original. Its witness
        # does not depend on replaying the earlier export of the first file.
        self.raw = (FIXTURE / "resigned.jws.json").read_bytes()
        set_witness_interval(self.trust, self.packet, start, start, at, notice=self.raw)
        self.assertEqual(self.read(at=at)["receiver_decisions"]["status"], "no_matching_decisions")
        with patch("legacy_selection.decoded_fingerprint", side_effect=convert):
            other = self.read(at=at)
            self.assertEqual(other["receiver_decisions"]["basis"], "verifier_unavailable")
            self.assertEqual(other["signing"]["status"], "witnessed_within_grant")

    @unittest.skipUnless(CAPABLE, "real ML-DSA-65 verification required")
    def test_verified_export_and_timestamp_can_independently_predate_the_witness(self):
        start, at = BOUND + 1, BOUND + 2
        baseline = self.read(at=at)
        set_witness_interval(self.trust, self.packet, start, start, at)
        both = self.read(at=at)
        for key in ("existence", "selected_notice", "case_link", "receiver_decisions"):
            self.assertEqual(both[key], baseline[key])
        signing = both["signing"]
        self.assertEqual((signing["status"], signing["basis"], signing["exclusive_key_attribution"]),
                         ("unproven", "conflicting_signing_time_evidence", "unproven"))
        self.assertEqual(signing["witness_sha256"], self.trust["records"]["sign"]["sha256"])
        self.assertEqual(signing["earlier_evidence"], {"rfc3161_upper": utc(BOUND), "export_known_at": self.generated})

        with patch("archive_time.OPENSSL", None):
            stopped = self.read(at=at)
            self.assertEqual(stopped["signing"]["basis"], "conflicting_signing_time_evidence")
            self.assertEqual(stopped["signing"]["earlier_evidence"], {"export_known_at": self.generated})
        self.trust["native"]["export"]["known_at"] = start
        stamp_only = self.read(at=at)
        self.assertEqual(stamp_only["signing"]["earlier_evidence"], {"rfc3161_upper": utc(BOUND)})
        with patch("archive_time.OPENSSL", None):
            pending = self.read(at=at)
            self.assertEqual(pending["receiver_decisions"], stamp_only["receiver_decisions"])
            self.assertEqual(pending["signing"]["status"], "unproven")
            self.assertEqual(pending["signing"].get("basis"), "earlier_timestamp_unverified")
            self.assertNotIn("earlier_evidence", pending["signing"])
            with patch.dict(self.trust["stamps"][0], known_at=at + 1):
                self.assertEqual(self.read(at=at)["signing"]["status"], "witnessed_within_grant")
        real = subprocess.run

        def unreadable_request(argv, **kwargs):
            if argv[1:4] == ["ts", "-verify", "-queryfile"]:
                return subprocess.CompletedProcess(argv, 1, b"Verification: FAILED", b"cannot open request")
            return real(argv, **kwargs)

        with patch.object(subprocess, "run", unreadable_request):
            interrupted = self.read(at=at)
            self.assertEqual(interrupted["signing"], pending["signing"])
            self.assertEqual(interrupted["receiver_decisions"], stamp_only["receiver_decisions"])
            with patch.dict(self.trust["native"]["export"], known_at=self.generated):
                self.assertEqual(self.read(at=at)["signing"], stopped["signing"])
        self.assertEqual(self.read(at=at), stamp_only)
        self.trust["stamps"][0]["known_at"] = at + 1
        self.assertEqual(self.read(at=at)["signing"]["status"], "witnessed_within_grant")
        self.trust["native"]["export"]["known_at"] = self.generated
        self.assertEqual(self.read(at=at)["signing"]["earlier_evidence"], {"export_known_at": self.generated})
        self.trust["records"]["custody"]["known_at"] = at + 1
        without_custody = self.read(at=at)
        self.assertEqual(without_custody["receiver_decisions"]["basis"], "not_yet_available")
        # The export itself was received before the witness. Its later
        # custody statement is unavailable at this audit time.
        self.assertEqual(without_custody["signing"]["basis"], "earlier_export_unverified")
        self.assertNotIn("earlier_evidence", without_custody["signing"])
        with patch.dict(self.trust["native"]["export"], known_at=start):
            self.assertEqual(self.read(at=at)["signing"]["status"], "witnessed_within_grant")
        self.assertEqual(self.read(at=at + 1)["signing"]["earlier_evidence"]["export_known_at"], self.generated)

    @unittest.skipUnless(CAPABLE, "real ML-DSA-65 verification required")
    def test_resigned_payload_cannot_inherit_witness_timestamp_or_decisions(self):
        original = parse_notice(self.raw)
        self.raw = (FIXTURE / "resigned.jws.json").read_bytes()
        again = parse_notice(self.raw)
        self.assertEqual(original.body, again.body)
        pq = next(e for e in again.entries if e.alg == PQ)
        self.assertEqual(original.signing_input(original.entries[0]), again.signing_input(pq))
        self.assertNotEqual(original.entries[0].signature, pq.signature)
        r = self.read()
        self.assertEqual(r["selected_notice"]["signature_key"], self.key)
        self.assertEqual(r["existence"]["by_deadline"], "unproven")
        self.assertEqual(r["existence"]["stamps"][0]["basis"], "timestamp_material_unverified")
        self.assertEqual(r["signing"]["status"], "unproven")
        self.assertNotIn("earlier_evidence", r["signing"])
        self.assertEqual(r["case_link"]["status"], "unproven")
        self.assertEqual(r["receiver_decisions"]["status"], "no_matching_decisions")
        self.assertEqual(r["receiver_decisions"]["receiver_status_policy_sha256"],
                         sha(unb64(self.trust["native"]["policy"])))

    @unittest.skipUnless(CAPABLE, "real ML-DSA-65 verification required")
    def test_preselected_key_period_and_separately_verified_receiver_policy(self):
        native = self.migration["policy"]["sha256"]
        original_settings = deepcopy(self.migration)
        for start, end, status in ((self.generated, self.generated + 1, "witnessed_within_grant"),
                                   (self.generated - 1, self.generated, "unproven"),
                                   (self.generated + 1, self.generated + 2, "unproven")):
            with self.subTest(start=start, end=end):
                self.migration.update(deepcopy(original_settings))
                self.preselect(start, end)
                r = self.read()
                self.assertEqual(r["selected_notice"]["status"], "matched")
                self.assertEqual(r["signing"]["status"], status)
                if status == "witnessed_within_grant":
                    self.assertEqual(r["signing"]["issuer_grant"]["source"], "receiver_policy_successor")
                self.assertEqual(r["receiver_decisions"]["receiver_status_policy_sha256"], native)
                self.assertNotEqual(r["selected_notice"]["status_policy_sha256"], native)

    @unittest.skipUnless(CAPABLE, "real ML-DSA-65 verification required")
    def test_missing_late_or_invalid_registration_does_not_rewrite_receiver_history(self):
        record = self.migration["registration"]
        good = record["statement"]
        head, body, signature = self.object(good).split(b".")
        sig = bytearray(unurl64(signature.decode()))
        sig[0] ^= 1
        wrong = self.store(b".".join((head, body, url64(bytes(sig)).encode())), good["known_at"])
        for ref, basis in ((None, "record_missing"), (wrong, "registration_signature_invalid"),
                           ({**good, "known_at": self.generated + 1}, "registration_not_established_at_signing"),
                           ({**good, "known_at": BOUND + 2}, "not_yet_available")):
            with self.subTest(basis=basis):
                record["statement"] = ref
                r = self.read()
                self.assertEqual(r["selected_notice"]["status"], "matched")
                self.assertEqual(r["selected_notice"]["issuer"], decode(self.selection)["authority"])
                self.assertEqual(r["selected_notice"]["signature_key"], self.key)
                self.assertEqual(r["signing"], {"status": "unproven", "basis": basis})
                self.assertEqual(r["existence"]["by_deadline"], "established")
                self.assertEqual([v["use"] for v in r["receiver_decisions"]["attempts"]], ["held", "adopted"])

    @unittest.skipUnless(CAPABLE, "real ML-DSA-65 verification required")
    def test_policy_and_approval_receipt_bounds_at_witness_start(self):
        policy, approval = self.migration["policy"], self.migration["registration"]["statement"]
        for offset in (-1, 0, 1):
            with self.subTest(offset=offset):
                policy["known_at"] = approval["known_at"] = self.generated + offset
                self.trust["records"]["grant"]["known_at"] = BOUND
                r = self.read()
                self.assertEqual(r["selected_notice"]["status"], "matched")
                self.assertEqual(r["receiver_decisions"]["status"], "matched")
                if offset <= 0:
                    self.assertEqual(r["signing"]["status"], "witnessed_within_grant")
                else:
                    self.assertEqual(r["signing"]["basis"], "policy_not_established_at_signing")
                    policy["known_at"] = self.generated
                    self.assertEqual(self.read()["signing"]["basis"], "registration_not_established_at_signing")

    @unittest.skipUnless(CAPABLE, "real ML-DSA-65 verification required")
    def test_late_policy_or_disclosed_compromise_limits_only_its_finding(self):
        known = self.migration["policy"]["known_at"]
        self.migration["policy"]["known_at"] = self.generated + 1
        r = self.read()
        self.assertEqual(r["signing"]["basis"], "policy_not_established_at_signing")
        self.migration["policy"]["known_at"] = known
        self.trust["issuer_history"][key_label(self.key)] = [
            {"reason": "compromised", "known_at": BOUND + 1, "effective_at": self.generated}]
        before, after = self.read(at=BOUND), self.read()
        self.assertEqual(before["signing"]["exclusive_key_attribution"], "supported")
        self.assertEqual(after["signing"]["exclusive_key_attribution"], "unproven")
        self.assertEqual(after["selected_issuer_key"]["spki_sha256"], "sha256:" + self.key["value"])
        self.assertEqual(after["receiver_decisions"], before["receiver_decisions"])
        self.assertEqual(after["existence"]["by_deadline"], "established")

    @unittest.skipUnless(CAPABLE, "real ML-DSA-65 verification required")
    def test_independent_replay_still_requires_the_selected_revocation(self):
        self.choose_predecessor()
        r = self.read()
        self.assertEqual(r["selected_notice"]["basis"], "selected_signature_missing")
        self.assertEqual(r["receiver_decisions"]["status"], "matched")
        self.trust["sequence"] += 1
        self.assertEqual(self.read()["receiver_decisions"]["status"], "unproven")

    @unittest.skipUnless(CAPABLE, "real ML-DSA-65 verification required")
    def test_wrong_key_or_missing_policy_does_not_borrow_authority_from_export(self):
        self.migration["registration"]["public_key"] = self.store(
            unb64(self.policy["successor"]["registrar"]["public_pem"]), self.generated)
        for missing in (False, True):
            if missing:
                del self.packet["objects"][self.migration["policy"]["sha256"]]
            r = self.read()
            self.assertEqual(r["selected_notice"]["status"], "unproven")
            self.assertEqual(r["signing"]["status"], "unproven")
            self.assertEqual(r["receiver_decisions"]["status"], "matched")
            self.assertEqual(r["existence"]["by_deadline"], "established")


if __name__ == "__main__":
    unittest.main(verbosity=2)

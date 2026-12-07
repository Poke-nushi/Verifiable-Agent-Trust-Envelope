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
from migration_fixture import ml_dsa_test_capability
from status_migration import ES, PQ, key_label, parse_notice
from test_archive_audit import set_witness_interval, utc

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

    def test_unsupported_or_failed_signature_tool_preserves_timestamp(self):
        for issue, basis in (("unsupported", "signature_algorithm_unsupported"),
                             (VerificationUnavailable("timeout"), "verifier_unavailable")):
            with self.subTest(issue=str(issue)), patch("status_migration.pq_verify") as verify:
                if isinstance(issue, Exception):
                    verify.side_effect = issue
                else:
                    verify.return_value = issue
                r = self.read()
                self.assertEqual(r["selected_notice"], {"status": "unproven", "basis": basis})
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

        self.trust["native"]["export"]["known_at"] = start
        self.assertEqual(self.read(at=at)["signing"]["earlier_evidence"], {"rfc3161_upper": utc(BOUND)})
        self.trust["stamps"][0]["known_at"] = at + 1
        self.assertEqual(self.read(at=at)["signing"]["status"], "witnessed_within_grant")
        self.trust["native"]["export"]["known_at"] = self.generated
        self.assertEqual(self.read(at=at)["signing"]["earlier_evidence"], {"export_known_at": self.generated})
        self.trust["records"]["custody"]["known_at"] = at + 1
        without_custody = self.read(at=at)
        self.assertEqual(without_custody["receiver_decisions"]["basis"], "not_yet_available")
        self.assertEqual(without_custody["signing"]["status"], "witnessed_within_grant")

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

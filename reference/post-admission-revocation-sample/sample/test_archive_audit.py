"""Regression checks on the distributed warehouse case and the native evidence reader."""
from __future__ import annotations

import copy
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import archive_time
from audit_notice import audit
from contract import ROOT, b64, decode, encode, openssl, sha, unb64

FIXTURE = ROOT / "fixtures/archive-audit/warehouse"
CASE = "IR-B-warehouse-calibration-20261206"
OLD = 1796565675           # 14:01:13 UTC with two seconds of uncertainty
CHECKPOINT = 1796565866    # upper bound of the independent local archive timestamps
AS_OF = 1796565986         # the extended retention record is now available


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Warehouse(unittest.TestCase):
    def setUp(self):
        self.raw = (FIXTURE / "notice.jws").read_bytes()
        self.selection = (FIXTURE / "selection.json").read_bytes()
        self.packet = decode((FIXTURE / "packet.json").read_bytes())
        self.trust = decode((FIXTURE / "trust.json").read_bytes())
        self.first, self.backup, self.direct = self.trust["stamps"]
        self.authority = self.trust["authorities"][self.first["tsa"]]

    def read(self, *, by=OLD, at=AS_OF, case=CASE):
        return audit(self.raw, self.selection, encode(self.packet), encode(self.trust), case, utc(by), utc(at))

    def incident(self, effective, reason="compromised"):
        self.authority["history"] = [{"reason": reason, "known_at": CHECKPOINT + 2, "effective_at": effective}]

    def test_documented_command_outside_the_sample(self):
        args = [sys.executable, "-E", "-s", "-B", str(ROOT / "sample/audit_notice.py")]
        for flag, file in (("notice", "notice.jws"), ("selection", "selection.json"),
                           ("packet", "packet.json"), ("trust", "trust.json")):
            args.extend(["--" + flag, str(FIXTURE / file)])
        with TemporaryDirectory() as directory:
            cp = subprocess.run([*args, "--case", CASE, "--deadline", utc(OLD), "--as-of", utc(AS_OF)],
                                cwd=directory, capture_output=True, check=True, timeout=30)
            self.assertEqual(list(Path(directory).iterdir()), [])
        r = decode(cp.stdout)
        self.assertEqual((r["selected_notice"]["status"], r["existence"]["earliest_supported_upper"],
                          r["retention"]["retain_through"]), ("matched", utc(OLD), "2030-12-06"))

    def test_accuracy_and_inclusive_deadline(self):
        for by, expected in [(OLD - 2, "unproven"), (OLD - 1, "unproven"), (OLD, "established")]:
            with self.subTest(by=by):
                r = self.read(by=by)["existence"]
                self.assertEqual((r["by_deadline"], r["earliest_supported_upper"]), (expected, utc(OLD)))

    def test_early_compromise_changes_answer_at_disclosure_only(self):
        self.incident(OLD - 4)
        before = self.read(at=CHECKPOINT + 1)["existence"]
        after = self.read(at=CHECKPOINT + 2)["existence"]
        self.assertEqual(before["earliest_supported_upper"], utc(OLD))
        self.assertEqual((after["by_deadline"], after["earliest_supported_upper"]), ("unproven", utc(CHECKPOINT)))
        self.assertEqual(after["stamps"][0]["key_history"][0]["reason"], "compromised")

    def test_clean_retirement_and_boundary(self):
        for cutoff, bound in [(OLD + 1, OLD), (OLD, CHECKPOINT)]:
            self.incident(cutoff, reason="retired")
            self.assertEqual(self.read()["existence"]["earliest_supported_upper"], utc(bound))

    def test_independent_protection_of_the_exact_token(self):
        self.incident(CHECKPOINT + 1)
        r = self.read()["existence"]
        self.assertEqual(r["earliest_supported_upper"], utc(OLD))
        self.assertEqual(r["path"], [self.first["id"], self.backup["id"]])
        self.trust["stamps"].remove(self.backup)
        self.assertEqual(self.read()["existence"]["earliest_supported_upper"], utc(CHECKPOINT))

    def test_equal_or_unknown_compromise_onset(self):
        for cutoff in (None, CHECKPOINT):
            self.incident(cutoff)
            self.assertEqual(self.read()["existence"]["earliest_supported_upper"], utc(CHECKPOINT))

    def test_shared_control_cannot_preserve_an_earlier_clock(self):
        self.incident(CHECKPOINT + 1)
        self.trust["authorities"]["archive"]["control"] = self.authority["control"]
        self.assertEqual(self.read()["existence"]["earliest_supported_upper"], utc(CHECKPOINT))

    def test_same_key_under_an_alias_is_not_an_independent_authority(self):
        self.trust["authorities"]["alias"] = copy.deepcopy(self.authority)
        self.trust["stamps"] = [self.first]
        self.assertIsNone(self.read()["existence"]["earliest_supported_upper"])

    def test_unknown_accuracy_never_assumes_zero(self):
        fields = ("Hash Algorithm: sha256\nNonce: 0x01\nPolicy OID: 1.2.3\n"
                  "Time stamp: Dec  6 14:01:13.125 2026 GMT\nAccuracy: ")
        oid, center, error = archive_time.tst_info(fields + "unspecified\n")
        self.assertEqual((oid, center, error), ("1.2.3", (OLD - 2) * 1000000 + 125000, None))
        self.assertEqual(archive_time.tst_info(fields + "0x01 seconds, 0x05 millis, 0x02 micros\n")[2], 1005002)

    def test_missing_required_crl(self):
        self.authority["require_crl"] = True
        self.trust["stamps"] = [self.first]
        r = self.read()
        self.assertEqual(r["existence"]["by_deadline"], "unproven")
        self.assertEqual(r["signing"]["status"], "witnessed_within_grant")

    def test_wrong_request_and_missing_parent_isolate_unrelated_path(self):
        self.first["query"] = self.direct["query"]
        r = self.read()["existence"]
        self.assertEqual((r["earliest_supported_upper"], r["path"]), (utc(CHECKPOINT), [self.direct["id"]]))
        self.trust["stamps"].remove(self.direct)
        self.assertIsNone(self.read()["existence"]["earliest_supported_upper"])

    def test_retention_open_complete_extended_and_missing_record(self):
        for t, date in [(CHECKPOINT, None), (CHECKPOINT + 60, "2028-12-06"), (AS_OF, "2030-12-06")]:
            r = self.read(at=t)
            self.assertEqual(r["retention"]["retain_through"], date)
            self.assertEqual(r["existence"]["earliest_supported_upper"], utc(OLD))
        del self.packet["objects"][self.trust["retention"]["events"][-1]["sha256"]]
        r = self.read()
        self.assertEqual(r["retention"], {"status": "unproven", "basis": "object_missing"})
        self.assertEqual(r["existence"]["by_deadline"], "established")

    def test_case_and_issuer_disclosures_are_separate(self):
        self.trust["issuer_history"] = [{"effective_at": None, "reason": "compromised", "known_at": AS_OF}]
        r = self.read(case="different-case")
        self.assertEqual(r["signing"]["status"], "witnessed_within_grant")
        self.assertEqual(r["signing"]["exclusive_key_attribution"], "unproven")
        self.assertEqual(r["case_link"]["status"], "other_case")
        self.assertEqual(r["retention"]["status"], "unproven")
        self.assertEqual(r["existence"]["by_deadline"], "established")

    def test_timestamp_capability_unavailable(self):
        with patch.object(archive_time, "OPENSSL", None):
            r = self.read()
        self.assertEqual(r["existence"]["by_deadline"], "unproven")
        self.assertEqual(r["existence"]["stamps"][0]["basis"], "verifier_unavailable")
        self.assertEqual(r["retention"]["retain_through"], "2030-12-06")

    def test_missing_witness_does_not_unprove_the_bytes(self):
        self.trust["records"].pop("sign")
        r = self.read()
        self.assertEqual(r["signing"]["status"], "unproven")
        self.assertEqual(r["existence"]["by_deadline"], "established")

    def test_wrong_original_has_no_matching_evidence(self):
        self.raw += b"\n"
        r = self.read()
        self.assertEqual([r[n]["status"] for n in ("selected_notice", "signing", "case_link", "retention")],
                         ["unproven"] * 4)
        self.assertIsNone(r["existence"]["earliest_supported_upper"])

    def test_audit_inputs_bound_to_receiver_and_snapshot(self):
        with self.assertRaises(ValueError):
            self.read(by=AS_OF + 1)
        with self.assertRaises(ValueError):
            self.read(at=self.trust["through"] + 1)
        self.selection += b" "
        with self.assertRaises(ValueError):
            self.read()

    def native_export(self, native, anchor, policy):
        self.trust["selection_sha256"] = sha(self.selection)
        self.trust["sequence"] = 2
        self.trust["stamps"] = []

        def store(raw):
            digest = sha(raw)
            self.packet["objects"][digest] = b64(raw)
            return {"sha256": digest, "known_at": AS_OF}

        self.trust["native"] = {"export": store(native), "anchor": b64(anchor),
                                "policy": b64(policy) if policy is not None else None}
        self.assertEqual(self.read()["receiver_decisions"]["status"], "unproven")
        with TemporaryDirectory() as tmp:
            key, message = Path(tmp) / "key", Path(tmp) / "message"
            openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", key)
            self.trust["keys"]["custody"] = b64(openssl("pkey", "-in", key, "-pubout").stdout)
            selection = decode(self.selection)
            body = {"kind": "export", "export": sha(native), "store_id": decode(native)["store_id"],
                    "provider": selection["provider"], "receiver": selection["receiver"]}
            message.write_bytes(encode(body))
            sig = openssl("dgst", "-sha256", "-sign", key, message).stdout
            self.trust["records"]["custody"] = store(encode({"body": body, "signature": b64(sig)}))

    def test_native_history_requires_custody_and_capable_reader(self):
        fixture = ROOT / "fixtures/status-migration-v1/cutover-held-then-revoked"
        native = (fixture / "evidence.json").read_bytes()
        self.selection = (fixture / "selection.json").read_bytes()
        first = next(e for e in decode(native)["events"] if e["kind"] == "decision")
        self.raw = unb64(first["body"]["pull"])
        self.native_export(native, (fixture / "anchor.json").read_bytes(), (fixture / "status-policy.json").read_bytes())
        r = self.read()["receiver_decisions"]
        from status_migration import pq_capability
        if pq_capability() == "unsupported":
            self.assertEqual(r, {"status": "unproven", "basis": "verifier_unavailable"})
        else:
            self.assertEqual(r["status"], "matched")
            self.assertEqual([(v["use"], v["reason"]) for v in r["attempts"]], [("held", "status_signature_missing")])

    def test_original_profile_notification_and_pull(self):
        from fixture import Case, Keys
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            c = Case(root / "case", Keys(root))
            self.raw = c.set_status(sequence=2, state="revoked")
            self.assertEqual(c.provider.notify(self.raw)["status"], "stored")
            c.submit()
            export = root / "export.json"
            c.provider.export(export)
            self.selection = c.selection_raw
            self.native_export(export.read_bytes(), c.provider.anchor_raw, None)
        r = self.read()["receiver_decisions"]
        self.assertEqual(r["status"], "matched")
        self.assertEqual([n["use"] for n in r["notifications"]], ["authenticated_notification"])
        self.assertEqual([a["use"] for a in r["attempts"]], ["authenticated_pull"])

    def test_signer_algorithm_is_checked_separately_from_imprint(self):
        rsa = b"1.2.840.113549.1.1.1"
        def signer(digest, signature):
            return (b"    signerInfos:\n        digestAlgorithm: \n          algorithm: digest (" + digest +
                    b")\n        signatureAlgorithm: \n          algorithm: signature (" + signature + b")\n")
        digest = b"2.16.840.1.101.3.4.2.1"
        self.assertEqual(archive_time.cms_algorithms(signer(digest, rsa)), ("sha256", rsa.decode()))
        for decl in (signer(b"1.3.14.3.2.26", rsa), signer(digest, b"1.2.840.10045.4.3.3")):
            with self.assertRaises(archive_time.Unsupported):
                archive_time.cms_algorithms(decl)


if __name__ == "__main__":
    unittest.main(verbosity=2)

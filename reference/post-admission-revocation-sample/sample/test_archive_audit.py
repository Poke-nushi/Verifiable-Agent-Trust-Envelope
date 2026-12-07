"""Regression checks on the distributed warehouse case and the native evidence reader."""
from __future__ import annotations

import copy
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import archive_time
import audit_notice
from audit_notice import audit
from contract import ROOT, VerificationUnavailable, b64, decode, encode, openssl, raw_to_der, sha, unb64

FIXTURE = ROOT / "fixtures/archive-audit/warehouse"
CASE = "IR-B-warehouse-calibration-20261206"
OLD = 1796565675           # 14:01:13 UTC with two seconds of uncertainty
CHECKPOINT = 1796565866    # upper bound of the independent local archive timestamps
AS_OF = 1796565986         # the extended retention record is now available


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def set_witness_interval(trust, packet, earliest, latest, known_at):
    """Issue a fresh test witness statement for the same signed notice and issuer key."""
    from fixture import test_crypto
    previous = trust["records"]["sign"]["sha256"]
    body = decode(unb64(packet["objects"][previous]))["body"]
    body.update(earliest=earliest, latest=latest)
    with TemporaryDirectory() as directory:
        key = test_crypto.generate_keypair(Path(directory), "witness")
        trust["keys"]["sign"] = b64(key["public_key"].read_bytes())
        signature = test_crypto.sign_bytes(encode(body), key["private_key"])
    record = encode({"body": body, "signature": b64(signature)})
    digest = sha(record)
    packet["objects"][digest] = b64(record)
    trust["records"]["sign"] = {"sha256": digest, "known_at": known_at}


class ClockSelection(unittest.TestCase):
    """Evaluate clock intervals on already authenticated links, without signing any test tokens."""

    @staticmethod
    def stamp(name, lower, upper, ancestors=(), *, control=None, cutoff=None, numeric=True):
        history = [] if cutoff is None else [{"reason": "compromised", "effective_at": cutoff, "known_at": 90}]
        authority = SimpleNamespace(control=control or name, start=0, end=100, history=history, valid_at=lambda at: True)
        center = (upper + lower) * archive_time.US // 2
        error = (upper - lower) * archive_time.US // 2 if numeric else None
        return archive_time.Stamp(name, ancestors, authority, None, center, error, 90, "sha256", "")

    def select(self, *stamps):
        return archive_time.select_clocks({stamp.id: stamp for stamp in stamps}, 90)

    def test_witness_comparison_preserves_fractional_timestamp_accuracy(self):
        receiver = {"status": "no_matching_decisions", "export_known_at": 0}
        for upper, earlier in (("1970-01-01T00:00:09.999999Z", True), ("1970-01-01T00:00:10Z", False),
                               ("1970-01-01T00:00:10.000001Z", False)):
            with self.subTest(upper=upper):
                result = audit_notice.earlier_notice_evidence(10, {"earliest_supported_upper": upper}, receiver)
                self.assertEqual(result, {"rfc3161_upper": upper} if earlier else {})

    def test_overlapping_and_touching_intervals_preserve_the_original(self):
        first = self.stamp("first", 10, 14, cutoff=20)
        for lower, upper in [(12, 16), (14, 18), (8, 10)]:
            with self.subTest(interval=(lower, upper)):
                renewal = self.stamp("renewal", lower, upper, ("first",))
                paths, reasons, conflicts = self.select(first, renewal)
                self.assertEqual(paths["first"], ("first", "renewal"))
                self.assertEqual(reasons["first"], "supported_by_token_checkpoint")
                self.assertEqual(conflicts, {})

    def test_incompatible_clocks_do_not_displace_an_independent_bound(self):
        independent = self.stamp("direct", 22, 24)
        for cutoff in (None, 20):
            with self.subTest(cutoff=cutoff):
                first = self.stamp("first", 10, 14, cutoff=cutoff)
                renewal = self.stamp("renewal", 4, 8, ("first",))
                paths, reasons, conflicts = self.select(first, renewal, independent)
                self.assertEqual(paths, {"direct": ("direct",)})
                self.assertEqual(conflicts, {"first": ["renewal"], "renewal": ["first"]})
                self.assertEqual([reasons[n] for n in conflicts], ["inconsistent_timestamp_order"] * 2)

    def test_causal_order_across_an_intermediate_token(self):
        first = self.stamp("first", 20, 24)
        middle = self.stamp("middle", 10, 30, ("first",))
        last = self.stamp("last", 12, 16, ("first", "middle"))
        paths, _, conflicts = self.select(first, middle, last)
        self.assertEqual(paths, {"middle": ("middle",)})
        self.assertEqual(conflicts, {"first": ["last"], "last": ["first"]})

    def test_report_withholds_clocks_from_both_disputed_controls(self):
        parent = self.stamp("parent", 20, 24, control="A")
        renewal = self.stamp("renewal", 12, 16, ("parent",), control="B")
        direct_a = self.stamp("direct-a", 8, 10, control="A")
        direct_b = self.stamp("direct-b", 12, 14, control="B")
        no_time = self.stamp("no-time", 12, 14, control="A", numeric=False)
        independent = self.stamp("independent", 23, 27, ("parent", "renewal"), control="C")
        stamps = [parent, renewal, direct_a, direct_b, no_time]
        # Inert bytes stand in for token links already authenticated by the caller.
        with TemporaryDirectory() as tmp:
            def report(records, by):
                verified, visible = {}, {}
                for stamp in records:
                    raw = stamp.id.encode()
                    stamp.token = Path(tmp) / stamp.id
                    stamp.token.write_bytes(raw)
                    verified[stamp.id] = stamp
                    visible[stamp.id] = {"tsa": stamp.id, "known_at": 90, "response": sha(raw)}
                return archive_time.clock_report(verified, visible, {}, by, 90)

            alone = report(stamps, 27)
            self.assertEqual((alone["by_deadline"], alone["earliest_supported_upper"], alone["path"]),
                             ("unproven", None, []))
            details = {s["id"]: s for s in alone["stamps"]}
            for direct, peer in [("parent", "renewal"), ("renewal", "parent")]:
                self.assertEqual(details[direct]["basis"], "inconsistent_timestamp_order")
                self.assertEqual(details[direct]["conflicts_with"], [peer])
            for name, control in [("direct-a", "A"), ("direct-b", "B")]:
                self.assertEqual((details[name]["basis"], details[name]["control"]), ("disputed_clock_control", control))
                self.assertNotIn("conflicts_with", details[name])
            self.assertEqual(details["no-time"]["basis"], "no_numeric_accuracy")

            for deadline, expected in [(26, "unproven"), (27, "established")]:
                result = report([*stamps, independent], deadline)
                self.assertEqual((result["by_deadline"], result["earliest_supported_upper"]), (expected, utc(27)))
                self.assertEqual(result["path"], ["parent", "renewal", "independent"])
                self.assertEqual(result["relied_on_clocks"], ["independent"])

    def test_checkpoint_cannot_borrow_another_clock_from_a_disputed_control(self):
        first = self.stamp("first", 2, 4, cutoff=30)
        parent = self.stamp("parent", 18, 20, control="A")
        renewal = self.stamp("renewal", 10, 12, ("parent",), control="B")
        relay = self.stamp("relay", 15, 17, ("first",), control="B")
        independent = self.stamp("independent", 24, 26, ("first", "relay"))
        for stamps in [(first, parent, renewal, relay), (parent, renewal, first, relay)]:
            paths, reasons, _ = self.select(*stamps)
            self.assertEqual(paths, {})
            self.assertEqual(reasons["first"], "no_eligible_independent_token_checkpoint")
            paths, _, _ = self.select(*stamps, independent)
            self.assertEqual(paths["first"], ("first", "independent"))

    def test_disputed_checkpoint_has_an_alternative(self):
        first = self.stamp("first", 2, 4, cutoff=20)
        one = self.stamp("one", 12, 14, ("first",))
        two = self.stamp("two", 8, 10, ("first", "one"))
        other = self.stamp("other", 16, 18, ("first",))
        self.assertEqual(self.select(first, one, two)[0], {})
        for stamps in [(first, one, two, other), (first, other, one, two)]:
            self.assertEqual(self.select(*stamps)[0]["first"], ("first", "other"))

    def test_digest_only_ancestor_does_not_disqualify_a_clock(self):
        for first in [self.stamp("first", 20, 24, numeric=False), self.stamp("first", 20, 24, cutoff=18)]:
            renewal = self.stamp("renewal", 12, 16, ("first",))
            paths, _, conflicts = self.select(first, renewal)
            self.assertEqual(paths, {"renewal": ("renewal",)})
            self.assertEqual(conflicts, {})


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
        self.assertEqual(r["existence"]["verifier"]["status"], "available")
        self.assertTrue(r["existence"]["verifier"]["version"])
        self.assertEqual((r["selected_notice"]["status"], r["existence"]["earliest_supported_upper"],
                          r["retention"]["retain_through"]), ("matched", utc(OLD), "2030-12-06"))

    def test_accuracy_and_inclusive_deadline(self):
        for by, expected in [(OLD - 2, "unproven"), (OLD - 1, "unproven"), (OLD, "established")]:
            with self.subTest(by=by):
                r = self.read(by=by)["existence"]
                self.assertEqual((r["by_deadline"], r["earliest_supported_upper"]), (expected, utc(OLD)))

    def test_witness_start_against_timestamp_upper_even_after_requested_deadline(self):
        for start in (OLD - 1, OLD, OLD + 1):
            with self.subTest(start=start):
                set_witness_interval(self.trust, self.packet, start, OLD + 2, AS_OF)
                r = self.read(by=OLD - 1)
                self.assertEqual(r["existence"]["by_deadline"], "unproven")
                self.assertEqual(r["existence"]["earliest_supported_upper"], utc(OLD))
                self.assertEqual(r["selected_notice"]["status"], "matched")
                signing = r["signing"]
                self.assertEqual(signing["interval"], [start, OLD + 2])
                if start <= OLD:
                    self.assertEqual(signing["status"], "witnessed_within_grant")
                    self.assertNotIn("earlier_evidence", signing)
                else:
                    self.assertEqual((signing["status"], signing["basis"], signing["exclusive_key_attribution"]),
                                     ("unproven", "conflicting_signing_time_evidence", "unproven"))
                    self.assertEqual(signing["earlier_evidence"], {"rfc3161_upper": utc(OLD)})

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

    def test_unusable_alias_still_counts_in_the_key_inventory(self):
        alias = self.trust["authorities"]["alias"] = copy.deepcopy(self.authority)
        alias["crl"] = b64(b"-----BEGIN X509 CRL-----\n\n-----END X509 CRL-----")
        # A second selection of the same public key cannot become independent
        # when its CRL is unreadable or the CLI cannot process that CRL.
        real_options = archive_time.command_options
        for crl_available in (True, False):
            def options(command):
                if command == "crl" and not crl_available:
                    return 1, set()
                return real_options(command)
            with self.subTest(crl=crl_available), patch.object(archive_time, "command_options", side_effect=options):
                result = self.read()["existence"]
                self.assertEqual(result["stamps"][0]["basis"], "authority_key_not_distinct")
                self.assertEqual(result["by_deadline"], "unproven")
                self.assertEqual(result["earliest_supported_upper"], utc(CHECKPOINT))
                self.assertEqual(result["relied_on_clocks"], [self.direct["id"]])

    def test_an_unidentified_selected_key_leaves_distinctness_unproven(self):
        alias = self.trust["authorities"]["unidentified"] = copy.deepcopy(self.authority)
        alias["leaf"] = b64(b"unreadable certificate")
        r = self.read()
        self.assertEqual(r["existence"]["unidentified_authorities"], {"unidentified": "invalid_authority"})
        self.assertEqual(r["existence"]["stamps"][0]["basis"], "authority_key_uniqueness_unestablished")
        self.assertIsNone(r["existence"]["earliest_supported_upper"])
        self.assertEqual(r["signing"]["status"], "witnessed_within_grant")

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

    def test_warehouse_certificates_after_expiry(self):
        # Re-read the original local certificates at two later audit instants.
        for at, bound in [("2027-01-05T14:04:24Z", utc(OLD)), ("2036-12-03T14:01:11Z", None)]:
            with self.subTest(at=at):
                self.trust["through"] = audit_notice.instant(at)
                result = self.read(at=self.trust["through"])["existence"]
                self.assertEqual(result["earliest_supported_upper"], bound)
                for stamp in result["stamps"][1:]:
                    self.assertEqual(stamp["basis"], "no_eligible_independent_token_checkpoint")

    def test_unreadable_list_and_missing_crl_command_are_distinct(self):
        self.authority["crl"] = b64(b"-----BEGIN X509 CRL-----\n\n-----END X509 CRL-----")
        self.authority["require_crl"] = True
        result = self.read()["existence"]
        self.assertEqual(result["stamps"][0]["basis"], "invalid_authority")
        self.assertEqual(result["earliest_supported_upper"], utc(CHECKPOINT))

        inspect_options = archive_time.command_options
        def no_crl(command):
            return (1, set()) if command == "crl" else inspect_options(command)
        with patch.object(archive_time, "command_options", side_effect=no_crl):
            result = self.read()["existence"]
        self.assertIs(result["verifier"]["crl_options_available"], False)
        self.assertEqual(result["stamps"][0]["basis"], "verifier_unavailable")
        self.assertEqual(result["earliest_supported_upper"], utc(CHECKPOINT))

    def test_wrong_request_and_missing_parent_isolate_unrelated_path(self):
        self.first["query"] = self.direct["query"]
        r = self.read()["existence"]
        self.assertEqual(r["stamps"][0]["basis"], "timestamp_material_unverified")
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
        self.assertEqual(r["selected_issuer_key"]["history"], self.trust["issuer_history"])
        self.assertEqual(r["signing"]["issuer_key_history"], r["selected_issuer_key"]["history"])
        self.assertEqual(r["case_link"]["status"], "other_case")
        self.assertEqual(r["retention"]["status"], "unproven")
        self.assertEqual(r["existence"]["by_deadline"], "established")

    def test_timestamp_capability_unavailable(self):
        with patch.object(archive_time, "OPENSSL", None):
            r = self.read()
        self.assertEqual(r["existence"]["by_deadline"], "unproven")
        self.assertEqual(r["existence"]["verifier"],
                         {"status": "unavailable", "version": None, "reason": "executable_missing"})
        self.assertEqual(r["existence"]["stamps"][0]["basis"], "verifier_unavailable")
        self.assertEqual(r["retention"]["retain_through"], "2030-12-06")

    def test_installed_timestamp_tool_missing_a_required_option(self):
        real_run = archive_time.run
        def without_attime(*args, **kwargs):
            result = real_run(*args, **kwargs)
            if args == ("ts", "-help"):
                result.stdout = result.stdout.replace(b"-attime", b"")
                result.stderr = result.stderr.replace(b"-attime", b"")
            return result
        with patch.object(archive_time, "run", side_effect=without_attime):
            r = self.read()
        verifier = r["existence"]["verifier"]
        self.assertEqual((verifier["status"], verifier["reason"], verifier["command"], verifier["missing_options"]),
                         ("unavailable", "required_options_missing", "ts", ["-attime"]))
        self.assertTrue(verifier["version"])
        self.assertEqual({s["basis"] for s in r["existence"]["stamps"]}, {"verifier_unavailable"})
        self.assertEqual(r["signing"]["status"], "witnessed_within_grant")

    def test_role_signature_verdict_and_verifier_outage_are_distinct(self):
        real_openssl = audit_notice.openssl
        outcomes = [(1, b"Verification failure", "invalid_or_mismatched_evidence"),
                    (1, b"", "verifier_unavailable"), (0, b"", "verifier_unavailable")]
        for code, output, basis in outcomes:
            def result(*args, **kwargs):
                if args[0] == "dgst" and Path(args[-1]).name == "statement":
                    return subprocess.CompletedProcess(args, code, stdout=output, stderr=b"")
                return real_openssl(*args, **kwargs)
            with self.subTest(basis=basis), patch.object(audit_notice, "openssl", side_effect=result):
                r = self.read()
                self.assertEqual(r["signing"], {"status": "unproven", "basis": basis})
                self.assertEqual(r["existence"]["by_deadline"], "established")

    def test_role_record_in_jose_encoding_is_an_evidence_error(self):
        from fixture import test_crypto
        ref = self.trust["records"]["grant"]
        record = decode(unb64(self.packet["objects"][ref["sha256"]]))
        der = unb64(record["signature"])
        jose = test_crypto.der_to_raw_ecdsa(der)
        self.assertEqual(raw_to_der(jose), der)
        record["signature"] = b64(jose)
        raw = encode(record)
        ref["sha256"] = sha(raw)
        self.packet["objects"][sha(raw)] = b64(raw)
        result = self.read()
        self.assertEqual(result["signing"], {"status": "unproven", "basis": "invalid_or_mismatched_evidence"})
        self.assertEqual(result["existence"]["by_deadline"], "established")
        self.assertEqual(result["case_link"]["status"], "matched")

    def test_role_signature_accepts_only_canonical_in_range_scalars(self):
        order = audit_notice.P256_ORDER
        def pair(r, s):
            return raw_to_der(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        # A canonical DER sequence can itself be 64 bytes long.
        for sig in [pair(1, 1), pair(1 << 224, 1 << 224), pair(order - 1, order - 1)]:
            self.assertEqual(audit_notice.role_signature(b64(sig)), sig)
        for sig in [pair(0, 1), pair(1, order), bytes.fromhex("300702020001020101"),
                    bytes.fromhex("30060201ff020101"), bytes.fromhex("3006020101020201"),
                    bytes.fromhex("300702010102010100")]:
            with self.subTest(signature=sig.hex()), self.assertRaises(ValueError):
                audit_notice.role_signature(b64(sig))

    def test_timestamp_subcommand_without_a_verdict_is_unavailable(self):
        real_run = archive_time.run
        for command in ("ts", "cms", "verify"):
            def stop(*args, **kwargs):
                if args[0] == command and ("-verify" in args or command == "verify" and "-attime" in args):
                    return subprocess.CompletedProcess(args, 1, stdout=b"", stderr=b"")
                return real_run(*args, **kwargs)
            with self.subTest(command=command), patch.object(archive_time, "run", side_effect=stop):
                self.trust["stamps"] = [self.first]
                r = self.read()
                self.assertEqual(r["existence"]["verifier"]["status"], "available")
                self.assertEqual(r["existence"]["stamps"][0]["basis"], "verifier_unavailable")
                self.assertEqual(r["signing"]["status"], "witnessed_within_grant")

    def test_visible_issuer_history_survives_a_missing_witness(self):
        self.trust["records"].pop("sign")
        retirement = {"reason": "retired", "known_at": CHECKPOINT, "effective_at": OLD + 1}
        compromise = {"reason": "compromised", "known_at": AS_OF, "effective_at": OLD - 6}
        self.trust["issuer_history"] = [retirement, compromise]
        key = decode(self.selection)["authority_spki_sha256"]
        for at, visible in [(CHECKPOINT - 1, []), (CHECKPOINT, [retirement]),
                            (AS_OF - 1, [retirement]), (AS_OF, [retirement, compromise])]:
            with self.subTest(at=at):
                r = self.read(at=at)
                self.assertEqual(r["selected_issuer_key"], {"spki_sha256": key, "history": visible})
                self.assertEqual(r["signing"], {"status": "unproven", "basis": "record_missing"})
                self.assertEqual(r["selected_notice"]["status"], "matched")
                self.assertEqual(r["existence"]["by_deadline"], "established")

    def test_wrong_original_has_no_matching_evidence(self):
        self.raw += b"\n"
        disclosure = {"reason": "compromised", "known_at": AS_OF, "effective_at": None}
        self.trust["issuer_history"] = [disclosure]
        r = self.read()
        self.assertEqual([r[n]["status"] for n in ("selected_notice", "signing", "case_link", "retention")],
                         ["unproven"] * 4)
        self.assertEqual(r["selected_issuer_key"], {"spki_sha256": decode(self.selection)["authority_spki_sha256"],
                                                   "history": [disclosure]})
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
        before_custody = self.read()["receiver_decisions"]
        self.assertEqual(before_custody["status"], "unproven")
        self.assertNotIn("receiver_status_policy_sha256", before_custody)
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
        policy = (fixture / "status-policy.json").read_bytes()
        self.native_export(native, (fixture / "anchor.json").read_bytes(), policy)
        r = self.read()["receiver_decisions"]
        from status_migration import pq_capability
        if pq_capability() == "unsupported":
            self.assertEqual(r, {"status": "unproven", "basis": "verifier_unavailable"})
        else:
            self.assertEqual(r["status"], "matched")
            self.assertEqual(r["receiver_status_policy_sha256"], sha(policy))
            self.assertEqual([(v["use"], v["reason"]) for v in r["attempts"]], [("held", "status_signature_missing")])
            local_time = first["body"]["checked_at"]
            self.trust["native"]["export"]["known_at"] = local_time - 1
            skew = self.read()["receiver_decisions"]
            self.assertEqual(skew["status"], "matched")
            self.assertEqual(skew["export_known_at"], local_time - 1)
            self.assertEqual(skew["attempts"], [{**r["attempts"][0], "clock_note": "provider_time_after_export_known_at"}])
            self.trust["native"]["policy"] = b64(policy + b"\n")
            unverified = self.read()["receiver_decisions"]
            self.assertEqual(unverified["status"], "unproven")
            self.assertNotIn("receiver_status_policy_sha256", unverified)

    def test_migration_notice_use_during_verifier_outages(self):
        from fixture import Keys
        from migration_fixture import MigrationCase
        import status_migration

        pem = status_migration.known_answer()["pem"]
        successor = {"public_pem": pem, "key": status_migration.public_key(pem, status_migration.PQ)}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            c = MigrationCase(root / "case", Keys(root), SimpleNamespace(items={"successor": successor}))
            self.raw = c.set_status(sequence=2, state="revoked")
            with patch.object(status_migration, "verify_jws", side_effect=VerificationUnavailable("timeout")):
                self.assertEqual(c.submit()["status"], "unknown")
            with patch.object(c.provider.selection, "authenticate_proof", side_effect=VerificationUnavailable("timeout")):
                self.assertEqual(c.submit()["status"], "unknown")
                # The same ES256-only notice now lacks a required signature.
                c.clock.value = c.policy["schedule"]["pq_required_from"]
                self.assertEqual(c.submit()["status"], "unknown")
            export = root / "export.json"
            c.provider.export(export)
            self.selection = c.selection_raw
            self.native_export(export.read_bytes(), c.provider.anchor_raw, c.policy_raw)
        decisions = self.read()["receiver_decisions"]
        self.assertEqual(decisions["status"], "matched")
        attempts = decisions["attempts"]
        self.assertEqual([a["use"] for a in attempts], ["verification_unavailable", "adopted", "held"])
        self.assertEqual([a["reason"] for a in attempts], ["verification_unavailable"] * 3)
        self.assertNotIn("hold_reason", attempts[0])
        self.assertNotIn("hold_reason", attempts[1])
        self.assertEqual(attempts[2]["hold_reason"], "status_signature_missing")
        self.assertEqual([a["unavailable_checks"] for a in attempts],
                         [{"status": "timeout"}, {"proof": "timeout"}, {"proof": "timeout"}])

    def test_original_profile_notification_and_pull(self):
        from fixture import Case, Keys
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            c = Case(root / "case", Keys(root))
            self.raw = c.set_status(sequence=2, state="revoked")
            self.assertEqual(c.provider.notify(self.raw)["status"], "stored")
            c.clock.value += 1
            c.submit()
            with patch.object(c.provider.selection, "authenticate_status", side_effect=VerificationUnavailable("timeout")):
                self.assertEqual(c.submit()["status"], "unknown")
            export = root / "export.json"
            c.provider.export(export)
            self.selection = c.selection_raw
            self.native_export(export.read_bytes(), c.provider.anchor_raw, None)
        r = self.read()["receiver_decisions"]
        self.assertEqual(r["status"], "matched")
        self.assertEqual((r["match_basis"], r["time_source"]), ("exact_signed_notice", "provider_local_clock"))
        self.assertNotIn("receiver_status_policy_sha256", r)
        self.assertEqual([n["use"] for n in r["notifications"]], ["authenticated_notification"])
        self.assertEqual([a["use"] for a in r["attempts"]], ["authenticated_pull", "no_authenticated_pull"])
        self.assertNotIn("unavailable_checks", r["attempts"][0])
        self.assertEqual(r["attempts"][1]["unavailable_checks"], {"status": "timeout"})
        notified = r["notifications"][0]["receiver_local_time"]
        for received_by in (notified - 1, notified, notified + 1):
            self.trust["native"]["export"]["known_at"] = received_by
            skew = self.read()["receiver_decisions"]
            self.assertEqual(skew["export_known_at"], received_by)
            for group in ("notifications", "attempts"):
                expected = [entry.copy() for entry in r[group]]
                for entry in expected:
                    if entry["receiver_local_time"] > received_by:
                        entry["clock_note"] = "provider_time_after_export_known_at"
                self.assertEqual(skew[group], expected)
        for ref in (self.trust["native"]["export"], self.trust["records"]["custody"]):
            previous = ref["known_at"]
            ref["known_at"] = AS_OF + 1
            self.assertEqual(self.read()["receiver_decisions"], {"status": "unproven", "basis": "not_yet_available"})
            ref["known_at"] = previous
        # A legacy export also reports verified custody on the archivist's clock.
        received_by = notified - 2
        self.trust["from"] = received_by
        self.trust["native"]["export"]["known_at"] = received_by
        self.trust["records"]["custody"]["known_at"] = received_by
        earlier = self.read(by=received_by, at=notified - 1)
        later = self.read(by=received_by, at=notified)
        self.assertEqual(earlier["selected_notice"]["basis"], "issuer_generation_after_as_of")
        self.assertEqual(later["selected_notice"]["status"], "matched")
        self.assertEqual(earlier["receiver_decisions"], later["receiver_decisions"])
        self.assertEqual(earlier["receiver_decisions"]["clock_note"], "notice_generation_after_export_known_at")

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

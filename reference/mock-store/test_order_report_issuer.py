"""Buyer-side controls for attributable reports about a single mock order."""
from copy import deepcopy
from datetime import timedelta, timezone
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
import run_issuer_trial as sample
from jcs_trial_fixtures import Fixtures


class OrderReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        sign = sample.sign_report

        def sign_controls(directory, name, report, key, kid):
            sign(directory, name, report, key, kid)
            if name == "merchant":
                premature = deepcopy(report)
                premature["execution"]["finished_at"] = sample.b.core.iso(sample.READ_AT)
                sign(directory, "issued-before-finish", premature, key, kid)
                premature["result"]["mock_store_claim"] = "other_claim"
                sign(directory, "other-claim-before-finish", premature, key, kid)
                for field, value in (("profile", "another-profile"), ("version", "another-version"),
                                     ("proof", {"format": "other"}), ("receipt_type", "admission")):
                    sign(directory, "unsupported-" + field, {**report, field: value}, key, kid)
            if name == "observer":
                other = deepcopy(report)
                other["result"]["mock_store_claim"] = sample.STORE_CLAIM
                sign(directory, "observer-says-accepted", other, key, kid)
                other["issuer"] = sample.MERCHANT
                sign(directory, "merchant-with-observer-key", other, key, kid)

        with patch.object(sample, "sign_report", sign_controls):
            cls.buyer, cls.delivery = sample.capture(cls.root / "capture")
        cls.trial = sample.assessor()

    def assess(self, issuer="merchant", selection="selection.json", *, buyer=None, delivery=None):
        return sample.assess_order(self.trial, buyer or self.buyer, delivery or self.delivery,
                                   issuer=issuer, selection=selection)

    def test_one_order_two_issuers_and_identical_merchant_proof_without_grant(self):
        merchant = self.assess()
        observer = self.assess("observer")
        withheld = self.assess(selection="selection-without-merchant.json")
        self.assertEqual(merchant["conclusion"], "merchant_reported_acceptance")
        self.assertEqual(observer["conclusion"], "observer_reported_readback")
        self.assertNotEqual(merchant["verified_key_sha256"], observer["verified_key_sha256"])
        self.assertEqual(merchant["order"], observer["order"])
        self.assertNotEqual(merchant["receiver_policy_sha256"], withheld["receiver_policy_sha256"])
        self.assertEqual({**merchant, "grant": "no_matching_grant", "conclusion": "withheld",
                          "receiver_policy_sha256": withheld["receiver_policy_sha256"]}, withheld)
        for report in (merchant, observer, withheld):
            self.assertEqual((report["signature"], report["issuer_key"], report["receipt_linkage"], report["report_timing"]),
                             ("verified", "matched", "matched", "matched"))
            self.assertEqual(report["receiver_evaluation_time"], sample.b.core.iso(sample.EVALUATE_AT))
            self.assertEqual(report["readback_sha256"], sample.jcs.sha((self.buyer / "readback.json").read_bytes()))
        verifier = merchant["verifier"]
        self.assertEqual(verifier["node_sha256"], sample.jcs.file_sha(Path(shutil.which("node")).resolve()))
        for name in ("reference/mock-store/order_report_issuer.py", "reference/recipient-jcs-signature-authority/post_report_grant.py"):
            self.assertEqual(verifier["source_files"][name], sample.jcs.file_sha(Path(sample.__file__).resolve().parents[2] / name))

    def test_late_observation_retains_store_execution_times(self):
        admission = sample.b.decode((self.delivery / "admission.json").read_bytes())
        read_at = sample.b.core.parse_time(admission["expires_at"]) + timedelta(seconds=2)
        commit = sample.Store._commit_order

        def commit_one_second_after_dispatch(store, effective, checkpoint):
            store.now += timedelta(seconds=1)
            return commit(store, effective, checkpoint)

        with tempfile.TemporaryDirectory() as temp, patch.object(sample, "READ_AT", read_at), \
                patch.object(sample, "EVALUATE_AT", read_at + timedelta(seconds=1)), \
                patch.object(sample.Store, "_commit_order", commit_one_second_after_dispatch):
            buyer, delivery = sample.capture(Path(temp) / "capture")
            merchant, observer = [sample.b.decode((delivery / name).read_bytes()) for name in ("merchant.json", "observer.json")]
            self.assertEqual(observer["execution"], merchant["execution"])
            self.assertEqual(observer["execution"]["started_at"], sample.b.core.iso(sample.CHECKOUT_AT))
            self.assertEqual(observer["execution"]["finished_at"], sample.b.core.iso(sample.CHECKOUT_AT + timedelta(seconds=1)))
            self.assertEqual(observer["issued_at"], sample.b.core.iso(read_at))
            self.assertLess(observer["execution"]["finished_at"], admission["expires_at"])
            result = self.assess("observer", buyer=buyer, delivery=delivery)
            self.assertEqual((result["order_commit_window"], result["grant"], result["receipt_linkage"], result["conclusion"]),
                             ("matched", "granted", "matched", "observer_reported_readback"))

    def test_execution_readback_uses_the_session_principal(self):
        with tempfile.TemporaryDirectory() as temp:
            store = sample.Store(Path(temp) / "store")
            store.add_cart("A")
            buyer = sample.Session(sample.PRINCIPAL, read_only=True)
            other = sample.Session("did:web:other-buyer.example", read_only=True)
            with sample.listeners(store, sessions=[buyer, other]) as urls:
                endpoint = urls["listener-1"]
                self.assertEqual(sample.exchange(endpoint, buyer, "GET", "/api/order-executions/A"),
                                 (202, {"status": "no_record_at_read"}))
                self.assertEqual(sample.exchange(endpoint, other, "GET", "/api/order-executions/A"),
                                 (404, {"status": "unavailable"}))

    def test_purchase_binding_and_raw_artifact_have_distinct_digest_bases(self):
        with tempfile.TemporaryDirectory() as temp:
            buyer = shutil.copytree(self.buyer, Path(temp) / "buyer")
            effective = buyer / "effective.json"
            saved = effective.read_bytes()
            pretty = json.dumps(json.loads(saved), indent=2).encode()
            admitted = sample.b.decode((self.delivery / "admission.json").read_bytes())["request"]["action_binding"]
            self.assertEqual(sample.order_binding(pretty), admitted)
            self.assertNotEqual(sample.b.reference(pretty), sample.b.reference(saved))
            policy = sample.b.decode((buyer / "selection.json").read_bytes())
            for issuer, claim in (("merchant", sample.STORE_CLAIM), ("observer", sample.OBSERVER_CLAIM)):
                execution = sample.b.decode((self.delivery / (issuer + ".json")).read_bytes())["execution"]
                self.assertEqual(execution["action_binding"], admitted)
                self.assertEqual(execution["effective_request_hash"], "sha-256:" + admitted["digest"]["value"])
                self.assertEqual(policy["grants"][claim][0]["action_binding"], admitted)
            effective.write_bytes(pretty)
            result = self.assess(buyer=buyer)
            self.assertEqual((result["grant"], result["admission_binding"], result["conclusion"]),
                             ("granted", "mismatch", "withheld"))

    def test_report_issued_before_finish_is_withheld(self):
        result = self.assess("issued-before-finish")
        self.assertEqual((result["signature"], result["grant"], result["order_commit_window"],
                          result["report_timing"], result["conclusion"]),
                         ("verified", "granted", "matched", "mismatch", "withheld"))

    def test_signed_observation_links_an_indented_admission_and_checks_the_selected_original(self):
        lookup = sample.Store.approval

        def read_indented(store, cart):
            saved = lookup(store, cart)
            if saved is None:
                return None
            indented = json.dumps(json.loads(saved["receipt"]), indent=2).encode() + b"\n"
            return {**dict(saved), "receipt": indented}

        with tempfile.TemporaryDirectory() as temp:
            with patch.object(sample.Store, "approval", read_indented):
                buyer, delivery = sample.capture(Path(temp) / "order")
            path = delivery / "admission.json"
            indented = path.read_bytes()
            compact = sample.b.encode(sample.b.decode(indented))
            self.assertNotEqual(sample.b.reference(indented), sample.b.reference(compact))
            links = {issuer: sample.b.decode((delivery / (issuer + ".json")).read_bytes())["admission"]
                     for issuer in ("merchant", "observer")}
            self.assertEqual(links["merchant"]["digest"], sample.b.digest(compact))
            self.assertEqual(links["observer"]["digest"], sample.b.digest(compact))
            self.assertEqual(links["observer"]["uri"], sample.b.reference(indented)["uri"])
            results = sample.replay(buyer, delivery)
            self.assertEqual(results["merchant"]["conclusion"], "merchant_reported_acceptance")
            self.assertEqual(results["observer"]["conclusion"], "observer_reported_readback")
            self.assertTrue(results["observer"]["selected_admission"])
            path.write_bytes(compact)
            received = self.assess("observer", buyer=buyer, delivery=delivery)
            self.assertEqual((received["signature"], received["grant"], received["receipt_linkage"],
                              received["selected_admission"], received["conclusion"]),
                             ("verified", "granted", "matched", False, "withheld"))

    def test_checks_ledger_time_against_admission_even_without_a_report(self):
        with tempfile.TemporaryDirectory() as temp:
            buyer = shutil.copytree(self.buyer, Path(temp) / "buyer")
            readback = sample.b.decode((buyer / "readback.json").read_bytes())
            admission = sample.b.decode((self.delivery / "admission.json").read_bytes())
            expires = sample.b.core.parse_time(admission["expires_at"])
            for offset, expected in ((0, "matched"), (1, "mismatch")):
                instant = expires + timedelta(microseconds=offset)
                for at in (sample.b.core.iso(instant), instant.astimezone(timezone(timedelta(hours=9))).isoformat()):
                    with self.subTest(at=at):
                        readback["view"]["order"]["recorded_at"] = readback["received_at"] = at
                        sample.save(buyer / "readback.json", readback)
                        result = self.assess("absent", buyer=buyer)
                        self.assertEqual((result["order_commit_window"], result["report_timing"], result["conclusion"]),
                                         (expected, "not_assessed", "withheld"))

    def test_local_times_and_inclusive_buyer_evaluation_boundary(self):
        zone = timezone(timedelta(hours=9))
        with tempfile.TemporaryDirectory() as temp:
            buyer = shutil.copytree(self.buyer, Path(temp) / "buyer")
            policy = sample.b.decode((buyer / "selection.json").read_bytes())
            policy["purchase"]["selected_at"] = sample.SELECTED_AT.astimezone(zone).isoformat()
            sample.save(buyer / "selection.json", policy)
            readback = sample.b.decode((buyer / "readback.json").read_bytes())
            for instant, expected in ((sample.READ_AT, "matched"), (sample.EVALUATE_AT, "matched"),
                                      (sample.EVALUATE_AT + timedelta(microseconds=1), "mismatch")):
                with self.subTest(instant=instant):
                    readback["received_at"] = instant.astimezone(zone).isoformat()
                    sample.save(buyer / "readback.json", readback)
                    report = self.assess("observer", buyer=buyer)
                    self.assertEqual((report["grant"], report["order_commit_window"], report["report_timing"]),
                                     ("granted", "matched", expected))
                    self.assertEqual(report["conclusion"], "observer_reported_readback" if expected == "matched" else "withheld")

    def test_store_clock_allowance_does_not_reorder_an_observer_signature(self):
        original_commit = sample.Store._commit_order

        def later_commit(store, effective, checkpoint):
            store.now += timedelta(seconds=1, microseconds=500000)
            return original_commit(store, effective, checkpoint)

        with tempfile.TemporaryDirectory() as temp, patch.object(sample.Store, "_commit_order", later_commit), \
                patch.object(sample, "READ_AT", sample.CHECKOUT_AT):
            buyer, delivery = sample.capture(Path(temp) / "order")
            policy = sample.b.decode((buyer / "selection.json").read_bytes())
            policy["purchase"]["max_store_clock_lead_seconds"] = 5
            sample.save(buyer / "selection.json", policy)
            report = self.assess("observer", buyer=buyer, delivery=delivery)
            self.assertEqual(report["order"]["order_timing"]["status"], "no_conflict")
            self.assertEqual((report["grant"], report["order_commit_window"], report["report_timing"], report["conclusion"]),
                             ("granted", "matched", "mismatch", "withheld"))

    def test_missing_clock_allowance_leaves_timing_open_and_preserves_all_results(self):
        with tempfile.TemporaryDirectory() as temp:
            buyer = shutil.copytree(self.buyer, Path(temp) / "buyer")
            for name in ("selection.json", "selection-without-merchant.json"):
                policy = sample.b.decode((buyer / name).read_bytes())
                del policy["purchase"]["max_store_clock_lead_seconds"]
                sample.save(buyer / name, policy)
            results = sample.replay(buyer, self.delivery)
            for name in ("merchant", "observer"):
                result = results[name]
                self.assertEqual((result["signature"], result["grant"], result["receipt_linkage"],
                                  result["order_commit_window"]), ("verified", "granted", "matched", "matched"))
                self.assertEqual((result["order"]["order_timing"]["status"], result["report_timing"], result["conclusion"]),
                                 ("not_assessed", "not_assessed", "withheld"))
            ungranted = results["merchant_without_grant"]
            self.assertEqual((ungranted["grant"], ungranted["report_timing"], ungranted["conclusion"]),
                             ("no_matching_grant", "not_assessed", "withheld"))
            premature = self.assess("issued-before-finish", buyer=buyer)
            self.assertEqual(premature["report_timing"], "mismatch")

    def test_verified_unsupported_receipt_envelopes_get_no_grant(self):
        for field in ("profile", "version", "proof", "receipt_type"):
            with self.subTest(field=field):
                result = self.assess("unsupported-" + field)
                self.assertEqual((result["signature"], result["grant"], result["conclusion"]),
                                 ("verified", "unsupported_post_context", "withheld"))

    def test_buyer_readback_cannot_precede_selection_even_with_store_clock_allowance(self):
        with tempfile.TemporaryDirectory() as temp:
            buyer = shutil.copytree(self.buyer, Path(temp) / "buyer")
            policy = sample.b.decode((buyer / "selection.json").read_bytes())
            readback = sample.b.decode((buyer / "readback.json").read_bytes())
            selected = sample.b.core.parse_time(policy["purchase"]["selected_at"])
            cases = ((2, -1, "no_conflict", "mismatch", "withheld"),
                     (2, 0, "no_conflict", "matched", "observer_reported_readback"),
                     (None, -1, "not_assessed", "mismatch", "withheld"),
                     (None, 0, "not_assessed", "not_assessed", "withheld"))
            for allowance, offset_us, clock, timing, conclusion in cases:
                with self.subTest(allowance=allowance, offset_us=offset_us):
                    if allowance is None:
                        policy["purchase"].pop("max_store_clock_lead_seconds", None)
                    else:
                        policy["purchase"]["max_store_clock_lead_seconds"] = allowance
                    sample.save(buyer / "selection.json", policy)
                    received_at = sample.b.core.iso(selected + timedelta(microseconds=offset_us))
                    sample.save(buyer / "readback.json", {**readback, "received_at": received_at})
                    result = self.assess("observer", buyer=buyer)
                    self.assertEqual((result["signature"], result["grant"], result["receipt_linkage"],
                                      result["order_commit_window"]), ("verified", "granted", "matched", "matched"))
                    self.assertEqual((result["order"]["order_timing"]["status"], result["report_timing"],
                                      result["conclusion"]), (clock, timing, conclusion))

    def test_verified_numeric_annotation_outside_authority_domain_does_not_stop_replay(self):
        fixture = Fixtures()
        with tempfile.TemporaryDirectory() as temp:
            buyer = shutil.copytree(self.buyer, Path(temp) / "buyer")
            delivery = shutil.copytree(self.delivery, Path(temp) / "delivery")
            policy = sample.b.decode((buyer / "selection.json").read_bytes())
            policy["issuers"][sample.OBSERVER["id"]]["key"] = fixture.base.keys[1]
            policy["grants"][sample.OBSERVER_CLAIM][0]["key_sha256"] = fixture.base.keys[1]["key_sha256"]
            sample.save(buyer / "selection.json", policy)
            observer = sample.b.decode((delivery / "observer.json").read_bytes())
            for value in (1.5, 2**53):
                # Both values have this exact JCS encoding, outside the authority trial's numeric domain.
                raw = sample.jcs.encoded({**observer, "annotation": value})
                (delivery / "observer.json").write_bytes(raw)
                (delivery / "observer.jws").write_bytes(fixture.sign("post_execution", raw, 1, canonical=raw))
                results = sample.replay(buyer, delivery)
                self.assertEqual(results["merchant"]["conclusion"], "merchant_reported_acceptance")
                self.assertEqual(results["merchant_without_grant"]["grant"], "no_matching_grant")
                result = results["observer"]
                self.assertEqual((result["signature"], result["grant"], result["conclusion"]),
                                 ("verified", "unsupported_post_context", "withheld"))
                self.assertEqual((result["reported_claim"], result["reported_issuer"], result["issuer_key"]),
                                 (sample.OBSERVER_CLAIM, sample.OBSERVER, "matched"))
                self.assertEqual(result["report_timing"], "matched")
                self.assertEqual(set(result["order"]["report_readback"].values()), {"matched"})

    def test_selection_preceding_its_approval_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            buyer = shutil.copytree(self.buyer, Path(temp) / "buyer")
            policy = sample.b.decode((buyer / "selection.json").read_bytes())
            policy["purchase"]["selected_at"] = "2026-11-27T08:59:59.999999Z"
            sample.save(buyer / "selection.json", policy)
            with self.assertRaisesRegex(ValueError, "SELECTION_BEFORE_APPROVAL"):
                self.assess(buyer=buyer)

    def test_replay_requires_separate_real_directories_and_regular_files(self):
        with tempfile.TemporaryDirectory() as temp:
            parent = Path(temp)
            child = parent / "nested"
            child.mkdir()
            for buyer, delivery in ((parent, parent), (parent, child), (child, parent)):
                with self.assertRaisesRegex(ValueError, "OVERLAPPING_ORDER_INPUT_DIRECTORIES"):
                    sample.replay(buyer, delivery)
            alias = parent / "alias"
            alias.symlink_to(self.buyer, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symlink"):
                self.assess(buyer=alias)
            delivery = shutil.copytree(self.delivery, parent / "delivery")
            record = delivery / "merchant.json"
            record.unlink()
            record.symlink_to(self.delivery / "merchant.json")
            with self.assertRaisesRegex(ValueError, "symlink"):
                self.assess(delivery=delivery)
            record.unlink()
            os.mkfifo(record)
            with self.assertRaisesRegex(ValueError, "regular file"):
                self.assess(delivery=delivery)

    def test_readback_digest_identifies_the_exact_saved_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            buyer = shutil.copytree(self.buyer, Path(temp) / "buyer")
            path = buyer / "readback.json"
            original = self.assess()
            path.write_bytes(json.dumps(json.loads(path.read_bytes()), indent=2).encode())
            updated = self.assess(buyer=buyer)
            self.assertNotEqual(original["readback_sha256"], updated["readback_sha256"])
            self.assertEqual(updated, {**original, "readback_sha256": sample.jcs.sha(path.read_bytes())})

    def test_missing_readback_preserves_a_contradiction_in_the_report_itself(self):
        with tempfile.TemporaryDirectory() as temp:
            buyer = shutil.copytree(self.buyer, Path(temp) / "buyer")
            (buyer / "readback.json").unlink()
            for issuer, timing, grant in (("merchant", "not_assessed", "granted"),
                                          ("issued-before-finish", "mismatch", "granted"),
                                          ("other-claim-before-finish", "mismatch", "no_matching_grant")):
                with self.subTest(issuer=issuer):
                    result = self.assess(issuer, buyer=buyer)
                    self.assertEqual((result["signature"], result["grant"], result["order_commit_window"],
                                      result["report_timing"], result["conclusion"]),
                                     ("verified", grant, "not_assessed", timing, "withheld"))

    def test_partial_delivery_retains_the_independent_report_checks(self):
        with tempfile.TemporaryDirectory() as temp:
            delivery = shutil.copytree(self.delivery, Path(temp) / "delivery")
            (delivery / "admission.json").unlink()
            reports = sample.replay(self.buyer, delivery)
            for name, report in reports.items():
                with self.subTest(name=name):
                    self.assertEqual(report["conclusion"], "withheld")
                    self.assertEqual(report["missing_evidence"], ["admission.json"])
                    self.assertFalse(report["selected_admission"])
                    self.assertEqual((report["admission_binding"], report["receipt_linkage"], report["order_commit_window"]),
                                     ("not_assessed", "not_assessed", "not_assessed"))
                    self.assertEqual((report["signature"], report["issuer_key"]), ("verified", "matched"))
                    self.assertEqual(report["grant"], "no_matching_grant" if name == "merchant_without_grant" else "granted")
                    self.assertEqual(set(report["order"]["report_readback"].values()), {"matched"})

    def test_unused_configuration_is_validated_and_identical_key_enrollments_are_allowed(self):
        original = sample.b.decode((self.buyer / "selection.json").read_bytes())
        with tempfile.TemporaryDirectory() as temp:
            buyer = shutil.copytree(self.buyer, Path(temp) / "buyer")
            path = buyer / "selection.json"
            policy = deepcopy(original)
            policy["issuers"]["another-issuer"] = deepcopy(policy["issuers"][sample.MERCHANT["id"]])
            sample.save(path, policy)
            self.assertEqual(self.assess(buyer=buyer)["conclusion"], "merchant_reported_acceptance")
            for name, mutate in (
                    ("extra policy field", lambda p: p.update(unknown=True)),
                    ("admission_ref", lambda p: p["admission_ref"].update(uri="different")),
                    ("wrong claim", lambda p: p["grants"].update(unknown=[])),
                    ("grant type", lambda p: p["grants"].update({sample.OBSERVER_CLAIM: {}})),
                    ("key_sha256", lambda p: p["grants"][sample.OBSERVER_CLAIM][0].update(key_sha256="0" * 64)),
                    ("valid_from", lambda p: p["grants"][sample.OBSERVER_CLAIM][0].update(valid_from="tomorrow")),
                    ("valid_until", lambda p: p["grants"][sample.OBSERVER_CLAIM][0].update(valid_until="2000-01-01T00:00:00Z")),
                    ("duplicate key conflict", lambda p: p["issuers"]["another-issuer"]["key"].update(spki_der_base64="other"))):
                with self.subTest(name=name):
                    changed = deepcopy(policy)
                    mutate(changed)
                    sample.save(path, changed)
                    with self.assertRaisesRegex(ValueError, "selection.json"):
                        self.assess(buyer=buyer)

    def test_cli_reports_input_errors_without_leaving_an_order(self):
        cli = Path(sample.__file__)
        def invoke(*args):
            return subprocess.run([sys.executable, "-IB", str(cli), *args], capture_output=True, text=True)

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            alias = root / "alias"
            alias.symlink_to(root, target_is_directory=True)
            buyer = shutil.copytree(self.buyer, root / "buyer")
            (buyer / "selection-without-merchant.json").unlink()
            for args, reason in ((("capture", alias / "new"), "symlink"),
                                 (("capture", root), "already exists"),
                                 (("replay", buyer, self.delivery), "selection-without-merchant.json")):
                with self.subTest(args=args):
                    result = invoke(*args)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn(reason, result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertEqual(result.stdout, "")
            self.assertFalse((root / "new").exists())
            with patch.dict(os.environ, {"VATE_TRIAL_OPENSSL_SHA256": "0" * 64}):
                with self.assertRaisesRegex(ValueError, "VATE_TRIAL_OPENSSL_SHA256"):
                    sample.capture(root / "failed")
            self.assertFalse((root / "failed").exists())

    def test_observer_key_or_observation_grant_cannot_issue_store_acceptance(self):
        for issuer, identity in (("observer-says-accepted", "matched"), ("merchant-with-observer-key", "mismatch")):
            with self.subTest(issuer=issuer):
                report = self.assess(issuer)
                self.assertEqual(report["issuer_key"], identity)
                self.assertEqual((report["signature"], report["receipt_linkage"], report["grant"], report["conclusion"]),
                                 ("verified", "matched", "no_matching_grant", "withheld"))

    def test_grant_does_not_override_enrolled_issuer_key(self):
        with tempfile.TemporaryDirectory() as temp:
            buyer = shutil.copytree(self.buyer, Path(temp) / "buyer")
            policy = sample.b.decode((buyer / "selection.json").read_bytes())
            merchant = policy["issuers"][sample.MERCHANT["id"]]
            observer = policy["issuers"][sample.OBSERVER["id"]]
            merchant["key"], observer["key"] = observer["key"], merchant["key"]
            sample.save(buyer / "other-enrollment.json", policy)
            report = self.assess(selection="other-enrollment.json", buyer=buyer)
            self.assertEqual((report["signature"], report["issuer_key"], report["grant"], report["conclusion"]),
                             ("verified", "mismatch", "granted", "withheld"))

    def test_missing_proof_retains_linkage(self):
        with tempfile.TemporaryDirectory() as temp:
            copy = shutil.copytree(self.delivery, Path(temp) / "delivery")
            (copy / "merchant.jws").unlink()
            report = self.assess(delivery=copy)
            self.assertEqual(report["receipt_linkage"], "matched")
            self.assertEqual((report["grant"], report["conclusion"]), ("signature_not_verified", "withheld"))
            self.assertIsNone(report["verified_key_sha256"])

    def test_unavailable_report_or_buyer_readback(self):
        with tempfile.TemporaryDirectory() as temp:
            delivery = shutil.copytree(self.delivery, Path(temp) / "delivery")
            (delivery / "merchant.json").unlink()
            (delivery / "merchant.jws").unlink()
            absent = self.assess(delivery=delivery)
            self.assertEqual((absent["grant"], absent["conclusion"], absent["post_sha256"]),
                             ("signature_not_verified", "withheld", None))
            buyer = shutil.copytree(self.buyer, Path(temp) / "buyer")
            (buyer / "readback.json").unlink()
            absent = self.assess(buyer=buyer)
            self.assertEqual((absent["signature"], absent["grant"], absent["order"]["readback_status"], absent["conclusion"]),
                             ("verified", "granted", "missing", "withheld"))
            self.assertIsNone(absent["readback_sha256"])

    def test_other_approved_order_at_same_price(self):
        with tempfile.TemporaryDirectory() as temp:
            buyer = Path(temp) / "buyer"
            buyer.mkdir()
            policy = sample.b.decode((self.buyer / "selection.json").read_bytes())
            public = {name: policy["issuers"][actor["id"]]["key"] for name, actor in
                      (("merchant", sample.MERCHANT), ("observer", sample.OBSERVER))}
            store = sample.Store(Path(temp) / "shop")
            store.add_cart("B")
            store.provision_approval("B", sample.approved_statement(store.offer("B")))
            self.assertEqual(store.offer("B")["terms"]["amount"], policy["purchase"]["offer"]["terms"]["amount"])
            sample.select(buyer, store, "B", public)
            shutil.copyfile(self.buyer / "readback.json", buyer / "readback.json")
            report = self.assess(buyer=buyer)
            self.assertEqual((report["signature"], report["receipt_linkage"]), ("verified", "matched"))
            self.assertFalse(report["selected_admission"])
            self.assertEqual((report["grant"], report["order"]["selected_terms"]["order_id"], report["conclusion"]),
                             ("action_binding_mismatch", "mismatch", "withheld"))

    def test_grant_must_cover_issuance_and_evaluation(self):
        with tempfile.TemporaryDirectory() as temp:
            buyer = shutil.copytree(self.buyer, Path(temp) / "buyer")
            policy = sample.b.decode((buyer / "selection.json").read_bytes())
            for field, cutoff in (("valid_from", sample.READ_AT), ("valid_until", sample.EVALUATE_AT)):
                with self.subTest(field=field):
                    changed = deepcopy(policy)
                    changed["grants"][sample.STORE_CLAIM][0][field] = sample.b.core.iso(cutoff)
                    sample.save(buyer / "changed.json", changed)
                    report = self.assess(selection="changed.json", buyer=buyer)
                    self.assertEqual((report["signature"], report["grant"], report["conclusion"]),
                                     ("verified", "outside_grant_time", "withheld"))

    def test_missing_or_different_ledger_row_withholds_conclusion(self):
        with tempfile.TemporaryDirectory() as temp:
            buyer = shutil.copytree(self.buyer, Path(temp) / "buyer")
            readback = sample.b.decode((buyer / "readback.json").read_bytes())
            other = deepcopy(readback["view"])
            other["order"]["sku"] = "other-set"
            for view in (other, {"status": "no_record_at_read"}):
                with self.subTest(view=view):
                    sample.save(buyer / "readback.json", {**readback, "view": view})
                    report = self.assess(buyer=buyer)
                    self.assertEqual((report["signature"], report["grant"], report["receipt_linkage"], report["conclusion"]),
                                     ("verified", "granted", "matched", "withheld"))


if __name__ == "__main__":
    unittest.main()

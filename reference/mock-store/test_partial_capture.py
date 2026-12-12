"""Controls for the mock purchase's partial capture and two independent replay paths."""
import base64
from contextlib import closing
from datetime import timedelta
import hashlib
import hmac
from io import StringIO
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

STORE = Path(__file__).resolve().parent
EXAMPLE = STORE / "partial-capture"
sys.path[:0] = [str(EXAMPLE), str(STORE)]
from payment import ACCOUNT, FIXTURE_KEY, notification, reconcile, selected_scope
import trial as sample
import run_issuer_trial as store_trial


def fixture(name):
    return (EXAMPLE / "fixtures" / (name + ".json")).read_bytes()


def controls():
    return {"bridge": fixture("merchant-link"), "authorisation": fixture("authorisation"), "capture": fixture("capture-a")}


def changed_notice(**changes):
    notice = json.loads(fixture("capture-a"))
    event = notice["notificationItems"][0]["NotificationRequestItem"]
    event.update(changes)
    signed = (event["pspReference"], event["originalReference"], event["merchantAccountCode"], event["merchantReference"],
              str(event["amount"]["value"]), event["amount"]["currency"], event["eventCode"], event["success"])
    tag = hmac.new(FIXTURE_KEY, ":".join(signed).encode(), hashlib.sha256).digest()
    event["additionalData"]["hmacSignature"] = base64.b64encode(tag).decode()
    return json.dumps(notice).encode()


def decide(originals, scope=None):
    return reconcile(scope or selected_scope(), originals, True, supplemented=True)


def trial(cwd, *args, check=True):
    return subprocess.run([sys.executable, "-IB", str(EXAMPLE / "trial.py"), *args],
                          cwd=cwd, capture_output=True, check=check)


def read_stage(package, history, method="compare", *, retained=None):
    receiver = (retained or package) / "receiver"
    extra = ["--received-intake", package / "receiver/received-intake.json"] if retained else []
    return json.loads(trial(package.parent, "replay", receiver, package / "records",
                            "--history", history, "--method", method, *extra).stdout)


class PaymentControls(unittest.TestCase):
    def test_buyer_permission_is_specific_and_separate_from_submission(self):
        for change, expected in (("absent", "not_established"), ("declined", "declined"),
                                 ("other_item", "not_established"), ("unknown_limit", "not_established")):
            with self.subTest(change=change):
                scope = selected_scope()
                if change == "absent":
                    del scope["buyer_permission"]
                elif change == "declined":
                    scope["buyer_permission"]["allows_partial_capture"] = False
                elif change == "unknown_limit":
                    scope["buyer_permission"]["max_partial_minor"] = 1000
                else:
                    scope["buyer_permission"]["purchase"]["sku"] = "another-item"
                d = decide(controls(), scope)
                self.assertEqual((d["order_capture"], d["buyer_partial_permission"], d["submitted_minor_with_buyer_permission"]),
                                 ("processor_reported_partial_submission", expected, None))

    def test_unbound_order_or_missing_authorisation(self):
        rows = controls()
        bridge = json.loads(rows["bridge"])
        for key in ("order_id", "operation_id", "request_id", "merchant_account", "unknown_condition"):
            with self.subTest(key=key):
                rows["bridge"] = json.dumps({**bridge, key: "other"}).encode()
                self.assertEqual(decide(rows)["order_capture"], "order_link_unavailable")
        rows = controls()
        del rows["authorisation"]
        self.assertEqual(decide(rows)["order_capture"], "selected_authorisation_unconfirmed")
        rows = controls()
        d = reconcile(selected_scope(), rows, False, supplemented=True)
        self.assertEqual(d["order_capture"], "processor_reported_partial_submission")
        self.assertIsNone(d["submitted_minor_with_buyer_permission"])

    def test_hmac_signed_fields_account_and_minor_units(self):
        for raw in (fixture("capture-a").replace(b"3000", b"3001"),
                    changed_notice(merchantAccountCode="AnotherMerchant"),
                    changed_notice(originalReference=""), changed_notice(amount={"currency": "JPY", "value": True}),
                    changed_notice(amount={"currency": "JPY", "value": 0})):
            with self.subTest(digest=hashlib.sha256(raw).hexdigest()):
                with self.assertRaises(ValueError):
                    notification(raw, ACCOUNT, "CAPTURE")

    def test_reported_failure_and_out_of_scope_amounts(self):
        partial = changed_notice(amount={"currency": "JPY", "value": 4999})
        self.assertEqual(decide({**controls(), "capture": partial})["submitted_minor_with_buyer_permission"], 4999)
        cases = [(changed_notice(success="false"), "processor_reported_unsuccessful"),
                 (changed_notice(amount={"currency": "USD", "value": 3000}), "outside_selected_partial_terms"),
                 (changed_notice(amount={"currency": "JPY", "value": 5000}), "outside_selected_partial_terms"),
                 (changed_notice(amount={"currency": "JPY", "value": 5001}), "outside_selected_partial_terms")]
        for raw, expected in cases:
            with self.subTest(expected=expected):
                d = decide({**controls(), "capture": raw})
                self.assertEqual((d["order_capture"], d["submitted_minor_with_buyer_permission"], d["settlement"]),
                                 (expected, None, "unconfirmed"))

    def test_processor_event_date_is_not_a_payment_decision_input(self):
        originals = controls()
        expected = decide(originals)
        notice = json.loads(originals["capture"])
        event = notice["notificationItems"][0]["NotificationRequestItem"]
        del event["eventDate"]
        self.assertEqual(decide({**originals, "capture": json.dumps(notice).encode()}), expected)
        event["eventDate"] = "2026-12-31T23:59:59Z"
        self.assertEqual(decide({**originals, "capture": json.dumps(notice).encode()}), expected)

    def test_native_reference_selects_authorisation(self):
        d = decide({**controls(), "capture": fixture("capture-other")})
        self.assertTrue(d["capture_report"]["success"])
        self.assertEqual(d["capture_report"]["amount_minor"], 3000)
        self.assertEqual(d["order_capture"], "different_authorisation")
        self.assertIsNone(d["submitted_minor_with_buyer_permission"])
        same_operation_label = changed_notice(originalReference=d["capture_report"]["original_reference"])
        self.assertEqual(decide({**controls(), "capture": same_operation_label})["order_capture"], "different_authorisation")


class DetachedReplay(unittest.TestCase):
    def test_store_assessment_must_be_available_at_payment_selection(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            selected = sample.b.core.parse_time(selected_scope()["selected_at"])
            # Create new buyer selections, without rewriting an existing checkpoint.
            for read_delay, evaluation_delay in ((5, 6), (-1, 1)):
                with self.subTest(read_delay=read_delay), \
                     patch.object(store_trial, "READ_AT", selected + timedelta(seconds=read_delay)), \
                     patch.object(store_trial, "EVALUATE_AT", selected + timedelta(seconds=evaluation_delay)):
                    with self.assertRaisesRegex(ValueError, "store evaluation follows payment selection"):
                        sample.capture(root / "late", pending=True)
                    self.assertFalse((root / "late").exists())

            # A readback available at the selection instant can support the later capture.
            pending, later = root / "pending", root / "arrival"
            with patch.object(store_trial, "READ_AT", selected):
                sample.capture(pending, pending=True)
            trial(root, "arrive", pending, EXAMPLE / "fixtures/capture-a.json", later)
            final = read_stage(later, "received", retained=pending)["histories"]["received"][-1]
            self.assertTrue(final["equal_payment_inputs_and_decisions"])
            self.assertEqual(final["recipient_inbox"]["decision"]["submitted_minor_with_buyer_permission"], 3000)

            # Keep the same evaluation time and move only the buyer's receipt of the readback.
            readback = pending / "receiver/buyer/readback.json"
            view = json.loads(readback.read_bytes())
            view["received_at"] = sample.b.core.iso(selected + timedelta(microseconds=1))
            readback.write_bytes(sample.encoded(view))
            late = read_stage(later, "received", retained=pending)
            self.assertFalse(late["recorded_pending"]["matches_reassessment"])
            saved = late["recorded_pending"]["at_cutoff"]["recipient_inbox"]["decision"]
            self.assertEqual(saved["merchant_order"], "accepted")
            for method in ("supplemented_ledger", "recipient_inbox"):
                decision = late["histories"]["received"][-1][method]["decision"]
                self.assertEqual(decision["merchant_order"], "unconfirmed")
                self.assertIsNone(decision["submitted_minor_with_buyer_permission"])
                self.assertEqual(decision["capture_report"]["amount_minor"], 3000)

    def test_cli_reports_an_unavailable_signature_verifier(self):
        error = sample.jcs.TrialError("VERIFIER_UNAVAILABLE", "verification could not run")
        with patch.object(sys, "argv", ["trial.py", "replay", "buyer", "records"]), \
             patch.object(sample, "replay", side_effect=error), \
             patch.object(sys, "stderr", new_callable=StringIO) as diagnostic, \
             self.assertRaises(SystemExit) as exit_status:
            sample.main()
        self.assertEqual(exit_status.exception.code, 2)
        self.assertEqual(diagnostic.getvalue(), f"Partial capture replay: {error}\n")

    def test_invalid_store_inputs_and_unsupported_numbers_have_cli_diagnostics(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package = root / "run"
            trial(root, "capture", package)
            receiver, records = package / "receiver", package / "records"
            selection = receiver / "payment-selection.json"
            scope = json.loads(selection.read_bytes())

            def refused(method, message):
                result = trial(root, "replay", receiver, records, "--method", method, check=False)
                self.assertEqual((result.returncode, result.stdout), (2, b""))
                self.assertIn(message, result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)

            for filename, bad in (("selection.json", b"{}"), ("selection.json", b"[]"),
                                  ("selected_request.json", b"{}")):
                with self.subTest(filename=filename, data=bad):
                    path = receiver / "buyer" / filename
                    prior = path.read_bytes()
                    path.write_bytes(bad)
                    if filename == "selection.json":
                        selection.write_bytes(sample.encoded({**scope, "store_selection_sha256": sample.sha(bad)}))
                    refused("compare", b"selection.json:")
                    path.write_bytes(prior)
                    selection.write_bytes(sample.encoded(scope))

            permission = receiver / "buyer-permission.json"
            original = permission.read_bytes()
            extra = json.dumps({**json.loads(original), "ratio": 0.5}).encode()
            permission.write_bytes(extra)
            refused("ledger", b"different buyer permission original")
            selection.write_bytes(sample.encoded({**scope, "buyer_permission_sha256": sample.sha(extra)}))
            refused("ledger", b"buyer-permission.json: UNSUPPORTED_JSON_NUMBER")
            limit = sample.encoded({**json.loads(original), "limit": 1000})
            permission.write_bytes(limit)
            selection.write_bytes(sample.encoded({**scope, "buyer_permission_sha256": sample.sha(limit)}))
            output = json.loads(trial(root, "replay", receiver, records, "--method", "ledger").stdout)
            decision = output["histories"]["matching"][-1]["supplemented_ledger"]["decision"]
            self.assertEqual(decision["buyer_partial_permission"], "not_established")
            self.assertIsNone(decision["submitted_minor_with_buyer_permission"])
            bridge = json.dumps({**json.loads(controls()["bridge"]), "rate": 1.5}).encode()
            with self.assertRaisesRegex(ValueError, "merchant-link.json: UNSUPPORTED_JSON_NUMBER"):
                decide({**controls(), "bridge": bridge})


class OfflineReplay(unittest.TestCase):
    def test_capture_pending_cli_requests_a_new_order_up_to_authorisation(self):
        with patch.object(sys, "argv", ["trial.py", "capture", "--pending", "order A"]), \
             patch.object(sample, "capture", autospec=True) as capture:
            sample.main()
        capture.assert_called_once_with(Path("order A"), pending=True)

    def test_replay_identifies_the_loaded_payment_readers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pending = root / "pending"
            trial(root, "prepare", pending)
            sources = {name: (EXAMPLE / name).read_bytes() for name in ("payment.py", "trial.py")}
            expected = {name: sample.sha(raw) for name, raw in sources.items()}
            self.assertEqual(read_stage(pending, "pending", "ledger")["payment_reader_sha256"], expected)
            for name, raw in sources.items():
                (root / name).write_bytes(raw)
            with patch.object(sample, "HERE", root):
                self.assertEqual(sample.payment_reader_sources(), expected)
                for name, raw in sources.items():
                    with self.subTest(name=name):
                        (root / name).write_bytes(raw + b"\n# Edited after import.\n")
                        with self.assertRaisesRegex(ValueError, name + ": cannot match the running payment reader"):
                            sample.replay(pending / "receiver", pending / "records", "ledger", "pending")
                        (root / name).write_bytes(raw)

    def test_saved_authorisation_amount_distinguishes_invalid_values_from_disagreement(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            trial(root, "prepare", root / "pending")
            receiver, records = root / "pending/receiver", root / "pending/records"
            path = receiver / "pending-assessment.json"
            saved = json.loads(path.read_bytes())
            report = saved["assessment"]["histories"]["pending"][1]["recipient_inbox"]["decision"]["authorisation_report"]
            for value in (None, True, "5000"):
                with self.subTest(value=value):
                    report["amount_minor"] = value
                    path.write_bytes(sample.encoded(saved))
                    result = trial(root, "replay", receiver, records, "--history", "pending", check=False)
                    self.assertEqual((result.returncode, result.stdout), (2, b""))
                    self.assertIn(b"authorisation_report.amount_minor must be an integer", result.stderr)
            report["amount_minor"] = 4999
            path.write_bytes(sample.encoded(saved))
            result = read_stage(root / "pending", "pending")
            self.assertFalse(result["recorded_pending"]["matches_reassessment"])
            prior = result["recorded_pending"]["at_cutoff"]["recipient_inbox"]["decision"]
            current = result["histories"]["pending"][-1]["recipient_inbox"]["decision"]
            self.assertEqual((prior["authorisation_report"]["amount_minor"],
                              current["authorisation_report"]["amount_minor"]), (4999, 5000))

    def test_pending_handoff_before_delivery_and_two_continuations(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pending = root / "operator run"
            trial(root, "prepare", pending)

            def transferred(source, label):
                copy = root / label
                for folder in ("receiver", "records"):
                    shutil.copytree(source / folder, copy / folder)
                return copy

            early = transferred(pending, "early handoff")
            files = early / "records/ordinary"
            self.assertEqual({p.name for p in files.iterdir()}, {"merchant-link.json", "authorisation.json"})
            saved = (early / "receiver/pending-assessment.json").read_bytes()
            native_prefix = json.loads((early / "records/inbox-pending/runs.json").read_bytes())["runs"]
            self.assertEqual(len(native_prefix), 2)
            self.assertEqual(native_prefix, json.loads(saved)["runs"])
            first = read_stage(early, "pending")
            old = first["histories"]["pending"]
            self.assertTrue(first["recorded_pending"]["matches_reassessment"])
            self.assertEqual(first["recorded_pending"]["at_cutoff"], old[-1])
            d = old[-1]["recipient_inbox"]["decision"]
            self.assertEqual((d["merchant_order"], d["order_authorisation_confirmed"], d["authorisation_report"]["amount_minor"]),
                             ("accepted", True, 5000))
            self.assertEqual((d["order_capture"], d["capture_report"], d["submitted_minor_with_buyer_permission"]),
                             ("awaiting_capture", None, None))
            (early / "records/ordinary").rename(root / "early ledger")
            self.assertTrue(read_stage(early, "pending", "inbox")["recorded_pending"]["matches_reassessment"])
            (root / "early ledger").rename(files)
            (early / "records/inbox-pending").rename(root / "early export")
            self.assertTrue(read_stage(early, "pending", "ledger")["recorded_pending"]["matches_reassessment"])
            (root / "early export").rename(early / "records/inbox-pending")

            for notice, status, amount in (("capture-a", "processor_reported_partial_submission", 3000),
                                           ("capture-other", "different_authorisation", None)):
                run = root / notice
                # Each notice goes to a new copy of the same operator history.
                trial(root, "arrive", pending, EXAMPLE / "fixtures" / (notice + ".json"), run)
                late = transferred(run, notice + " handoff")
                actual = read_stage(late, "received", retained=early)
                stages = actual["histories"]["received"]
                self.assertEqual(stages[:2], old)
                self.assertEqual(actual["recorded_pending"], first["recorded_pending"])
                self.assertEqual((late / "receiver/pending-assessment.json").read_bytes(), saved)
                chain = json.loads((late / "records/inbox-received/runs.json").read_bytes())["runs"]
                self.assertEqual(chain[1:], native_prefix)
                self.assertTrue(stages[-1]["equal_payment_inputs_and_decisions"])
                d = stages[-1]["recipient_inbox"]["decision"]
                self.assertEqual((d["order_capture"], d["submitted_minor_with_buyer_permission"], d["capture_report"]["amount_minor"]),
                                 (status, amount, 3000))
            self.assertEqual(read_stage(early, "pending"), first)

            # The saved judgment and today's available evidence answer different questions.
            (late / "receiver/buyer-permission.json").unlink()
            self.assertEqual(read_stage(late, "received", retained=early), actual)
            reassessed = read_stage(late, "received")
            self.assertFalse(reassessed["recorded_pending"]["matches_reassessment"])
            was = reassessed["recorded_pending"]["at_cutoff"]["recipient_inbox"]["decision"]
            now = reassessed["histories"]["received"][1]["recipient_inbox"]["decision"]
            self.assertEqual((was["buyer_partial_permission"], now["buyer_partial_permission"]), ("allowed", "not_established"))

            # A two-revision export is complete only for the independently selected pending stage.
            shutil.rmtree(late / "records/inbox-received")
            shutil.copytree(early / "records/inbox-pending", late / "records/inbox-received")
            bad = trial(root, "replay", late / "receiver", late / "records", "--history", "received", check=False)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn(b"expected exactly three revisions", bad.stderr)

    def test_a_new_history_of_the_same_originals_cannot_replace_the_retained_revisions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pending, later = root / "pending", root / "arrival"
            trial(root, "prepare", pending)
            trial(root, "arrive", pending, EXAMPLE / "fixtures/capture-a.json", later)
            receiver, records = pending / "receiver", later / "records"
            expected = read_stage(later, "received", retained=pending)
            (records / "inbox-received").rename(root / "original export")
            with closing(sample.Inbox(root / "fresh.sqlite3", sample.Engine(sample.ROOT), create=True)) as box:
                head, _ = sample.collect(box, (receiver / "payment-selection.json").read_bytes(),
                                         records / "ordinary", sample.sources("received"))
                box.export(head, records / "inbox-received")
            rebuilt = sample.assess(later / "receiver", records, "compare", ("received",))
            self.assertEqual(rebuilt["histories"], expected["histories"])
            rejected = trial(root, "replay", receiver, records, "--history", "received",
                             "--received-intake", later / "receiver/received-intake.json", check=False)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn(b"receiver's retained Inbox history differs", rejected.stderr)

    def test_received_journal_is_a_separate_buyer_input_for_both_methods(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pending, later = root / "pending", root / "arrival"
            trial(root, "prepare", pending)
            trial(root, "arrive", pending, EXAMPLE / "fixtures/capture-a.json", later)
            receiver, records = pending / "receiver", later / "records"
            journal = root / "buyer journal.json"
            (later / "receiver/received-intake.json").rename(journal)
            shutil.rmtree(later / "receiver")
            with self.assertRaisesRegex(ValueError, "requires --history received"):
                sample.replay(receiver, pending / "records", history="pending", received_intake=journal)
            with self.assertRaisesRegex(ValueError, "supply the buyer's later journal"):
                sample.replay(receiver, records, history="received")
            with self.assertRaisesRegex(ValueError, "outside the delivered records"):
                sample.replay(receiver, records, history="received", received_intake=records / "ordinary/capture.json")
            for method in ("ledger", "inbox"):
                result = sample.replay(receiver, records, method, "received", received_intake=journal)
                self.assertTrue(result["recorded_pending"]["matches_reassessment"])
            rows = json.loads(journal.read_bytes())
            rows[-1]["unknown_condition"] = True
            journal.write_text(json.dumps(rows))
            for method in ("ledger", "inbox"):
                with self.assertRaisesRegex(ValueError, "unexpected receiver intake fields"):
                    sample.replay(receiver, records, method, "received", received_intake=journal)

    def test_store_reports_no_record_or_buyer_loses_the_readback(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pending = root / "pending"
            trial(root, "prepare", pending)
            readback = pending / "receiver/buyer/readback.json"
            view = json.loads(readback.read_bytes())
            for status in ("not_recorded", "missing"):
                if status == "not_recorded":
                    readback.write_text(json.dumps({**view, "view": {"status": "no_record_at_read"}}))
                else:
                    readback.unlink()
                later = root / status
                trial(root, "arrive", pending, EXAMPLE / "fixtures/capture-a.json", later)
                for history, result in (("pending", read_stage(pending, "pending")),
                                        ("received", read_stage(later, "received", retained=pending))):
                    with self.subTest(status=status, history=history):
                        self.assertEqual(result["readback_status"], status)
                        self.assertEqual(result["signed_store_assessment"]["order"]["readback_status"], status)
                        self.assertEqual(result["readback_sha256"] is None, status == "missing")
                        recorded = result["recorded_pending"]
                        self.assertFalse(recorded["matches_reassessment"])
                        self.assertEqual(recorded["at_cutoff"]["recipient_inbox"]["decision"]["merchant_order"], "accepted")
                        stage = result["histories"][history][-1]
                        self.assertTrue(stage["equal_payment_inputs_and_decisions"])
                        for method in ("store_and_processor", "supplemented_ledger", "recipient_inbox"):
                            d = stage[method]["decision"]
                            self.assertEqual(d["merchant_order"], "unconfirmed")
                            self.assertIsNone(d["submitted_minor_with_buyer_permission"])
                            self.assertEqual(d["authorisation_report"]["amount_minor"], 5000)
                            if history == "received":
                                self.assertEqual(d["capture_report"]["amount_minor"], 3000)

    def test_failed_installation_releases_only_the_reserved_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "arrival"
            with patch.object(Path, "rename", side_effect=OSError("cannot install")):
                with self.assertRaisesRegex(OSError, "cannot install"):
                    with sample.new_output(out):
                        pass
            self.assertFalse(out.exists())
            out.mkdir()
            with self.assertRaisesRegex(ValueError, "already exists"):
                with sample.new_output(out):
                    pass
            self.assertTrue(out.is_dir())

    def test_rejected_arrival_preserves_pending_and_allows_retry(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pending, later = root / "pending", root / "arrival"
            trial(root, "prepare", pending)
            before = read_stage(pending, "pending")
            notice = json.loads(fixture("capture-a"))
            notice["notificationItems"][0]["NotificationRequestItem"]["additionalData"]["hmacSignature"] = ""
            incomplete = root / "incomplete.json"
            incomplete.write_text(json.dumps(notice))
            attempt = trial(root, "arrive", pending, incomplete, later, check=False)
            self.assertNotEqual(attempt.returncode, 0)
            self.assertIn(b"invalid CAPTURE test notification", attempt.stderr)
            self.assertFalse(later.exists())
            self.assertEqual(read_stage(pending, "pending"), before)
            trial(root, "arrive", pending, EXAMPLE / "fixtures/capture-a.json", later)
            after = read_stage(later, "received")
            self.assertEqual(after["recorded_pending"], before["recorded_pending"])
            decision = after["histories"]["received"][-1]["recipient_inbox"]["decision"]
            self.assertEqual(decision["submitted_minor_with_buyer_permission"], 3000)

    def test_arrival_and_replay_validate_the_saved_payment_selection_before_use(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pending, later = root / "pending", root / "new" / "arrival"
            notice = EXAMPLE / "fixtures/capture-a.json"
            trial(root, "prepare", pending)
            receiver, records = pending / "receiver", pending / "records"
            selection = receiver / "payment-selection.json"
            intake = receiver / "pending-intake.json"
            selected, received = selection.read_bytes(), intake.read_bytes()
            scope = json.loads(selected)
            missing_source = {k: v for k, v in scope.items() if k != "merchant_journal"}
            changed_rows = json.loads(received)
            changed_rows[0]["raw_sha256"] = "0" * 64

            def fingerprints():
                return {p: hashlib.sha256(p.read_bytes()).digest() for p in pending.rglob("*") if p.is_file()}

            invalid = b"payment-selection.json: unsupported local purchase or trust selection"
            cases = ((selection, b"{", b"payment-selection.json: INVALID_JSON"),
                     (selection, b"[]", invalid), (selection, b"{}", invalid),
                     (selection, sample.encoded(missing_source), invalid),
                     (selection, sample.encoded({**scope, "buyer_permission_sha256": None}), invalid),
                     (selection, selected + b"\n", b"payment-selection.json differs from the pending checkpoint"),
                     (intake, sample.encoded(changed_rows), b"receiver intake differs from the pending checkpoint"))
            original = fingerprints()
            for path, raw, reason in cases:
                with self.subTest(file=path.name, raw=raw):
                    path.write_bytes(raw)
                    supplied = fingerprints()
                    for command in (("arrive", pending, notice, later),
                                    ("replay", receiver, records, "--history", "pending")):
                        attempt = trial(root, *command, check=False)
                        self.assertEqual((attempt.returncode, attempt.stdout), (2, b""))
                        self.assertIn(reason, attempt.stderr)
                        self.assertNotIn(b"Traceback", attempt.stderr)
                    self.assertFalse(later.parent.exists())
                    self.assertEqual(fingerprints(), supplied)
                    path.write_bytes(selected if path == selection else received)
            trial(root, "arrive", pending, notice, later)
            self.assertEqual((later / "receiver/payment-selection.json").read_bytes(), selected)
            self.assertEqual(fingerprints(), original)
            result = read_stage(later, "received", retained=pending)
            self.assertTrue(result["recorded_pending"]["matches_reassessment"])
            self.assertEqual(result["histories"]["received"][-1]["recipient_inbox"]["decision"]
                             ["submitted_minor_with_buyer_permission"], 3000)

    def test_arrival_cannot_write_inside_the_pending_run_under_an_alias(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pending, alias = root / "pending", root / "PENDING"
            notice = EXAMPLE / "fixtures/capture-a.json"
            trial(root, "prepare", pending)
            before = read_stage(pending, "pending")
            original = set(pending.rglob("*"))
            folders = [pending]
            if alias.is_dir() and alias.samefile(pending):
                folders.append(alias)
            for folder in folders:
                for suffix in (".", "later", "records/inbox-pending/new/later"):
                    with self.subTest(path=folder / suffix):
                        with self.assertRaisesRegex(ValueError, "outside the pending run"):
                            sample.arrive(pending, notice, folder / suffix)
                        self.assertEqual(set(pending.rglob("*")), original)
            self.assertEqual(read_stage(pending, "pending"), before)
            # On a case-sensitive disk the other spelling is a legitimate sibling.
            later = (root / "separate" if alias.exists() else alias) / "arrival"
            trial(root, "arrive", pending, notice, later)
            self.assertEqual(read_stage(later, "received", retained=pending)["recorded_pending"],
                             before["recorded_pending"])
            retry = trial(root, "arrive", later, notice, root / "retry", check=False)
            self.assertIn(b"original pending run", retry.stderr)
            self.assertFalse((root / "retry").exists())

    def test_invalid_saved_judgment_and_overlapping_inputs_are_rejected_before_use(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pending = root / "pending"
            receiver, records = pending / "receiver", pending / "records"
            trial(root, "prepare", pending)
            with self.assertRaisesRegex(ValueError, "OVERLAPPING_ORDER_INPUT_DIRECTORIES"):
                sample.replay(pending, records, history="pending")
            saved = receiver / "pending-assessment.json"
            valid = json.loads(saved.read_bytes())
            missing_stage = json.loads(saved.read_bytes())
            del missing_stage["assessment"]["histories"]["pending"][1]["recipient_inbox"]
            missing_amount = json.loads(saved.read_bytes())
            last = missing_amount["assessment"]["histories"]["pending"][1]["recipient_inbox"]
            del last["decision"]["submitted_minor_with_buyer_permission"]
            empty_decision = json.loads(saved.read_bytes())
            empty_decision["assessment"]["histories"]["pending"][0]["store_and_processor"]["decision"] = {}
            missing_refs = json.loads(saved.read_bytes())
            missing_refs["assessment"]["histories"]["pending"][1]["supplemented_ledger"]["original_sha256"] = {}
            for bad in ([], {}, {**valid, "version": True}, {**valid, "runs": [None, None]},
                        {**valid, "assessment": None}, missing_stage, missing_amount, empty_decision, missing_refs):
                saved.write_text(json.dumps(bad))
                with self.assertRaisesRegex(ValueError, "invalid pending checkpoint"):
                    sample.replay(receiver, records, history="pending")
                with self.assertRaisesRegex(ValueError, "invalid pending checkpoint"):
                    sample.arrive(pending, EXAMPLE / "fixtures/capture-a.json", root / "later")
                self.assertFalse((root / "later").exists())
            saved.write_bytes(b"{")
            invalid = trial(root, "replay", receiver, records, "--history", "pending", check=False)
            self.assertEqual(invalid.returncode, 2)
            self.assertIn(b"invalid pending checkpoint", invalid.stderr)
            self.assertNotIn(b"Traceback", invalid.stderr)

    def test_missing_signature_or_signed_observer_report_cannot_confirm_merchant_acceptance(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pending, later = root / "pending", root / "arrival"
            trial(root, "prepare", pending)
            trial(root, "arrive", pending, EXAMPLE / "fixtures/capture-a.json", later)
            issuer = json.loads(subprocess.check_output(
                [sys.executable, "-IB", str(STORE / "run_issuer_trial.py"), "replay",
                 later / "receiver/buyer", later / "records/store"], cwd=root))
            self.assertEqual(issuer["observer"]["conclusion"], "observer_reported_readback")
            self.assertEqual(issuer["merchant_without_grant"]["conclusion"], "withheld")
            (later / "records/store/merchant.jws").unlink()
            result = read_stage(later, "received")
            stage = result["histories"]["received"][-1]
            ledger = stage["supplemented_ledger"]["decision"]
            inbox = stage["recipient_inbox"]["decision"]
            self.assertEqual(ledger["capture_report"], inbox["capture_report"])
            self.assertEqual((ledger["merchant_order"], ledger["submitted_minor_with_buyer_permission"]), ("accepted", 3000))
            self.assertEqual((inbox["merchant_order"], inbox["submitted_minor_with_buyer_permission"]), ("unconfirmed", None))
            self.assertFalse(stage["equal_payment_inputs_and_decisions"])
            self.assertFalse(result["recorded_pending"]["matches_reassessment"])
            store = later / "records/store"
            for ext in ("json", "jws"):
                shutil.copyfile(store / ("observer." + ext), store / ("merchant." + ext))
            observed = read_stage(later, "received", retained=pending)
            self.assertEqual(observed["signed_store_assessment"]["conclusion"], "observer_reported_readback")
            self.assertEqual(observed["histories"]["received"][-1], stage)


class StoreCaptureReplay(unittest.TestCase):
    def test_both_standalone_replays_and_all_cutoffs(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            cli = [sys.executable, "-IB", str(EXAMPLE / "trial.py")]
            subprocess.run([*cli, "capture", "run"], cwd=base, check=True)
            (base / "run/receiver").rename(base / "buyer copy")
            (base / "run/records").rename(base / "saved originals")
            (base / "run").rmdir()
            records = base / "saved originals"

            def replay(method):
                return json.loads(subprocess.check_output(
                    [*cli, "replay", "buyer copy", "saved originals", "--method", method], cwd=base))

            compared = replay("compare")
            self.assertEqual(compared["signed_store_assessment"]["conclusion"], "merchant_reported_acceptance")
            for history in ("matching", "other"):
                (records / ("inbox-" + history)).rename(base / ("inbox-" + history))
            (records / "store").rename(base / "store")
            buyer = base / "buyer copy/buyer"
            buyer.rename(base / "signed order inputs")
            buyer.mkdir()
            shutil.copyfile(base / "signed order inputs/readback.json", buyer / "readback.json")
            ledger = replay("ledger")
            (buyer / "readback.json").unlink()
            buyer.rmdir()
            (base / "signed order inputs").rename(buyer)
            (records / "ordinary").rename(base / "ordinary")
            (base / "store").rename(records / "store")
            for history in ("matching", "other"):
                (base / ("inbox-" + history)).rename(records / ("inbox-" + history))
            inbox = replay("inbox")
            for history, expected, amount in (("matching", "processor_reported_partial_submission", 3000),
                                              ("other", "different_authorisation", None)):
                stages = compared["histories"][history]
                self.assertEqual([s["recipient_inbox"]["decision"]["order_authorisation_confirmed"] for s in stages],
                                 [False, True, True])
                self.assertEqual([s["recipient_inbox"]["decision"]["order_capture"] for s in stages],
                                 ["awaiting_capture", "awaiting_capture", expected])
                self.assertEqual([s["recipient_inbox"]["decision"]["submitted_minor_with_buyer_permission"] for s in stages],
                                 [None, None, amount])
                for i, stage in enumerate(stages):
                    stand = ledger["histories"][history][i]
                    self.assertEqual(stage["store_and_processor"], stand["store_and_processor"])
                    self.assertNotIn("bridge", stand["store_and_processor"]["original_sha256"])
                    self.assertEqual(stage["supplemented_ledger"], stand["supplemented_ledger"])
                    self.assertEqual(stage["recipient_inbox"], inbox["histories"][history][i]["recipient_inbox"])
                    self.assertTrue(stage["equal_payment_inputs_and_decisions"])
                    d = stage["recipient_inbox"]["decision"]
                    self.assertEqual((d["merchant_order"], d["settlement"], d["remaining_amount_disposition"]),
                                     ("accepted", "unconfirmed", "unconfirmed"))
                self.assertIsNone(stages[1]["recipient_inbox"]["decision"]["capture_report"])
                self.assertEqual(stages[-1]["store_and_processor"]["decision"]["order_capture"], "order_link_unavailable")
            self.assertEqual(compared["histories"]["matching"][:2], compared["histories"]["other"][:2])
            (base / "buyer copy/buyer-permission.json").rename(base / "stored-permission")
            without = replay("inbox")
            self.assertFalse(without["buyer_permission_original"]["available"])
            unapproved = without["histories"]["matching"][-1]["recipient_inbox"]["decision"]
            self.assertEqual(unapproved["order_capture"], "processor_reported_partial_submission")
            self.assertIsNone(unapproved["submitted_minor_with_buyer_permission"])
            # An unchanged export presented with an unrelated acquisition record cannot replace the buyer's record.
            receipt = base / "buyer copy/matching-intake.json"
            changed = json.loads(receipt.read_bytes())
            changed[1]["source"] = "unselected/endpoint"
            receipt.write_text(json.dumps(changed))
            outcome = subprocess.run([*cli, "replay", "buyer copy", "saved originals", "--method", "inbox"],
                                     cwd=base, capture_output=True)
            self.assertNotEqual(outcome.returncode, 0)
            self.assertIn(b"receiver source or arrival differs", outcome.stderr)
            selection = base / "buyer copy/payment-selection.json"
            selection.write_text(json.dumps({**json.loads(selection.read_bytes()), "max_partial_minor": 1000}))
            with self.assertRaisesRegex(ValueError, "unsupported local purchase or trust selection"):
                sample.replay(base / "buyer copy", records, method="ledger")


if __name__ == "__main__":
    unittest.main()

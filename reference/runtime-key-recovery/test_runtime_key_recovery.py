"""Checks at the public receiver API and the separate read-only entry point."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext, redirect_stdout
import errno
from functools import partial
import hashlib
import io
import multiprocessing
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
from threading import Barrier
import unittest
from unittest.mock import patch

import receiver
import recovery
import read_journal as journal_cli
from receiver import Receiver
from recovery import ACTION_PROOF, Trust, checkpoint, decode, encode, possession, read_journal, sha, timestamp
from run_example import Example, HISTORICAL, RESUMED, operation, run
from contract import VerificationUnavailable, b64, safe_read, unb64
from admission import make_permit, make_policy
from demo_contract import encode as encode_operation


def reopened_submit(root, now, channel):
    """Start a separate receiver process. Only public inputs cross its caller pipe."""
    try:
        selected = Trust(safe_read(root / "selection.json"))
        anchor = decode(safe_read(root / "store-anchor.json"))
        r = Receiver(root / "receiver", selected, anchor, clock=lambda: now)
        channel.send(r.challenge("operation"))
        channel.send(r.submit(*channel.recv()))
    finally:
        channel.close()


class ExampleSourceLinks(unittest.TestCase):
    def test_readme_points_to_each_signing_method(self):
        root = Path(__file__).resolve().parent
        example = root / "README.md"
        vectors = root / "fixtures/recovery-comparison/README.md"
        for doc, method in ((example, make_policy), (example, recovery.approval_claims), (example, Example.enrollment_input),
                            (example, Example.action_permit), (example, Example.submit_input),
                            (example, Receiver.export), (example, encode_operation), (vectors, encode_operation)):
            with self.subTest(document=doc, method=method.__name__):
                source = Path(method.__code__.co_filename).resolve()
                target = Path(os.path.relpath(source, doc.parent)).as_posix()
                link = f"]({target}#L{method.__code__.co_firstlineno})"
                if method not in (Receiver.export, encode_operation):
                    link = f"[`{method.__name__}()`" + link
                self.assertTrue(link in doc.read_text(encoding="utf-8"), f"expected README link {link}")


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.e = Example(self.root, self.root / "fixture-keys")
        self.e.publish_status("replacement", "active", 1)

    def revoke(self):
        msg = self.e.publish_status("runtime", "revoked", 1)
        self.assertEqual(self.e.receiver.notify(msg)["outcome"], "key_revoked")
        return msg

    def approved(self):
        grant = self.e.grant(self.revoke())
        self.assertEqual(self.e.enroll(grant)["outcome"], "replacement_registered")
        return grant

    def test_invalid_receiver_policy_leaves_the_store_name_available(self):
        selection = self.e.trust.data
        policy = selection["policy"]
        for invalid in (None, {}, {**policy, "extra": True}, {**policy, "policy_version": "2"},
                        {**policy, "allowed_actions": []}, {**policy, "require_new_permit": 1},
                        {**policy, "allowed_output_names": ["second.txt", "first.txt"]},
                        {**policy, "allowed_output_names": ["first.txt", "first.txt"]},
                        {**policy, "allowed_output_names": ["../first.txt"]},
                        {**policy, "allowed_output_names": [{}]}):
            with self.subTest(policy=invalid), tempfile.TemporaryDirectory() as tmp:
                trust = Trust(encode({**selection, "policy": invalid}))
                with self.assertRaisesRegex(ValueError, "receiver policy"):
                    Receiver.create(Path(tmp) / "receiver", trust, clock=self.e.clock)
                self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_empty_output_allowlist_denies_the_operation(self):
        selection = self.e.trust.data
        selection["policy"]["allowed_output_names"] = []
        destination = self.root / "new-store"
        self.e.trust = Trust(encode(selection))
        self.e.receiver = Receiver.create(destination, self.e.trust, clock=self.e.clock)
        self.e.publish_status("runtime", "active", 1)
        self.assertEqual(self.e.submit("runtime")["outcome"], "action_not_allowed")
        self.assertEqual(list((destination / "sandbox").iterdir()), [])

    def test_old_policy_error_preserves_refusal_and_revocation_but_blocks_new_work(self):
        e = self.e
        selection = e.trust.data
        selection["policy"]["allowed_output_names"].reverse()
        e.trust = Trust(encode(selection))
        # Reproduce the earlier writer with only the live policy check disabled.
        with patch.object(receiver, "check_receiver_policy"):
            e.receiver = Receiver.create(self.root / "old-store", e.trust, clock=e.clock)
            e.publish_status("runtime", "active", 1)
            ticket = e.receiver.challenge("operation")
            permit = e.action_permit(ticket, "runtime", e.operation)
            request = e.submit_input(ticket, "runtime", e.operation, permit)
            self.assertEqual(e.receiver.submit(*request)["outcome"], "action_permit_invalid")
            revocation = e.notice("runtime", "revoked", 2)
            enrollment = e.enrollment_input(e.receiver.challenge("recovery"), e.grant(revocation))
            original, earlier = e.export("old-refusal")

        self.assertTrue(read_journal(original, e.trust, earlier)["verified"])
        e.restart()
        self.assertEqual(e.receiver.notify(revocation)["outcome"], "key_revoked")
        _, before = e.export("revoked")
        for call, args in ((e.receiver.challenge, ("operation",)), (e.receiver.challenge, ("recovery",)),
                           (e.receiver.submit, request), (e.receiver.recover, enrollment)):
            with self.subTest(method=call.__name__), self.assertRaisesRegex(ValueError, "receiver policy"):
                call(*args)
        path, after = e.export("after")
        self.assertEqual(after, before)
        report = read_journal(path, e.trust, after, earlier=earlier)
        self.assertEqual(report["generations"][0]["revocation_sha256"], sha(revocation.encode()))
        self.assertEqual(report["operations"], {})
        self.assertEqual(list((e.receiver.root / "sandbox").iterdir()), [])

    def test_repeated_approval_and_permit_have_one_verdict_across_restart(self):
        e = self.e
        grant = e.grant(self.revoke())
        # This earlier refusal has an independent explanation. The same
        # signed grant names the replacement, not this other nominee.
        self.assertEqual(e.enroll(grant, "untrusted")["outcome"], "recovery_approval_invalid")
        self.assertEqual(e.enroll(grant, signer="runtime")["outcome"], "replacement_possession_invalid")
        e.restart()
        self.assertEqual(e.enroll(grant)["outcome"], "replacement_registered")
        permit = e.action_permit(e.receiver.challenge("operation"), "replacement", e.operation)
        self.assertEqual(e.submit("replacement", permit=permit)["outcome"], "effect_observed")
        e.restart()
        self.assertEqual(e.submit("replacement", permit=permit)["outcome"], "operation_already_accepted")
        path, pin = e.export("repeated")
        events = list(map(decode, path.read_bytes().splitlines()))
        self.assertTrue(read_journal(path, e.trust, pin)["verified"])
        with patch("contract.OPENSSL", None), self.assertRaises(VerificationUnavailable):
            read_journal(path, e.trust, pin)
        # Change only the decision. Test both orders of the contradictory
        # signature results, keeping every earlier ticket and binding intact.
        for field, original, index, refusal in (("grant", grant, 1, "recovery_approval_invalid"),
                                                ("permit", permit, 1, "action_permit_invalid")):
            pair = [event for event in events if event["input"].get(field) == original]
            self.assertEqual(len(pair), 3 if field == "grant" else 2)
            row = pair[index]
            with self.subTest(field=field), patch.dict(row, result={"outcome": refusal}):
                raw = b"".join(encode(event) + b"\n" for event in events)
                path.write_bytes(raw)
                with patch("recovery.signed", side_effect=AssertionError("unexpected verification")):
                    with self.assertRaisesRegex(ValueError, "inconsistent signature result"):
                        read_journal(path, e.trust, checkpoint(e.trust, len(events), sha(raw)))

    def test_registration_requires_confirmed_revocation_and_distinct_key(self):
        rev = self.e.notice("runtime", "revoked", 1)
        for state in ("active", "suspended"):
            self.e.receiver.notify(self.e.notice("runtime", state, 1 if state == "active" else 2))
            self.assertEqual(self.e.enroll(self.e.grant(rev))["outcome"], "confirmed_revocation_required")
        rev = self.e.notice("runtime", "revoked", 3)
        self.e.receiver.notify(rev)
        for nominee in ("runtime", "recovery", "authority", "permit"):
            with self.subTest(role=nominee):
                self.assertEqual(self.e.enroll(self.e.grant(rev, nominee), nominee)["outcome"],
                                 "replacement_key_ineligible")
        self.assertEqual(self.e.enroll(self.e.grant(rev))["outcome"], "replacement_registered")

    def test_temporary_suspension_resumes_with_a_newer_status(self):
        self.e.publish_status("runtime", "suspended", 1)
        self.assertEqual(self.e.submit("runtime")["outcome"], "key_suspended")
        self.e.restart()
        self.e.publish_status("runtime", "active", 2)
        self.assertEqual(self.e.submit("runtime")["outcome"], "effect_observed")

    def test_receiver_waits_for_its_clock_to_catch_up(self):
        _, last = self.e.export("before-clock-change")
        self.e.clock.value -= 1
        with self.assertRaisesRegex(ValueError, "clock moved backwards"):
            self.e.receiver.challenge("operation")
        with self.assertRaisesRegex(ValueError, "clock moved backwards"):
            self.e.restart()
        self.assertEqual(self.e.export("while-clock-is-behind")[1], last)

        self.e.clock.value += 1
        self.e.restart()
        ticket = self.e.receiver.challenge("operation")
        self.assertEqual(ticket["issued_at"], self.e.clock())
        path, pin = self.e.export("after-clock-catches-up")
        self.assertEqual(read_journal(path, self.e.trust, pin, earlier=last)["events"], last["events"] + 2)

    def test_concurrent_creation_publishes_one_complete_store(self):
        root = self.root / "new-store"
        ready = Barrier(2)

        def clock():
            ready.wait(timeout=10)
            return self.e.clock()

        def create():
            try:
                return Receiver.create(root, self.e.trust, clock=clock)
            except FileExistsError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(create) for _ in range(2)]
        results = [future.result() for future in futures]
        self.assertEqual(results.count(None), 1)
        winner = next(result for result in results if result is not None)
        journal = self.root / "opening.jsonl"
        pin = winner.export(journal)
        self.assertEqual(read_journal(journal, self.e.trust, pin)["events"], 1)
        existing = self.root / "existing-empty-directory"
        existing.mkdir()
        original_inode = existing.stat().st_ino
        with self.assertRaises(FileExistsError):
            Receiver.create(existing, self.e.trust, clock=self.e.clock)
        self.assertEqual(existing.stat().st_ino, original_inode)
        self.assertEqual(list(existing.iterdir()), [])

    def test_create_under_parent_with_only_write_and_search_permission(self):
        probe = self.root / "rename-probe"
        probe.mkdir()
        if not receiver.try_rename_exclusive(probe, self.root / "renamed-probe"):
            self.skipTest("filesystem lacks exclusive directory rename")
        parent = self.root / "write-and-search"
        parent.mkdir(mode=0o300)
        self.addCleanup(parent.chmod, 0o700)
        if os.access(parent, os.R_OK):
            self.skipTest("requires an account without read permission on the parent")
        destination = parent / "receiver"
        first = Receiver.create(destination, self.e.trust, clock=self.e.clock)
        opened = Receiver(destination, self.e.trust, first.anchor, clock=self.e.clock)
        journal = self.root / "reopened.jsonl"
        pin = opened.export(journal)
        self.assertEqual(read_journal(journal, self.e.trust, pin)["events"], 2)

    def test_directory_created_while_staging_keeps_its_identity(self):
        backends = (("system", nullcontext()), ("fallback", patch.object(receiver, "try_rename_exclusive", return_value=False)))
        for name, backend in backends:
            with self.subTest(backend=name), backend:
                destination = self.root / name
                inodes = []

                def clock():
                    destination.mkdir()
                    inodes.append(destination.stat().st_ino)
                    return self.e.clock()

                with self.assertRaises(FileExistsError):
                    Receiver.create(destination, self.e.trust, clock=clock)
                self.assertEqual(inodes, [destination.stat().st_ino])
                self.assertEqual(list(destination.iterdir()), [])

    def test_refresh_with_a_new_sequence_resumes_work_after_expiry(self):
        self.approved()
        _, earlier = self.e.export("registered")
        self.e.clock.value += recovery.WINDOW
        self.assertEqual(self.e.submit("replacement")["outcome"], "status_stale")
        current = self.e.publish_status("replacement", "active", 2)
        self.assertEqual(self.e.receiver.notify(current)["outcome"], "active")
        self.e.restart()
        self.assertEqual(self.e.submit("replacement")["outcome"], "effect_observed")
        path, pin = self.e.export("refreshed")
        report = read_journal(path, self.e.trust, pin, earlier=earlier)
        self.assertEqual(report["operations"][RESUMED["operation_key"]]["generation"], 1)

    def test_extending_only_expiry_at_the_same_sequence_conflicts_on_the_enrolled_key(self):
        self.approved()
        short = self.e.notice("replacement", "active", 2, expires_at=self.e.clock() + 10)
        self.assertEqual(self.e.receiver.notify(short)["outcome"], "active")
        self.e.publish_status("replacement", "active", 2)  # Same issue time, later expiry.
        self.assertEqual(self.e.submit("replacement")["outcome"], "status_conflict")
        self.e.restart()
        self.e.publish_status("replacement", "active", 3)
        self.assertEqual(self.e.submit("replacement")["outcome"], "status_conflict")
        path, pin = self.e.export("conflicted-replacement")
        self.assertEqual(read_journal(path, self.e.trust, pin)["operations"], {})

    def test_old_key_status_conflict_still_blocks_recovery_after_revocation(self):
        short = self.e.notice("runtime", "active", 1, expires_at=self.e.clock() + 10)
        self.assertEqual(self.e.receiver.notify(short)["outcome"], "active")
        self.assertEqual(self.e.receiver.notify(self.e.notice("runtime", "active", 1))["outcome"], "status_conflict")
        rev = self.e.publish_status("runtime", "revoked", 2)
        self.assertEqual(self.e.receiver.notify(rev)["outcome"], "key_revoked")
        self.e.restart()
        self.assertEqual(self.e.enroll(self.e.grant(rev))["outcome"], "confirmed_revocation_required")
        path, pin = self.e.export("conflicted-original")
        self.assertEqual(read_journal(path, self.e.trust, pin)["generations"],
                         [{"generation": 0, "runtime_key": self.e.key("runtime"),
                           "revocation_sha256": sha(rev.encode("ascii"))}])

    def test_scope_revocation_time_generation_and_signing_role(self):
        rev = self.revoke()
        for changes in ({"receiver": "different"}, {"agent": "different"}, {"context": "0" * 64},
                        {"revocation_sha256": "1" * 64}, {"from_generation": False}, {"to_generation": 2},
                        {"issued_at": self.e.clock() + 1}, {"expires_at": self.e.clock()},
                        {"previous_key": self.e.key("untrusted")}, {"replacement_key": self.e.key("untrusted")},
                        {"issuer": "authority"}, {"issuer": "runtime"}, {"issuer": "replacement"}):
            with self.subTest(changes=changes):
                self.assertEqual(self.e.enroll(self.e.grant(rev, **changes))["outcome"], "recovery_approval_invalid")
        self.e.restart()
        self.assertEqual(self.e.enroll(self.e.grant(rev))["outcome"], "replacement_registered")

    def test_same_receiver_selection_in_another_store_cannot_reuse_grant(self):
        rev = self.revoke()
        grant = self.e.grant(rev)
        self.e.receiver = Receiver.create(self.root / "other-store", self.e.trust, clock=self.e.clock)
        self.e.receiver.notify(rev)
        self.assertEqual(self.e.enroll(grant)["outcome"], "recovery_approval_invalid")

    def test_enrollment_proof_is_fresh_and_binds_grant_and_key(self):
        rev = self.revoke()
        grant = self.e.grant(rev)
        self.assertEqual(self.e.enroll(grant, signer="runtime")["outcome"], "replacement_possession_invalid")
        first = self.e.receiver.challenge("recovery")
        args = self.e.enrollment_input(first, grant)
        self.e.restart()
        self.assertEqual(self.e.receiver.recover(*args)["outcome"], "challenge_unavailable")
        fresh = self.e.receiver.challenge("recovery")
        self.assertEqual(self.e.receiver.recover(fresh["nonce"], *args[1:])["outcome"], "replacement_possession_invalid")
        fresh = self.e.receiver.challenge("recovery")
        nonce, _, pem, proof = self.e.enrollment_input(fresh, grant)
        other_grant = self.e.grant(rev, expires_at=self.e.clock() + 30)
        self.assertEqual(self.e.receiver.recover(nonce, other_grant, pem, proof)["outcome"], "replacement_possession_invalid")
        self.assertEqual(self.e.enroll(grant)["outcome"], "replacement_registered")
        self.assertEqual(self.e.enroll(grant)["outcome"], "replacement_already_registered")

    def test_competing_replacements_have_one_winner_after_restart(self):
        rev = self.revoke()
        roles = ("replacement", "untrusted")
        self.e.publish_status("untrusted", "active", 1)
        args = [self.e.enrollment_input(self.e.receiver.challenge("recovery"), self.e.grant(rev, role), role)
                for role in roles]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda entry: self.e.receiver.recover(*entry)["outcome"], args))
        self.assertCountEqual(results, ["replacement_registered", "challenge_unavailable"])
        self.e.restart()
        for role, result in zip(roles, results):
            self.e.publish_status(role, "active", 1)
            expected = "effect_observed" if result == "replacement_registered" else "runtime_key_not_enrolled"
            self.assertEqual(self.e.submit(role)["outcome"], expected)
        self.assertEqual(self.e.enroll(self.e.grant(rev))["outcome"], "replacement_already_registered")

    def test_failed_transaction_does_not_burn_recovery(self):
        grant = self.e.grant(self.revoke())
        args = self.e.enrollment_input(self.e.receiver.challenge("recovery"), grant)
        db = self.e.receiver.root / "receiver.sqlite3"
        with closing(sqlite3.connect(db)) as c:
            c.execute("CREATE TRIGGER fail_write BEFORE INSERT ON journal WHEN NEW.recovery_slot=1 "
                      "BEGIN SELECT RAISE(ABORT,'simulated failed insert'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            self.e.receiver.recover(*args)
        with closing(sqlite3.connect(db)) as c:
            c.execute("DROP TRIGGER fail_write")
        self.assertEqual(self.e.receiver.recover(*args)["outcome"], "replacement_registered")
        self.e.restart()
        self.assertEqual(self.e.submit("runtime")["outcome"], "key_revoked")
        self.assertEqual(self.e.enroll(grant)["outcome"], "replacement_already_registered")

    def test_separate_receiver_processes_resume_both_generations_correctly(self):
        self.approved()
        self.e.publish_status("runtime", "active", 2)
        ctx = multiprocessing.get_context("spawn")
        for role, want in (("runtime", "key_revoked"), ("replacement", "effect_observed")):
            with self.subTest(role=role):
                parent, child = ctx.Pipe()
                process = ctx.Process(target=reopened_submit, args=(self.root, self.e.clock(), child))
                process.start()
                child.close()
                try:
                    self.assertTrue(parent.poll(30), "receiver did not issue a challenge")
                    ticket = parent.recv()
                    permit = self.e.action_permit(ticket, role, RESUMED)
                    parent.send(self.e.submit_input(ticket, role, RESUMED, permit))
                    self.assertTrue(parent.poll(30), "receiver did not return its decision")
                    self.assertEqual(parent.recv()["outcome"], want)
                finally:
                    parent.close()
                    process.join(10)
                    if process.is_alive():
                        process.terminate()
                        process.join(5)
                self.assertEqual(process.exitcode, 0)

    def test_changing_kid_cannot_restore_revoked_key(self):
        self.approved()
        self.e.publish_status("runtime", "active", 2)
        ticket = self.e.receiver.challenge("operation")
        permit = self.e.action_permit(ticket, "runtime", RESUMED)
        payload = possession(ticket, self.e.key("runtime"), operation_sha256=sha(encode(RESUMED)),
                             permit_sha256=sha(permit.encode()))
        proof = self.e.sign(payload, "runtime", ACTION_PROOF, kid="replacement-runtime")
        result = self.e.receiver.submit(ticket["nonce"], RESUMED, permit, self.e.pem("runtime"), proof)
        self.assertEqual(result["outcome"], "key_revoked")

    def test_concurrent_submissions_of_one_operation_write_once(self):
        self.approved()
        tickets = [self.e.receiver.challenge("operation") for _ in range(2)]
        args = [self.e.submit_input(t, "replacement", RESUMED, self.e.action_permit(t, "replacement", RESUMED))
                for t in tickets]
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda entry: self.e.receiver.submit(*entry)["outcome"], args))
        self.assertCountEqual(outcomes, ["effect_observed", "operation_already_accepted"])
        self.assertEqual(len(list((self.e.receiver.root / "sandbox" / "resumed-work").iterdir())), 2)

    def test_replacement_is_not_an_action_permit(self):
        grant = self.approved()
        role = "replacement"
        ticket = self.e.receiver.challenge("operation")
        stale = make_permit(RESUMED, "too-early", issued_at=timestamp(self.e.clock() - 1))
        wrong_status = make_permit(RESUMED, "inactive", issued_at=timestamp(self.e.clock()), status="revoked")
        for permit, reason in (
                (grant, "action_permit_invalid"),
                (self.e.action_permit(ticket, role, RESUMED, issuer="recovery"), "action_permit_invalid"),
                (self.e.action_permit(ticket, role, HISTORICAL), "action_permit_invalid"),
                (self.e.action_permit(ticket, role, RESUMED, permit=stale), "action_permit_not_current"),
                (self.e.action_permit(ticket, role, RESUMED, permit=wrong_status), "action_not_allowed"),
                (self.e.action_permit(ticket, role, RESUMED, enrollment=sha(grant.encode())), "action_permit_binding_mismatch")):
            with self.subTest(reason=reason):
                self.assertEqual(self.e.submit(role, permit=permit)["outcome"], reason)
        self.assertEqual(self.e.submit(role, signer="runtime")["outcome"], "runtime_possession_invalid")
        self.assertFalse((self.e.receiver.root / "sandbox" / "resumed-work").exists())
        self.assertEqual(self.e.submit(role)["outcome"], "effect_observed")

    def test_partially_allowed_file_set_is_refused_as_a_whole(self):
        self.approved()
        request = operation("partial-work", ["first.txt", "other.txt"])
        result = self.e.submit("replacement", request)
        self.assertEqual(result["outcome"], "action_not_allowed")
        receipt = decode(unb64(result["admission_receipt"]))
        self.assertEqual(receipt["decision"]["outcome"], "attenuate")
        self.assertEqual(receipt["attenuation"]["effective_constraints"]["demo_output_names"], ["first.txt"])
        sandbox = self.e.receiver.root / "sandbox"
        self.assertEqual(list(sandbox.iterdir()), [])
        path, pin = self.e.export("partially-allowed")
        self.assertEqual(read_journal(path, self.e.trust, pin)["operations"], {})

        permitted = operation("partial-work", ["first.txt"])
        self.assertEqual(self.e.submit("replacement", permitted)["outcome"], "effect_observed")
        self.assertEqual([p.name for p in (sandbox / "partial-work").iterdir()], ["first.txt"])

    def test_status_scope_rollback_and_revocation_of_the_replacement(self):
        self.approved()
        path = self.e.receiver.root / "status" / (self.e.key("replacement") + ".jws")
        path.unlink()
        self.assertEqual(self.e.submit("replacement")["outcome"], "status_unavailable")
        for raw in (self.e.notice("runtime", "active", 5), self.e.notice("replacement", "active", 5, issuer="recovery")):
            path.write_text(raw)
            self.assertEqual(self.e.submit("replacement")["outcome"], "status_invalid")
        self.e.receiver.notify(self.e.notice("replacement", "suspended", 4))
        self.e.publish_status("replacement", "active", 2)
        self.assertEqual(self.e.submit("replacement")["outcome"], "status_stale")
        self.e.receiver.notify(self.e.notice("replacement", "revoked", 5))
        self.e.restart()
        self.e.publish_status("replacement", "active", 6)
        self.assertEqual(self.e.submit("replacement")["outcome"], "key_revoked")
        self.assertEqual(self.e.submit("runtime")["outcome"], "key_revoked")

    def test_known_revoked_nominee_cannot_be_enrolled(self):
        rev = self.revoke()
        self.e.receiver.notify(self.e.notice("replacement", "revoked", 1))
        self.assertEqual(self.e.enroll(self.e.grant(rev))["outcome"], "replacement_key_ineligible")
        self.e.publish_status("untrusted", "active", 1)
        self.assertEqual(self.e.enroll(self.e.grant(rev, "untrusted"), "untrusted")["outcome"], "replacement_registered")

    def test_in_flight_attempt_cannot_cross_generation_or_lifetime(self):
        rev = self.revoke()
        ticket = self.e.receiver.challenge("operation")
        old = self.e.submit_input(ticket, "replacement", RESUMED, self.e.action_permit(ticket, "replacement", RESUMED))
        self.e.enroll(self.e.grant(rev))
        self.assertEqual(self.e.receiver.submit(*old)["outcome"], "challenge_unavailable")
        self.e.publish_status("replacement", "active", 1)
        ticket = self.e.receiver.challenge("operation")
        args = self.e.submit_input(ticket, "replacement", RESUMED, self.e.action_permit(ticket, "replacement", RESUMED))
        self.e.clock.value += 60
        self.assertEqual(self.e.receiver.submit(*args)["outcome"], "challenge_unavailable")
        self.assertEqual(self.e.submit("replacement")["outcome"], "status_stale")

    def test_observed_response_identifies_the_retained_admission_receipt(self):
        self.e.publish_status("runtime", "active", 1)
        response = self.e.submit("runtime", HISTORICAL)
        journal, pin = self.e.export("observed")
        report = read_journal(journal, self.e.trust, pin)
        events = [decode(line) for line in journal.read_bytes().splitlines()]
        admission = next(event["result"] for event in events if event["kind"] == "submit")
        digest = sha(unb64(admission["admission_receipt"]))
        effect = {"outcome": "effect_observed", "files": ["previous.txt"]}
        self.assertEqual(response, {**effect, "receipt_sha256": digest})
        self.assertEqual(report["operations"][HISTORICAL["operation_key"]]["receipt_sha256"], digest)
        self.assertEqual(events[-1]["result"], effect)

    def test_partial_earlier_operation_is_not_retried_under_new_key(self):
        self.e.publish_status("runtime", "active", 1)
        original_write = receiver.exclusive_write

        def fail_second(path, raw):
            if path.name == "second.txt":
                raise OSError("simulated storage outage")
            original_write(path, raw)

        with patch.object(receiver, "exclusive_write", fail_second):
            response = self.e.submit("runtime")
        self.assertEqual(response["outcome"], "accepted_effect_unknown")
        self.assertEqual(response["effect_failure_stage"], "write_or_readback")
        rev = self.e.publish_status("runtime", "revoked", 2)
        self.e.receiver.notify(rev)
        self.e.enroll(self.e.grant(rev))
        self.e.restart()
        self.e.publish_status("replacement", "active", 1)
        retry = self.e.submit("replacement")
        self.assertEqual(retry["outcome"], "operation_already_accepted")
        self.assertEqual(retry["first_receipt_sha256"], response["receipt_sha256"])
        self.assertEqual(retry["receipt_sha256"], recovery.sha(recovery.unb64(retry["admission_receipt"])))
        path, pin = self.e.export("partial")
        report = read_journal(path, self.e.trust, pin)
        self.assertNotIn(b"effect_failure_stage", path.read_bytes())
        self.assertNotIn(b"effect_failure_stage", encode(report))
        record = report["operations"]["resumed-work"]
        self.assertEqual(record["outcome"], "accepted_effect_unknown")
        self.assertEqual(record["receipt_sha256"], response["receipt_sha256"])
        self.assertEqual([p.name for p in (self.e.receiver.root / "sandbox" / "resumed-work").iterdir()], ["first.txt"])

    def test_mismatched_readback_is_not_an_append_failure(self):
        self.e.publish_status("runtime", "active", 1)
        read = receiver.safe_read

        def wrong_file(path, limit):
            return b"different bytes" if path.name == "second.txt" else read(path, limit)

        with patch.object(receiver, "safe_read", wrong_file):
            response = self.e.submit("runtime")
        self.assertEqual(response["outcome"], "accepted_effect_unknown")
        self.assertEqual(response["effect_failure_stage"], "write_or_readback")
        path, pin = self.e.export("mismatch")
        self.assertEqual(read_journal(path, self.e.trust, pin)["operations"]["resumed-work"]["outcome"],
                         "accepted_effect_unknown")

    def test_failed_effect_insert_preserves_acceptance(self):
        self.e.publish_status("runtime", "active", 1)
        # In format 2 the effect immediately follows the committed acceptance.
        with closing(sqlite3.connect(self.e.receiver.root / "receiver.sqlite3")) as db:
            db.execute("CREATE TRIGGER fail_effect BEFORE INSERT ON journal "
                       "WHEN (SELECT accepted_operation FROM journal WHERE id = NEW.id - 1) IS NOT NULL "
                       "BEGIN SELECT RAISE(ABORT, 'simulated effect insert failure'); END")
            response = self.e.submit("runtime")
            db.execute("DROP TRIGGER fail_effect")
        self.check_interrupted_effect(response, expected_replay="accepted_effect_unknown")

    def test_effect_commit_interrupted_before_cache_update(self):
        self.e.publish_status("runtime", "active", 1)

        class InterruptedCommit(sqlite3.Connection):
            def commit(self):
                row = self.execute("SELECT original FROM journal ORDER BY id DESC LIMIT 1").fetchone()
                super().commit()
                if decode(row[0])["kind"] == "effect":
                    raise sqlite3.OperationalError("effect committed before cache update")

        with patch("receiver.sqlite3.connect", partial(sqlite3.connect, factory=InterruptedCommit)):
            response = self.e.submit("runtime")
        # The first retry must rebuild from the journal without an intervening export or restart.
        self.assertIsNone(self.e.receiver._history)
        self.check_interrupted_effect(response, expected_replay="effect_observed")

    def test_lost_acknowledgement_preserves_committed_effect(self):
        self.e.publish_status("runtime", "active", 1)
        append = self.e.receiver._append

        def lose_acknowledgement(kind, data):
            result = append(kind, data)
            if kind == "effect":
                raise sqlite3.OperationalError("lost acknowledgement after commit")
            return result

        with patch.object(self.e.receiver, "_append", lose_acknowledgement):
            response = self.e.submit("runtime")
        self.check_interrupted_effect(response, expected_replay="effect_observed")

    def check_interrupted_effect(self, response, *, expected_replay):
        self.assertEqual(response["outcome"], "accepted_effect_unknown")
        self.assertEqual(response["effect_failure_stage"], "journal_append")
        key = self.e.operation["operation_key"]
        target = self.e.receiver.root / "sandbox" / key
        self.assertEqual({p.name: p.read_bytes() for p in target.iterdir()},
                         {f["name"]: f["text"].encode() for f in self.e.operation["target"]["files"]})
        for restart in (False, True):
            with self.subTest(restart=restart):
                if restart:
                    self.e.restart()
                with patch.object(self.e.receiver, "_write_files", side_effect=AssertionError("repeated write")):
                    retry = self.e.submit("runtime")
                self.assertEqual(retry["outcome"], "operation_already_accepted")
                self.assertNotIn("effect_failure_stage", retry)
                self.assertEqual(retry["first_receipt_sha256"], response["receipt_sha256"])
                self.assertEqual(retry["receipt_sha256"], sha(unb64(retry["admission_receipt"])))
                self.assertNotEqual(retry["receipt_sha256"], response["receipt_sha256"])
        path, pin = self.e.export(key)
        report = read_journal(path, self.e.trust, pin)
        self.assertNotIn(b"effect_failure_stage", path.read_bytes())
        self.assertNotIn(b"effect_failure_stage", encode(report))
        record = report["operations"][key]
        self.assertEqual(record["outcome"], expected_replay)
        self.assertEqual(record["receipt_sha256"], response["receipt_sha256"])

    def test_unsupported_verification_does_not_consume_registration(self):
        grant = self.e.grant(self.revoke())
        args = self.e.enrollment_input(self.e.receiver.challenge("recovery"), grant)
        with patch("recovery.openssl", side_effect=VerificationUnavailable("timeout")):
            with self.assertRaises(VerificationUnavailable):
                self.e.receiver.recover(*args)
        for status, stdout, stderr in ((1, b"", b"provider unavailable"),
                                       (1, b"Signature Verification Failure\n", b"provider unavailable"),
                                       (0, b"unexpected", b"")):
            reply = subprocess.CompletedProcess([], status, stdout, stderr)
            with self.subTest(reply=reply), patch("recovery.openssl", return_value=reply):
                with self.assertRaises(VerificationUnavailable):
                    self.e.receiver.recover(*args)
        self.assertEqual(self.e.receiver.recover(*args)["outcome"], "replacement_registered")

    def test_registration_verifier_outages_preserve_status_and_the_unused_ticket(self):
        for purpose in (recovery.GRANT, recovery.ENROLL_PROOF):
            with self.subTest(purpose=purpose):
                root = self.root / purpose
                root.mkdir()
                e = Example(root, root / "keys")
                rev = e.publish_status("runtime", "revoked", 1)
                self.assertEqual(e.receiver.notify(rev)["outcome"], "key_revoked")
                status = e.publish_status("replacement", "active", 1)
                args = e.enrollment_input(e.receiver.challenge("recovery"), e.grant(rev))
                _, before = e.export("before")
                verify = recovery.signed

                def verify_available(raw, pem, typ, alg):
                    if typ == purpose:
                        raise VerificationUnavailable("timeout")
                    return verify(raw, pem, typ, alg)

                with patch("recovery.signed", side_effect=verify_available), self.assertRaises(VerificationUnavailable):
                    e.receiver.recover(*args)
                journal, interrupted = e.export("interrupted")
                self.assertEqual(interrupted["events"], before["events"] + 1)
                last = decode(journal.read_bytes().splitlines()[-1])
                self.assertEqual((last["kind"], last["input"]["status"], last["result"]["outcome"]),
                                 ("source_status", status, "active"))
                self.assertEqual(e.receiver.recover(*args)["outcome"], "replacement_registered")
                e.restart()
                journal, pin = e.export("continued")
                report = read_journal(journal, e.trust, pin, earlier=interrupted)
                self.assertEqual(report["generations"][1]["runtime_key"], e.key("replacement"))

    def test_substituted_database_cannot_reopen_or_issue_work(self):
        old = self.e.receiver
        other = Receiver.create(self.root / "other", self.e.trust, clock=self.e.clock)
        db = old.root / "receiver.sqlite3"
        db.unlink()
        shutil.copyfile(other.root / "receiver.sqlite3", db)
        with self.assertRaises(ValueError):
            old.challenge("operation")
        with self.assertRaises(ValueError):
            self.e.restart()

    def test_first_revocation_on_an_unusable_challenge_survives_restart_and_replay(self):
        for reason in ("expired", "used", "superseded"):
            with self.subTest(reason=reason):
                root = self.root / reason
                root.mkdir()
                e = Example(root, root / "keys")
                ticket = e.receiver.challenge("operation")
                args = e.submit_input(ticket, "runtime", RESUMED, e.action_permit(ticket, "runtime", RESUMED))
                if reason == "expired":
                    e.clock.value += 60
                elif reason == "used":
                    self.assertEqual(e.receiver.submit(*args)["outcome"], "status_unavailable")
                else:
                    e.restart()
                revocation = e.publish_status("runtime", "revoked", 1)
                self.assertEqual(e.receiver.submit(*args)["outcome"], "challenge_unavailable")
                _, before = e.export("first-observation")
                e.restart()
                e.publish_status("runtime", "active", 2)
                self.assertEqual(e.submit("runtime")["outcome"], "key_revoked")
                path, pin = e.export("after-restart")
                report = read_journal(path, e.trust, pin, earlier=before)
                self.assertEqual(report["generations"][0]["revocation_sha256"], sha(revocation.encode()))
                self.assertEqual(report["operations"], {})
                self.assertEqual(list((e.receiver.root / "sandbox").iterdir()), [])

    def test_scoped_revocation_commits_before_unrelated_verifier_failure(self):
        ticket = self.e.receiver.challenge("operation")
        args = self.e.submit_input(ticket, "runtime", RESUMED, self.e.action_permit(ticket, "runtime", RESUMED))
        rev = self.e.publish_status("runtime", "revoked", 1)
        verify = recovery.signed

        def verify_except_proof(raw, pem, purpose, alg):
            if purpose == ACTION_PROOF:
                raise VerificationUnavailable("timeout")
            return verify(raw, pem, purpose, alg)

        with patch("recovery.signed", side_effect=verify_except_proof), self.assertRaises(VerificationUnavailable):
            self.e.receiver.submit(*args)
        self.e.publish_status("runtime", "active", 2)
        self.assertEqual(self.e.receiver.submit(*args)["outcome"], "key_revoked")
        self.e.restart()
        path, pin = self.e.export("after-outage")
        self.assertEqual(read_journal(path, self.e.trust, pin)["generations"][0]["revocation_sha256"],
                         sha(rev.encode()))

    def test_unrecordable_inputs_leave_the_same_store_usable(self):
        grant = self.e.grant(self.revoke())
        args = self.e.enrollment_input(self.e.receiver.challenge("recovery"), grant)
        nonce, _, pem, proof = args
        _, before = self.e.export("before-invalid")
        for value in (0.5, 2 ** 53, True, {}, []):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.e.receiver.notify(value)
                with self.assertRaises(ValueError):
                    self.e.receiver.recover(nonce, value, pem, proof)
                with self.assertRaises(ValueError):
                    self.e.receiver.recover(nonce, grant, pem, value)
                with self.assertRaises(ValueError):
                    self.e.receiver.submit(nonce, RESUMED, value, pem, proof)
        for value in (0.5, -(2 ** 53)):
            with self.assertRaises(ValueError):
                self.e.receiver.submit(nonce, {**RESUMED, "extra": value}, "", pem, proof)
        for text in ("鍵", "\ud800"):
            for call in (lambda: self.e.receiver.notify(text),
                         lambda: self.e.receiver.recover(nonce, text, pem, proof),
                         lambda: self.e.receiver.recover(nonce, grant, text, proof),
                         lambda: self.e.receiver.submit(nonce, RESUMED, text, pem, proof),
                         lambda: self.e.receiver.submit(nonce, RESUMED, "", pem, text)):
                with self.assertRaisesRegex(ValueError, "ASCII"):
                    call()
        _, after = self.e.export("after-invalid")
        self.assertEqual(after, before)
        self.assertEqual(self.e.receiver.recover(*args)["outcome"], "replacement_registered")
        self.e.restart()
        self.assertEqual(self.e.submit("replacement")["outcome"], "effect_observed")
        path, pin = self.e.export("usable")
        self.assertTrue(read_journal(path, self.e.trust, pin, earlier=before)["verified"])

    def test_operation_and_signed_payload_depth_have_a_fixed_boundary(self):
        # Include the outer object in the limit. The same bytes must yield the same decision after restart.
        value = []
        for _ in range(recovery.MAX_JSON_DEPTH - 2):
            value = [value]
        at_limit = {"extra": value}
        beyond_limit = {"extra": [value]}
        self.e.publish_status("runtime", "active", 1)
        ticket = self.e.receiver.challenge("operation")
        args = self.e.submit_input(ticket, "runtime", at_limit, self.e.sign(at_limit, "permit", recovery.PERMIT))
        _, before = self.e.export("before-depth")
        with self.assertRaisesRegex(ValueError, "nesting"):
            self.e.receiver.submit(args[0], beyond_limit, *args[2:])
        self.assertEqual(self.e.export("beyond-depth")[1], before)
        self.assertEqual(self.e.receiver.submit(*args)["outcome"], "action_permit_invalid")
        for payload, expected in ((at_limit, at_limit), (beyond_limit, None)):
            raw = self.e.sign(payload, "permit", recovery.PERMIT)
            self.assertEqual(recovery.signed(raw, self.e.pem("permit"), recovery.PERMIT), expected)
        self.e.restart()
        op = decode(encode(RESUMED))
        op["target"]["files"][0]["text"] = "作業再開\n"
        self.assertEqual(self.e.submit("runtime", op)["outcome"], "effect_observed")
        journal, pin = self.e.export("replayed-depth")
        self.assertTrue(read_journal(journal, self.e.trust, pin, earlier=before)["verified"])

    def test_source_revoked_candidate_leaves_slot_for_a_different_active_key(self):
        rev = self.revoke()
        self.e.publish_status("replacement", "revoked", 2)
        self.assertEqual(self.e.enroll(self.e.grant(rev))["outcome"], "replacement_key_ineligible")
        self.e.restart()
        self.e.publish_status("replacement", "active", 3)
        self.assertEqual(self.e.enroll(self.e.grant(rev))["outcome"], "replacement_key_ineligible")
        self.e.publish_status("untrusted", "active", 1)
        self.assertEqual(self.e.enroll(self.e.grant(rev, "untrusted"), "untrusted")["outcome"], "replacement_registered")
        path, pin = self.e.export("other-successor")
        self.assertEqual(read_journal(path, self.e.trust, pin)["generations"][1]["runtime_key"], self.e.key("untrusted"))

    def test_only_current_active_status_allows_registration(self):
        grant = self.e.grant(self.revoke())
        path = self.e.receiver.root / "status" / (self.e.key("replacement") + ".jws")
        path.unlink()
        self.assertEqual(self.e.enroll(grant)["outcome"], "status_unavailable")
        for raw, outcome in (
            (self.e.notice("runtime", "revoked", 2), "status_invalid"),
            (self.e.notice("replacement", "revoked", 2, issuer="untrusted"), "status_invalid"),
            (self.e.notice("replacement", "active", 2, issued_at=self.e.clock() - 60,
                           expires_at=self.e.clock()), "status_stale"),
            (self.e.notice("replacement", "suspended", 3), "key_suspended"),
            (self.e.notice("replacement", "active", 1), "status_stale"),
        ):
            with self.subTest(outcome=outcome):
                path.write_text(raw, encoding="ascii")
                self.assertEqual(self.e.enroll(grant)["outcome"], outcome)
        self.e.restart()
        self.e.publish_status("replacement", "active", 4)
        self.assertEqual(self.e.enroll(grant)["outcome"], "replacement_registered")

    def test_conflicting_candidate_status_leaves_the_slot_available(self):
        rev = self.revoke()
        self.e.receiver.notify(self.e.notice("replacement", "suspended", 1))
        self.assertEqual(self.e.enroll(self.e.grant(rev))["outcome"], "replacement_key_ineligible")
        self.e.restart()
        self.e.publish_status("replacement", "active", 2)
        self.assertEqual(self.e.enroll(self.e.grant(rev))["outcome"], "replacement_key_ineligible")
        self.e.publish_status("untrusted", "active", 1)
        self.assertEqual(self.e.enroll(self.e.grant(rev, "untrusted"), "untrusted")["outcome"],
                         "replacement_registered")

    def test_status_must_still_be_active_at_the_registration_commit(self):
        grant = self.e.grant(self.revoke())
        args = self.e.enrollment_input(self.e.receiver.challenge("recovery"), grant)
        now = self.e.clock()
        path = self.e.receiver.root / "status" / (self.e.key("replacement") + ".jws")
        path.write_text(self.e.notice("replacement", "active", 2, expires_at=now + 1), encoding="ascii")
        with patch.object(self.e.receiver, "clock", side_effect=[now, now + 1]):
            self.assertEqual(self.e.receiver.recover(*args)["outcome"], "status_stale")
        self.e.clock.value += 1
        self.e.publish_status("replacement", "active", 3)
        self.assertEqual(self.e.enroll(grant)["outcome"], "replacement_registered")

    def test_public_key_identity_is_independent_of_the_tool_and_rejects_invalid_points(self):
        grant = self.e.grant(self.revoke())
        valid = self.e.pem("replacement")
        der = unb64("".join(valid.splitlines()[1:-1]))
        for coordinates in (bytes(64), b"\xff" * 64):
            body = b64(der[:-64] + coordinates)
            pem = "-----BEGIN PUBLIC KEY-----\n" + body[:64] + "\n" + body[64:] + "\n-----END PUBLIC KEY-----\n"
            ticket = self.e.receiver.challenge("recovery")
            with self.subTest(coordinates=coordinates), self.assertRaisesRegex(ValueError, "invalid P-256 point"):
                recovery.key_hash(pem)
            self.assertEqual(self.e.receiver.recover(ticket["nonce"], grant, pem, "")["outcome"],
                             "replacement_key_ineligible")
        args = self.e.enrollment_input(self.e.receiver.challenge("recovery"), grant)
        with patch("contract.openssl", side_effect=AssertionError("unexpected external key decoder")):
            self.assertEqual(self.e.receiver.recover(*args)["outcome"], "replacement_registered")
            self.e.restart()
            path, pin = self.e.export("key-read-back")
            self.assertTrue(read_journal(path, self.e.trust, pin)["verified"])

    def test_live_receiver_reuses_only_verified_history_and_owns_issued_challenges(self):
        grant = self.e.grant(self.revoke())
        with patch("recovery.openssl", wraps=recovery.openssl) as openssl:
            ticket = self.e.receiver.challenge("recovery")
            openssl.assert_not_called()
            original = dict(ticket)
            ticket["generation"] = 99
            args = self.e.enrollment_input(original, grant)
            self.assertEqual(self.e.receiver.recover(*args)["outcome"], "replacement_registered")
            openssl.reset_mock()
            self.e.restart()
            self.assertGreater(openssl.call_count, 0)

    def test_verified_prefix_is_checked_before_append_and_export(self):
        self.revoke()
        with closing(sqlite3.connect(self.e.receiver.root / "receiver.sqlite3")) as db:
            row = db.execute("SELECT original FROM journal WHERE id=1").fetchone()[0]
            db.execute("UPDATE journal SET original=? WHERE id=1", (row + b" ",))
            db.commit()
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, "verified journal prefix changed"):
                self.e.receiver.challenge("operation")
            destination = self.root / "changed.jsonl"
            with self.assertRaisesRegex(ValueError, "verified journal prefix changed"):
                self.e.receiver.export(destination)
            self.assertFalse(destination.exists())

    def test_export_creates_owner_only_journals(self):
        path = self.root / "operator-export.jsonl"
        previous = os.umask(0o022)
        try:
            pin = self.e.receiver.export(path)
        finally:
            os.umask(previous)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertTrue(read_journal(path, self.e.trust, pin)["verified"])

    def test_export_verifies_new_events_from_another_instance_before_publishing(self):
        observer = self.e.receiver
        _, earlier = self.e.export("earlier")
        self.e.restart()
        rev = self.revoke()
        destination = self.root / "observed.jsonl"
        with patch("recovery.openssl", side_effect=VerificationUnavailable("timeout")):
            with self.assertRaises(VerificationUnavailable):
                observer.export(destination)
        self.assertFalse(destination.exists())
        self.assertEqual(list(self.root.glob(".observed.jsonl.*")), [])
        pin = observer.export(destination)
        self.assertEqual(pin, self.e.export("from-writer")[1])
        report = read_journal(destination, self.e.trust, pin, earlier=earlier)
        self.assertEqual(report["generations"][0]["revocation_sha256"], sha(rev.encode("ascii")))

    def test_export_remembers_its_verified_history_after_an_in_place_restore(self):
        observer = self.e.receiver
        db = observer.root / "receiver.sqlite3"
        retained = self.root / "retained.jsonl"
        with closing(sqlite3.connect(":memory:")) as older:
            with closing(sqlite3.connect(db)) as live:
                live.backup(older)
            self.e.restart()
            self.e.publish_status("runtime", "active", 1)
            self.assertEqual(self.e.submit("runtime", HISTORICAL)["outcome"], "effect_observed")
            pin = observer.export(retained)
            with closing(sqlite3.connect(db)) as live:
                older.backup(live)
        destination = self.root / "restored.jsonl"
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, "verified journal prefix truncated"):
                observer.export(destination)
        self.assertFalse(destination.exists())
        self.assertEqual(list(self.root.glob(".restored.jsonl.*")), [])
        report = read_journal(retained, self.e.trust, pin)
        self.assertEqual(report["operations"][HISTORICAL["operation_key"]]["outcome"], "effect_observed")


class PortableEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        cls.bundle = cls.root / "original"
        cls.result = run(cls.bundle)
        cls.trust = Trust(safe_read(cls.bundle / "selection.json"))
        cls.pin = decode(safe_read(cls.bundle / "journal.checkpoint.json"))
        cls.earlier = decode(safe_read(cls.bundle / "before-recovery.checkpoint.json"))

    def run_reader(self, directory, *, checkpoint_file="journal.checkpoint.json",
                   earlier_file="before-recovery.checkpoint.json", env=None):
        cmd = [sys.executable, "-E", "-s", "-B", str(Path(__file__).with_name("read_journal.py").resolve()),
               "journal.jsonl", "--selection", "selection.json", "--checkpoint", checkpoint_file]
        if earlier_file is not None:
            cmd.extend(["--earlier-checkpoint", earlier_file])
        return subprocess.run(cmd, cwd=directory, env=env, capture_output=True)

    def test_explicit_null_cannot_disable_earlier_checkpoint_verification(self):
        omitted = self.run_reader(self.bundle, earlier_file=None)
        self.assertEqual(omitted.returncode, 0, omitted.stderr or omitted.stdout)
        self.assertEqual(decode(omitted.stdout), self.result["replay"])
        with tempfile.TemporaryDirectory() as tmp:
            earlier = Path(tmp) / "earlier.json"
            for raw in (b"null\n", b"[]", b"{}", b"false", b""):
                earlier.write_bytes(raw)
                with self.subTest(raw=raw):
                    completed = self.run_reader(self.bundle, earlier_file=earlier)
                    self.assertEqual(completed.returncode, 1, completed.stderr or completed.stdout)
                    result = decode(completed.stdout)
                    self.assertIs(result["verified"], False)
                    self.assertEqual(result["error"], "invalid_input_or_history")

    def test_transferred_replay_has_no_provider_database_keys_or_output_files(self):
        target = self.root / "transferred"
        target.mkdir()
        for name in ("selection.json", "journal.jsonl", "journal.checkpoint.json", "before-recovery.checkpoint.json"):
            shutil.copyfile(self.bundle / name, target / name)
        completed = self.run_reader(target)
        completed.check_returncode()
        self.assertEqual(decode(completed.stdout), self.result["replay"])
        self.assertEqual(self.result["files_on_disk"], {"historical-work": ["previous.txt"],
                                                        "resumed-work": ["first.txt", "second.txt"]})
        self.assertEqual(len(list(target.iterdir())), 4)

    def test_reader_cli_distinguishes_missing_input_and_unavailable_verifier(self):
        missing = self.run_reader(self.bundle, checkpoint_file="absent.checkpoint.json")
        self.assertEqual(missing.returncode, 1)
        result = decode(missing.stdout)
        self.assertIs(result["verified"], False)
        self.assertEqual(result["error"], "invalid_input_or_history")

        empty_path = self.root / "empty-tool-path"
        empty_path.mkdir()
        unavailable = self.run_reader(self.bundle, env={**os.environ, "PATH": str(empty_path)})
        self.assertEqual(unavailable.returncode, 2)
        self.assertEqual(decode(unavailable.stdout), {
            "verified": False, "error": "verification_unavailable", "reason": "executable_missing",
        })

    def test_socket_is_not_a_journal_input(self):
        # A short path fits the platform's AF_UNIX address limit.
        with tempfile.TemporaryDirectory(dir="/tmp") as root, socket.socket(socket.AF_UNIX) as endpoint:
            path = Path(root) / "pin"
            endpoint.bind(str(path))
            result = self.run_reader(self.bundle, checkpoint_file=path)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(decode(result.stdout)["error"], "invalid_input_or_history")

    def test_reader_incomplete_on_storage_failure(self):
        journal = self.bundle / "journal.jsonl"
        pin = self.bundle / "journal.checkpoint.json"
        args = ["read_journal.py", journal, "--selection", self.bundle / "selection.json", "--checkpoint", pin]
        real_open = os.open
        for target, code in ((pin, errno.EIO), (journal, errno.ETIMEDOUT), (pin, errno.ENOTCONN),
                             (journal, errno.ENOBUFS), (journal, errno.EACCES), (pin, errno.ELOOP)):
            def open_input(path, *flags, **kwargs):
                if path == target:
                    raise OSError(code, os.strerror(code))
                return real_open(path, *flags, **kwargs)

            out = io.StringIO()
            with self.subTest(target=target, code=code), patch.object(sys, "argv", list(map(str, args))), \
                    patch.object(os, "open", open_input), redirect_stdout(out):
                status = journal_cli.main()
                result = decode(out.getvalue().encode())
                if code in (errno.EACCES, errno.ELOOP):
                    self.assertEqual((status, result["error"]), (1, "invalid_input_or_history"))
                else:
                    self.assertEqual(status, 2)
                    self.assertEqual(result, {"verified": False, "error": "verification_unavailable",
                                              "reason": "io_failed"})
        restored = self.run_reader(self.bundle)
        self.assertEqual(restored.returncode, 0)
        self.assertEqual(decode(restored.stdout), self.result["replay"])

    def test_replay_rejects_unknown_format_and_return_to_format_one(self):
        events = map(decode, (self.bundle / "journal.jsonl").read_bytes().splitlines())
        opens = (event for event in events if event["kind"] == "open")
        first, following = next(opens), next(opens)
        for version, reason in ((3, "unknown journal format"), (None, "journal format downgrade")):
            with self.subTest(version=version):
                history = recovery.History(self.trust)
                recovery.replay_event(history, encode(first), 1)
                data = dict(following["input"])
                if version is None:
                    del data["journal_format"]
                else:
                    data["journal_format"] = version
                second = {**following, "index": 2, "input": data}
                with self.assertRaisesRegex(ValueError, reason):
                    recovery.replay_event(history, encode(second), 2)

    def test_replay_requires_the_next_event_index(self):
        with (self.bundle / "journal.jsonl").open("rb") as source:
            first, second = source.readline(), source.readline()
        history = recovery.History(self.trust)
        recovery.replay_event(history, first, 1)
        with self.assertRaisesRegex(ValueError, "missing or reordered event"):
            recovery.replay_event(history, second, 3)

    def test_truncation_and_changed_earlier_pin_fail(self):
        raw = (self.bundle / "journal.jsonl").read_bytes()
        partial = self.root / "truncated.jsonl"
        partial.write_bytes(raw[:raw.rfind(b"\n", 0, -1) + 1])
        with self.assertRaisesRegex(ValueError, "selected checkpoint"):
            read_journal(partial, self.trust, self.pin)
        with self.assertRaisesRegex(ValueError, "previously retained"):
            read_journal(self.bundle / "journal.jsonl", self.trust, self.pin,
                         earlier={**self.earlier, "journal_sha256": "0" * 64})

    def test_recomputed_digest_does_not_authenticate_forged_decisions_or_effects(self):
        for kind, field, value in (("recover", "proof", "broken"), ("recover", "status_event", 1),
                                   ("effect", "file_bytes", {})):
            records = [decode(line) for line in (self.bundle / "journal.jsonl").read_bytes().splitlines()]
            for event in records:
                if event["kind"] == kind and event["result"]["outcome"] in ("replacement_registered", "effect_observed"):
                    event["input"][field] = value
                    break
            raw = b"".join(encode(ev) + b"\n" for ev in records)
            path = self.root / ("altered-" + field)
            path.write_bytes(raw)
            fake_pin = checkpoint(self.trust, len(records), hashlib.sha256(raw).hexdigest())
            with self.assertRaises(ValueError):
                read_journal(path, self.trust, fake_pin)

    def test_format_two_replay_rejects_non_ascii_status_even_with_a_new_pin(self):
        original = (self.bundle / "journal.jsonl").read_bytes()
        events = [decode(line) for line in original.splitlines()]
        for kind in ("status", "source_status"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                moved = Path(tmp)
                for name in ("selection.json", "before-recovery.checkpoint.json"):
                    shutil.copyfile(self.bundle / name, moved / name)
                data = {"status": "é"}
                if kind == "source_status":
                    data["key"] = self.trust.initial
                extra = {"index": len(events) + 1, "kind": kind, "at": events[-1]["at"],
                         "input": data, "result": {"outcome": "status_invalid"}}
                raw = original + encode(extra) + b"\n"
                (moved / "journal.jsonl").write_bytes(raw)
                pin = checkpoint(self.trust, len(events) + 1, sha(raw))
                (moved / "journal.checkpoint.json").write_bytes(encode(pin))
                result = self.run_reader(moved)
                self.assertEqual(result.returncode, 1, result.stdout or result.stderr)
                self.assertEqual(decode(result.stdout)["detail"], "invalid status input")

    def test_format_two_replay_checks_all_wire_text_before_authentication(self):
        original = (self.bundle / "journal.jsonl").read_bytes().splitlines()
        for kind, authorization in (("recover", "grant"), ("submit", "permit")):
            for field in ("public_key", "proof", authorization):
                for text in ("鍵", "\ud800"):
                    with self.subTest(kind=kind, field=field, text=ascii(text)):
                        events = list(map(decode, original))
                        event = next(e for e in events if e["kind"] == kind)
                        event["input"][field] = text
                        raw = b"".join(encode(e) + b"\n" for e in events)
                        path = self.root / "non-ascii-request.jsonl"
                        path.write_bytes(raw)
                        pin = checkpoint(self.trust, len(events), sha(raw))
                        with self.assertRaisesRegex(ValueError, "ASCII text"):
                            read_journal(path, self.trust, pin)

    def test_read_back_identifies_the_observation_used_at_enrollment(self):
        self.assertEqual(self.result["replay"]["journal_formats"], [2])
        generation = self.result["replay"]["generations"][1]
        self.assertEqual(generation["registration_status_evidence"], "verified_active")
        events = [decode(line) for line in (self.bundle / "journal.jsonl").read_bytes().splitlines()]
        index = generation["registration_status_event"]
        observation, registration = events[index - 1:index + 1]
        self.assertEqual(observation["kind"], "source_status")
        self.assertEqual(observation["input"]["key"], generation["runtime_key"])
        self.assertEqual(observation["result"], {"outcome": "active", "event": index})
        self.assertEqual(registration["result"]["outcome"], "replacement_registered")
        self.assertEqual(registration["input"]["status_event"], index)
        self.assertEqual(generation["grant_sha256"], sha(registration["input"]["grant"].encode("ascii")))
        signed_permit = next(e["input"]["permit"] for e in events[index + 1:]
                             if e["kind"] == "submit" and e["result"]["outcome"] == "accepted")
        permit_claims = decode(recovery.unurl64(signed_permit.split(".")[1]))
        self.assertEqual(generation["enrollment"], permit_claims["enrollment"])

    def test_receipts_address_the_signed_permit_for_each_generation(self):
        found = []
        for line in (self.bundle / "journal.jsonl").read_bytes().splitlines():
            event = decode(line)
            if event["kind"] != "submit" or event["result"]["outcome"] != "accepted":
                continue
            raw = unb64(event["result"]["admission_receipt"])
            receipt = decode(raw)
            permit = event["input"]["permit"].encode("ascii")
            self.assertEqual(receipt["evidence"][0]["uri"], "urn:vate:demo:recovery:action-permit:" + sha(permit) + ":permit")
            self.assertEqual(receipt["subject"]["actor"], self.trust.data["agent"])
            self.assertEqual(sha(raw), event["result"]["receipt_sha256"])
            found.append(receipt["request"]["transaction_id"])
        self.assertEqual(found, ["historical-work", "resumed-work"])

    def test_changed_receiver_selection_fails_with_original_pin(self):
        wrong = Trust(encode({**self.trust.data, "receiver": "another-receiver"}))
        with self.assertRaisesRegex(ValueError, "invalid receiver checkpoint"):
            read_journal(self.bundle / "journal.jsonl", wrong, self.pin)

    def test_caller_cannot_edit_the_selected_policy_or_key_in_place(self):
        snapshot = self.trust.data
        snapshot["recovery_authority"] = snapshot["initial_key"]
        snapshot["policy"]["allowed_output_names"].clear()
        self.assertNotEqual(self.trust.data["recovery_authority"], snapshot["recovery_authority"])
        self.assertTrue(self.trust.data["policy"]["allowed_output_names"])


if __name__ == "__main__":
    unittest.main()

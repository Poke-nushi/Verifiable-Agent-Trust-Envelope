"""Continue a signed journal produced by the original writer using public inputs only."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
import uuid
from unittest.mock import patch

from receiver import Receiver
from run_example import Example, RESUMED
from contract import VerificationUnavailable, unurl64, url64
from recovery import Trust, checkpoint, decode, encode, key_hash, read_journal, sha, signed, unb64


FIXTURE = Path(__file__).with_name("fixtures") / "journal-v1"


def journal_bytes(at, rows):
    return b"".join(encode({"index": i, "at": at, "kind": kind, "input": data, "result": result}) + b"\n"
                    for i, (kind, data, result) in enumerate(rows, 1))


class LegacyJournal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.trust = Trust((FIXTURE / "selection.json").read_bytes())
        cls.snapshot = decode((FIXTURE / "snapshot.json").read_bytes())
        cls.pins = cls.snapshot["checkpoints"]
        cls.lines = (FIXTURE / "journal.jsonl").read_bytes().splitlines()
        cls.events = {e["index"]: e for e in map(decode, cls.lines)}
        registered = cls.events[16]
        cls.approval_refs = {"grant_sha256": sha(registered["input"]["grant"].encode("ascii")),
                             "enrollment": registered["result"]["enrollment"]}

    def test_original_journal_preserves_results_and_identifies_missing_registration_evidence(self):
        result = read_journal(FIXTURE / "journal.jsonl", self.trust, self.pins["complete"], earlier=self.pins["before"])
        original = self.snapshot["replay"]
        initial, replacement = original["generations"]
        self.assertEqual(result, {
            **original,
            "journal_formats": [1],
            "generations": [initial, {**replacement, **self.approval_refs, "registration_status_evidence": "not_recorded"}],
        })

    def test_format_one_keeps_its_historical_non_ascii_rejection_records(self):
        # Format 1 could record these invalid signed inputs. A stricter format 2
        # input boundary must not reinterpret such retained rejection history.
        status = {"index": len(self.lines) + 1, "kind": "status", "at": self.events[len(self.lines)]["at"],
                  "input": {"status": "é"}, "result": {"outcome": "status_invalid"}}
        permit = {**self.events[25], "input": {**self.events[25]["input"], "permit": "é"},
                  "result": {"outcome": "runtime_possession_invalid"}}
        for records in (self.lines + [encode(status)], self.lines[:24] + [encode(permit)]):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "legacy.jsonl"
                raw = b"\n".join(records) + b"\n"
                path.write_bytes(raw)
                result = read_journal(path, self.trust, checkpoint(self.trust, len(records), sha(raw)))
                self.assertTrue(result["verified"])
                self.assertEqual(result["journal_formats"], [1])

    def test_inline_status_before_an_early_refusal_can_have_either_signature_result(self):
        # Reuse a consumed challenge. The same refusal can hide either an
        # adopted revocation or an invalid signature. A later notice distinguishes them.
        submit = self.events[3]
        original = self.events[5]["input"]["status"]
        message, signature = original.rsplit(".", 1)
        other = bytearray(unurl64(signature))
        other[0] ^= 1
        invalid = message + "." + url64(bytes(other))
        later = {"index": 6, "at": self.events[8]["at"], "kind": "status",
                 "input": {"status": self.events[8]["input"]["status"]}}
        for notice, expected in ((original, "key_revoked"), (invalid, "active")):
            hidden = {**submit, "index": 5, "at": self.events[5]["at"],
                      "input": {**submit["input"], "status": notice}, "result": {"outcome": "challenge_unavailable"}}
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "journal"
                for outcome in ("active", "key_revoked", "key_suspended"):
                    records = self.lines[:4] + [encode(hidden), encode({**later, "result": {"outcome": outcome}})]
                    raw = b"\n".join(records) + b"\n"
                    path.write_bytes(raw)
                    pin = checkpoint(self.trust, 6, sha(raw))
                    with patch("contract.OPENSSL", None):
                        with self.assertRaises(ValueError if outcome == "key_suspended" else VerificationUnavailable):
                            read_journal(path, self.trust, pin)
                    if outcome == expected:
                        self.assertTrue(read_journal(path, self.trust, pin)["verified"])
                    else:
                        with self.assertRaises(ValueError):
                            read_journal(path, self.trust, pin)

    def assert_replay(self, events, *, valid, trust=None):
        """Re-pin these synthetic bytes so that a digest mismatch cannot decide the case."""
        trust = trust or self.trust
        raw = b"".join(encode({**row, "index": i}) + b"\n" for i, row in enumerate(events, 1))
        pin = checkpoint(trust, len(events), sha(raw))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "journal"
            path.write_bytes(raw)
            with patch("contract.OPENSSL", None):
                with self.assertRaises(VerificationUnavailable if valid else ValueError):
                    read_journal(path, trust, pin)
            if valid:
                self.assertTrue(read_journal(path, trust, pin)["verified"])
            else:
                with patch("recovery.signed", side_effect=AssertionError("unexpected verifier call")):
                    with self.assertRaises(ValueError):
                        read_journal(path, trust, pin)

    def test_unexpired_stale_status_requires_a_surviving_earlier_higher_sequence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            e = Example(root, root / "keys")
            now = e.clock()
            opening = {"context": e.trust.digest, "store_id": e.receiver.anchor["store_id"], "boot": e.receiver.boot}
            high = e.notice("runtime", "active", 3)
            hidden = {"nonce": str(uuid.uuid4()), "public_key": e.pem("runtime"), "operation": RESUMED,
                      "proof": "", "permit": "", "status": high}
            rows = [("open", opening, {"outcome": "opened"}),
                    ("submit", hidden, {"outcome": "challenge_unavailable"}),
                    ("status", {"status": e.notice("runtime", "active", 1)}, {"outcome": "status_stale"})]
            events = list(map(decode, journal_bytes(now, rows).splitlines()))
            later = {**events[-1], "at": now + 1}
            for notice in (events[-1]["input"]["status"], e.notice("runtime", "active", 1)):
                later["input"] = {"status": notice}
                self.assert_replay(events + [later], valid=True, trust=e.trust)
                self.assert_replay(events + [{**later, "result": {"outcome": "active"}}], valid=False, trust=e.trust)
            # A higher sequence arriving later cannot explain the earlier refusal.
            fresh = {**events[1], "input": {**hidden, "status": e.notice("runtime", "active", 4)}}
            invalid = {**later, "input": {"status": high}, "result": {"outcome": "status_invalid"}}
            self.assert_replay(events + [fresh, invalid], valid=False, trust=e.trust)
            self.assert_replay(events + [{**later, "input": {"status": high}, "result": {"outcome": "active"}}],
                               valid=True, trust=e.trust)
            # Expiry alone explains a stale result. A subsequent fresh notice
            # need not exceed the sequence of a possibly invalid hidden lookup.
            hidden_bad = {**hidden, "status": e.notice("runtime", "active", 3, issuer="runtime")}
            expired = e.notice("runtime", "active", 1, issued_at=now - 60, expires_at=now)
            self.assert_replay([events[0], {**events[1], "input": hidden_bad},
                                {**events[2], "input": {"status": expired}},
                                {**later, "input": {"status": e.notice("runtime", "active", 2)},
                                 "result": {"outcome": "active"}}], valid=True, trust=e.trust)

    def test_same_notice_retains_one_signature_result_across_restart(self):
        first = self.events[1]
        later = self.events[8]
        active = {"at": later["at"], "kind": "status", "input": {"status": later["input"]["status"]},
                  "result": {"outcome": "active"}}
        invalid = {**active, "result": {"outcome": "status_invalid"}}
        restart = {**self.events[14], "input": {**self.events[14]["input"], "journal_format": 2}}
        for before, after in ((active, invalid), (invalid, active)):
            with self.subTest(first=before["result"]):
                self.assert_replay([first, before, restart, after], valid=False)
        # A future notice and a notice for a different key can be refused even
        # with a correct signature. Neither refusal fixes the signature as bad.
        future = {**invalid, "at": first["at"]}
        wrong_key = {**invalid, "kind": "source_status", "input": {**invalid["input"], "key": "0" * 64},
                     "result": {**invalid["result"], "event": 4}}
        self.assert_replay([first, future, restart, wrong_key, active], valid=True)
        message, signature = active["input"]["status"].rsplit(".", 1)
        changed = bytearray(unurl64(signature))
        changed[-1] ^= 1
        different = {**invalid, "input": {"status": message + "." + url64(bytes(changed))}}
        self.assert_replay([first, different, restart, active], valid=True)

    def test_approval_commits_the_earlier_revocation_even_after_restart(self):
        submit = self.events[3]
        hidden = {**submit, "at": self.events[5]["at"], "input": {**submit["input"], **self.events[5]["input"]},
                  "result": {"outcome": "challenge_unavailable"}}
        active = {"kind": "status", "at": self.events[8]["at"], "input": {"status": self.events[8]["input"]["status"]},
                  "result": {"outcome": "active"}}
        start = [self.events[1], hidden]
        registration = [self.events[i] for i in (14, 15, 16)]
        self.assert_replay(start + [active] + registration, valid=False)
        # An already authenticated active notice may also be repeated on
        # a spent challenge. That refusal says nothing about revocation.
        repeated = {**submit, "at": active["at"], "result": {"outcome": "challenge_unavailable"}}
        self.assert_replay([self.events[i] for i in (1, 2, 3, 4)] + [hidden, repeated] + registration, valid=True)
        restart = {**self.events[6], "at": active["at"], "input": {**self.events[6]["input"], "journal_format": 2}}
        for extension in ([], [restart]):
            with self.subTest(mixed=bool(extension)):
                prefix = start + registration + extension
                self.assert_replay(prefix + [active], valid=False)
                self.assert_replay(prefix + [{**active, "result": {"outcome": "key_revoked"}}], valid=True)

    def test_acceptance_excludes_an_earlier_hidden_revocation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            e = Example(root, root / "keys")
            active = e.publish_status("runtime", "active", 2)
            self.assertEqual(e.submit("runtime", RESUMED)["outcome"], "effect_observed")
            revoked = e.notice("runtime", "revoked", 1)
            self.assertEqual(e.receiver.notify(revoked)["outcome"], "key_revoked")
            e.publish_status("replacement", "active", 1)
            self.assertEqual(e.enroll(e.grant(revoked))["outcome"], "replacement_registered")
            # Keep the real receipts, proofs and approval. In format 1 the
            # submission includes the notice and registration has no lookup.
            path, _ = e.export("original")
            start, ticket, _, submit, _, _, challenge, _, recover = map(decode, path.read_bytes().splitlines())
            del start["input"]["journal_format"], submit["input"]["status_event"], recover["input"]["status_event"]
            submit["input"]["status"] = active
            hidden = {**submit, "input": {**submit["input"], "status": revoked},
                      "result": {"outcome": "challenge_unavailable"}}
            events = [start, hidden, ticket, submit, challenge, recover]
            self.assert_replay(events, valid=False, trust=e.trust)
            hidden["input"]["status"] = e.notice("runtime", "revoked", 1, issuer="runtime")
            recover["result"] = {"outcome": "confirmed_revocation_required"}
            self.assert_replay(events, valid=True, trust=e.trust)

    def test_first_revocation_can_be_unresolved_when_the_grant_verifies(self):
        # The approval is genuine but cites the second revocation. A failure
        # checking only the first cannot invalidate this recorded refusal.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            e = Example(root, root / "keys")
            opening = {"context": e.trust.digest, "store_id": e.receiver.anchor["store_id"], "boot": e.receiver.boot}
            first, second = (e.notice("runtime", "revoked", seq) for seq in (1, 2))
            hidden = {"nonce": str(uuid.uuid4()), "public_key": e.pem("runtime"), "operation": RESUMED,
                      "proof": "", "permit": "", "status": first}
            ticket = e.receiver.challenge("recovery")
            nonce, grant, key, proof = e.enrollment_input(ticket, e.grant(second))
            request = {"nonce": nonce, "grant": grant, "proof": proof, "public_key": key}
            rows = [("open", opening, {"outcome": "opened"}),
                    ("submit", hidden, {"outcome": "challenge_unavailable"}),
                    ("status", {"status": second}, {"outcome": "key_revoked"}),
                    ("challenge", {k: ticket[k] for k in ("nonce", "purpose", "boot")}, ticket),
                    ("recover", request, {"outcome": "recovery_approval_invalid"})]
            raw = journal_bytes(e.clock(), rows)
            path = root / "journal"
            path.write_bytes(raw)
            pin = checkpoint(e.trust, len(rows), sha(raw))

            def occasional(raw, *args):
                if raw == first:
                    raise VerificationUnavailable("timeout")
                return signed(raw, *args)

            with patch("recovery.signed", occasional), self.assertRaises(VerificationUnavailable):
                read_journal(path, e.trust, pin)
            self.assertTrue(read_journal(path, e.trust, pin)["verified"])

    def test_revocation_does_not_erase_possible_same_sequence_conflict(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            e = Example(root, root / "keys")
            store = e.receiver.anchor["store_id"]
            opening = {"context": e.trust.digest, "store_id": store, "boot": e.receiver.boot}
            unknown = {"nonce": str(uuid.uuid4()), "public_key": e.pem("runtime"), "operation": RESUMED,
                       "proof": "", "permit": "", "status": e.notice("runtime", "active", 1)}
            revoked = {"status": e.notice("runtime", "revoked", 1)}
            ticket = e.receiver.challenge("recovery")
            request = {"nonce": ticket["nonce"], "grant": "", "proof": "", "public_key": e.pem("replacement")}
            # Format 1 applied the inline status before discovering the missing
            # challenge. Revocation wins at notification, conflict bars recovery.
            rows = [("open", opening, {"outcome": "opened"}),
                    ("submit", unknown, {"outcome": "challenge_unavailable"}),
                    ("status", revoked, {"outcome": "key_revoked"}),
                    ("challenge", {k: ticket[k] for k in ("nonce", "purpose", "boot")}, ticket),
                    ("recover", request, {"outcome": "confirmed_revocation_required"})]
            raw = journal_bytes(e.clock(), rows)
            path = root / "historical.jsonl"
            path.write_bytes(raw)
            pin = checkpoint(e.trust, len(rows), sha(raw))
            with patch("contract.OPENSSL", None), self.assertRaises(VerificationUnavailable):
                read_journal(path, e.trust, pin)
            report = read_journal(path, e.trust, pin)
            self.assertEqual(len(report["generations"]), 1)
            self.assertEqual(report["generations"][0]["revocation_sha256"], sha(revoked["status"].encode()))
            again = e.receiver.challenge("recovery")
            second = {"kind": "challenge", "at": e.clock(), "result": again,
                      "input": {k: again[k] for k in ("nonce", "purpose", "boot")}}
            prefix = [*map(decode, raw.splitlines()), second]
            for reason in ("confirmed_revocation_required", "recovery_approval_invalid"):
                # Testing the grant would itself require a conflict-free revocation.
                retry = {"at": e.clock(), "kind": "recover", "input": {**request, "nonce": again["nonce"]},
                         "result": {"outcome": reason}}
                self.assert_replay(prefix + [retry], valid=reason == "confirmed_revocation_required", trust=e.trust)

    def test_old_format_keeps_its_effect_reference_rules(self):
        records = self.lines[:25] + [encode({**self.events[29], "index": 26}),
                                     encode({**self.events[26], "index": 27})]
        raw = b"\n".join(records) + b"\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "journal"
            path.write_bytes(raw)
            result = read_journal(path, self.trust, checkpoint(self.trust, len(records), sha(raw)))
            self.assertEqual(result["operations"], self.snapshot["replay"]["operations"])

    def restore(self, root, pin):
        # Use the original DDL and indexed values. The new receiver never generates the old rows.
        db = root / "receiver.sqlite3"
        sql = self.snapshot["sqlite"]
        indexed = {row["index"]: row for row in sql["indexed_rows"]}
        with closing(sqlite3.connect(db)) as c:
            c.executescript(sql["schema"])
            c.execute("INSERT INTO identity VALUES (?, ?)", sql["identity"])
            for index, raw in enumerate(self.lines[:pin["events"]], 1):
                row = indexed.get(index, {})
                c.execute("INSERT INTO journal VALUES (?, ?, ?, ?)",
                          (index, raw, row.get("recovery_slot"), row.get("accepted_operation")))
            c.commit()
        (root / "status").mkdir()
        earlier_files = root / "sandbox" / "historical-work"
        earlier_files.mkdir(parents=True)
        for name, content in self.events[4]["input"]["file_bytes"].items():
            (earlier_files / name).write_bytes(unb64(content))
        meta = db.stat()
        return {"store_id": sql["identity"][0], "selection_sha256": sql["identity"][1],
                "device": meta.st_dev, "inode": meta.st_ino}

    def open_at(self, root, anchor, index):
        # Reproduce the fixture's time and previously unissued challenge identifiers so
        # the archived signatures can drive the real API without any fixture private keys.
        event = self.events[index]
        with patch("receiver.uuid.uuid4", return_value=event["input"]["boot"]):
            return Receiver(root, self.trust, anchor, clock=lambda: event["at"])

    def issue(self, receiver, index):
        ticket = self.events[index]["result"]
        with patch("receiver.uuid.uuid4", return_value=ticket["nonce"]):
            self.assertEqual(receiver.challenge(ticket["purpose"]), ticket)

    def supply_status(self, root, index):
        req = self.events[index]["input"]
        (root / "status" / (key_hash(req["public_key"]) + ".jws")).write_text(req["status"], encoding="ascii")
        return {k: v for k, v in req.items() if k != "status"}

    def continue_store(self, prefix):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pin = self.pins[prefix]
            anchor = self.restore(root, pin)
            approval = self.events[16]["input"]
            action = self.supply_status(root, 25)
            if prefix == "before":
                receiver = self.open_at(root, anchor, 14)
                self.issue(receiver, 15)
                self.assertEqual(receiver.recover(**approval), self.events[16]["result"])
            receiver = self.open_at(root, anchor, 17)
            self.issue(receiver, 18)
            self.assertEqual(receiver.submit(**self.supply_status(root, 19))["outcome"], "key_revoked")
            self.issue(receiver, 24)
            archived_receipt = unb64(self.events[25]["result"]["admission_receipt"])
            self.assertEqual(receiver.submit(**action),
                             {**self.events[26]["result"], "receipt_sha256": sha(archived_receipt)})
            for item in action["operation"]["target"]["files"]:
                self.assertEqual((root / "sandbox" / "resumed-work" / item["name"]).read_bytes(),
                                 item["text"].encode("utf-8"))
            nonce = receiver.challenge("recovery")["nonce"]
            self.assertEqual(receiver.recover(**{**approval, "nonce": nonce})["outcome"],
                             "replacement_already_registered")
            journal = root / "mixed.jsonl"
            current = receiver.export(journal)
            verified = read_journal(journal, self.trust, current, earlier=pin)
            self.assertEqual(verified["journal_formats"], [1, 2])
            self.assertEqual(verified["operations"], self.snapshot["replay"]["operations"])
            initial, replacement = self.snapshot["replay"]["generations"]
            if prefix == "before":
                evidence = {"registration_status_evidence": "verified_active",
                            "registration_status_event": pin["events"] + 3}
            else:
                evidence = {"registration_status_evidence": "not_recorded"}
            self.assertEqual(verified["generations"], [initial, {**replacement, **self.approval_refs, **evidence}])

    def test_continue_before_registration(self):
        self.continue_store("before")

    def test_continue_after_registration(self):
        self.continue_store("registered")

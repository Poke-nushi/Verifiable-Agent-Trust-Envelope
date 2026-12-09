"""Continue a signed journal produced by the original writer using public inputs only."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from receiver import Receiver
from recovery import Trust, decode, key_hash, read_journal, sha, unb64


FIXTURE = Path(__file__).with_name("fixtures") / "journal-v1"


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

"""The maintainer sync updates identities only, within the current source tree."""

import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import sync_evaluator_pins as pins


class PinSyncTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        # Deliberately omit the runner, acquisition module and handoff package.
        files = {
            *pins.OUTPUTS, *pins.RECEIPT_SOURCES, *pins.S3_EXTRA,
            pins.RECEIPT + "recipient_example.py", pins.API + "_worker.py",
        }
        for name in files:
            target = self.root / name
            target.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(pins.ROOT / name, target)
        root = patch.object(pins, "ROOT", self.root)
        root.start()
        self.addCleanup(root.stop)

    def outputs(self):
        return {name: (self.root / name).read_bytes() for name in pins.OUTPUTS}

    def test_check_is_read_only_and_update_preserves_verdicts(self):
        self.assertEqual(pins.sync(check=True), [])
        before = self.outputs()
        rule = self.root / "scripts/_vate_conformance/receipt_rules.py"
        rule.write_bytes(rule.read_bytes() + b"\n")
        self.assertEqual(set(pins.sync(check=True)), pins.OUTPUTS)
        self.assertEqual(self.outputs(), before)
        self.assertEqual(set(pins.sync(check=False)), pins.OUTPUTS)
        self.assertEqual(pins.sync(check=True), [])
        after = self.outputs()
        examples = json.loads(before[pins.EXAMPLES])
        for example in examples["examples"]:
            example["assessment"]["source_files"] = json.loads(after[pins.PINS])["files"]
        self.assertEqual(examples, json.loads(after[pins.EXAMPLES]))

    def test_history_symlink_refuses_the_whole_update(self):
        archived = self.root / "reference/historical-runtime/archived"
        archived.parent.mkdir()
        target = self.root / pins.BRIDGE
        target.rename(archived)
        target.symlink_to(archived)
        rule = self.root / "scripts/_vate_conformance/json_codec.py"
        rule.write_bytes(rule.read_bytes() + b"\n")
        before = self.outputs()
        with self.assertRaisesRegex(ValueError, "without symlinks"):
            pins.sync(check=False)
        self.assertTrue(target.is_symlink())
        self.assertEqual(self.outputs(), before)

    def test_no_write_through_a_shared_inode(self):
        archived = self.root / "reference/historical-runtime/archived"
        archived.parent.mkdir()
        target = self.root / pins.PINS
        archived.hardlink_to(target)
        before = archived.read_bytes()
        rule = self.root / "scripts/_vate_conformance/contracts.py"
        rule.write_bytes(rule.read_bytes() + b"\n")
        pins.sync(check=False)
        self.assertNotEqual(target.read_bytes(), before)
        self.assertEqual(archived.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()

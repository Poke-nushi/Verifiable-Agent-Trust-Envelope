"""Focused local archive mutations; generates one small Inbox history, no server."""
from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import order_replay as replay_module
from order_replay import ROOT, replay
from recipient_inbox import CONTRACT, DELIVERY, PLAN, Engine, Inbox, encoded, raw_ref, sha


def write(path, value):
    path.write_bytes(encoded(value))


def load(path):
    return json.loads(path.read_bytes())


def projection(report, get, selected):
    return {"cutoff": report["selection"]["assessment_cutoff"],
            "selection": json.loads(selected)}


def fixture(root, selected, readback=b'{"order":"A"}'):
    root.mkdir()
    (root / "selection.json").write_bytes(selected)
    source = ROOT / "reference/request-binding/receiver-selection/deliveries/A"
    with closing(Inbox(root / "inbox.sqlite3", Engine(ROOT), create=True)) as box:
        basis = box.put(b"Synthetic local replay regression fixture.", "text/plain")
        choice = box.put(selected)
        plan = {"document_type": PLAN, "version": 1, "receiver_id": "test-receiver",
            "review_set_selected_at": "2026-11-27T09:00:00Z", "assessment_cutoff": "2026-11-27T09:01:00Z",
            "assessment_time": "2026-11-27T09:01:00Z", "inventory_state": "partial",
            "selection_basis_ref": choice, "collection_basis_ref": basis, "revision_basis_ref": None,
            "native_policy_refs": {"s3": None, "signature": None},
            "review_set": {"document_type": "receiver_review_set_design", "design_revision": 2,
                "review_set_id": "test-orders", "revision": 1, "namespace": "test-store",
                "population_basis_refs": [choice], "collection_scope": "receiver_selected_set_only", "requirements": []}}
        inputs = [("reports", "receipt_pair", "admission", (source / "admission-receipt.json").read_bytes()),
                  ("reports", "receipt_pair", "post", (source / "post-execution.json").read_bytes()),
                  ("merchant", "merchant_record", "readback", readback)]
        for revision, (entry, kind, slot, raw) in enumerate(inputs, 1):
            when = f"2026-11-27T09:0{revision}:00Z"
            box.receive(encoded({"document_type": DELIVERY, "version": 1, "event_id": f"event-{revision}",
                "entry_id": entry, "source_namespace": "test-store", "native_input_kind": kind,
                "received_at": when, "receipt_basis_ref": basis, "originals": {slot: box.put(raw)}}))
            plan.update(assessment_cutoff=when, assessment_time=when)
            if revision > 1:
                plan["revision_basis_ref"] = box.put(f"Delivery {revision}".encode(), "text/plain")
            state = box.run(box.prepare(encoded(plan))["run_id"])
            if state["status"] != "completed":
                raise AssertionError(state)
        box.export(state["run_id"], root / "export")


def remanifest(directory):
    files = {str(path.relative_to(directory)): {"raw_sha256": sha(path.read_bytes()), "byte_length": path.stat().st_size}
             for path in directory.rglob("*") if path.is_file() and path.name != "MANIFEST.json"}
    write(directory / "MANIFEST.json", {"contract": CONTRACT, "files": files})


def rewrite(directory, mutate):
    """Rehash an entire reference graph after a deliberate metadata mutation."""
    original = {path.name: path.read_bytes() for path in (directory / "objects").iterdir()}
    cache, rewritten = {}, {}

    def value(item):
        if isinstance(item, dict):
            if set(item) == {"path_base", "path", "media_type", "digest_basis", "digest", "byte_length"}:
                old = item["path"].split("/")[-1]
                if old not in cache:
                    raw = original[old]
                    try:
                        parsed = json.loads(raw)
                    except (ValueError, UnicodeError):
                        changed = raw
                    else:
                        mutated = deepcopy(parsed)
                        mutate(mutated)
                        mapped = value(mutated)
                        changed = encoded(mapped) if mapped != parsed else raw
                    cache[old] = changed
                    rewritten[sha(changed)] = changed
                return raw_ref(cache[old], item["media_type"])
            return {key: value(val) for key, val in item.items()}
        if isinstance(item, list):
            return [value(val) for val in item]
        return item

    for name in ("runs.json", "selection.json", "report.json"):
        document = load(directory / name)
        mutate(document)
        write(directory / name, value(document))
    for path in (directory / "objects").iterdir():
        path.unlink()
    for digest, raw in rewritten.items():
        (directory / "objects" / digest).write_bytes(raw)
    remanifest(directory)


class ReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="order-replay-test-")
        cls.root = Path(cls.temporary.name).resolve()
        cls.source = cls.root / "source"
        fixture(cls.source, encoded({"selected_order": "A"}))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        self.work = self.root / self._testMethodName
        self.work.mkdir()
        self.export = self.work / "export"
        shutil.copytree(self.source / "export", self.export)
        self.selection = self.work / "selection.json"
        shutil.copyfile(self.source / "selection.json", self.selection)
        self.output = self.work / "replay"

    def rejects(self, message):
        with self.assertRaisesRegex((ValueError, OSError), message):
            replay(self.export, self.selection, self.output, projection)
        self.assertFalse((self.output / "decisions.json").exists())

    def test_valid_and_no_clobber(self):
        rows = replay(self.export, self.selection, self.output, projection)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows, load(self.output / "decisions.json"))
        with self.assertRaisesRegex(ValueError, "already exists"):
            replay(self.export, self.selection, self.output, projection)
        self.assertEqual(rows, load(self.output / "decisions.json"))

    def test_selection_and_new_output_stay_outside_the_export(self):
        alias = self.export.with_name("EXPORT")
        folder = alias if alias.is_dir() and alias.samefile(self.export) else self.export
        with self.assertRaisesRegex(ValueError, "trusted selection must be outside"):
            replay(self.export, folder / "selection.json", self.output, projection)
        with self.assertRaisesRegex(ValueError, "output must be outside"):
            replay(self.export, self.selection, folder / "new" / "result", projection)
        self.assertFalse((self.export / "new").exists())
        self.assertFalse(self.output.exists())

    def test_delivered_readback_is_opaque_to_history_validation(self):
        def observe(report, get, selected):
            snapshot = json.loads(get(report["selection"]["submission_snapshot_ref"]))
            for entry in snapshot["entries"]:
                if entry["entry_id"] == "merchant":
                    return sha(get(entry["originals"]["readback"]["ref"]))
            return None

        for i, raw in enumerate((b"[]", b"invalid JSON", encoded({"document_type": DELIVERY}))):
            with self.subTest(raw=raw):
                folder = self.work / str(i)
                fixture(folder, encoded({"selected_order": "A"}), raw)
                rows = replay(folder / "export", folder / "selection.json", folder / "result", observe)
                self.assertEqual(rows, [None, None, sha(raw)])

    def test_manifest_bytes(self):
        with (self.export / "report.json").open("ab") as stream:
            stream.write(b" ")
        self.rejects("digest or length")

    def test_manifest_unsafe_path(self):
        manifest = load(self.export / "MANIFEST.json")
        manifest["files"]["../outside"] = {"raw_sha256": "0" * 64, "byte_length": 0}
        write(self.export / "MANIFEST.json", manifest)
        self.rejects("inventory")

    def test_unlisted_object(self):
        (self.export / "objects" / ("f" * 64)).write_bytes(b"unlisted")
        self.rejects("inventory")

    def test_symlink_trusted_input(self):
        self.selection.unlink()
        self.selection.symlink_to(self.source / "selection.json")
        self.rejects("symlink")

    def test_symlink_export(self):
        shutil.rmtree(self.export)
        self.export.symlink_to(self.source / "export", target_is_directory=True)
        self.rejects("symlink")

    def test_symlink_objects(self):
        shutil.rmtree(self.export / "objects")
        (self.export / "objects").symlink_to(self.source / "export/objects", target_is_directory=True)
        self.rejects("symlink")

    def test_symlink_object_file(self):
        path = next((self.export / "objects").iterdir())
        path.unlink()
        path.symlink_to(self.source / "export/objects" / path.name)
        self.rejects("unexpected export object")

    def test_incomplete_chain(self):
        chain = load(self.export / "runs.json")
        chain["runs"].pop()
        write(self.export / "runs.json", chain)
        remanifest(self.export)
        self.rejects("exactly three")

    def test_wrong_head(self):
        chain = load(self.export / "runs.json")
        chain["selected"] = chain["runs"][1]["run_id"]
        write(self.export / "runs.json", chain)
        remanifest(self.export)
        self.rejects("head")

    def test_missing_run_id_names_the_invalid_record(self):
        chain = load(self.export / "runs.json")
        del chain["runs"][0]["run_id"]
        write(self.export / "runs.json", chain)
        remanifest(self.export)
        self.rejects("runs.json: missing revision run_id")

    def test_wrong_source_engine(self):
        def mutate(value):
            if isinstance(value, dict) and "engine_identity" in value:
                value["engine_identity"]["inbox_source_sha256"] = "0" * 64
        rewrite(self.export, mutate)
        self.rejects("source engine")

    def test_broken_previous_link(self):
        def mutate(value):
            if isinstance(value, dict) and value.get("revision") == 2 and "previous_id" in value:
                value["previous_id"] = "another-run"
        rewrite(self.export, mutate)
        self.rejects("previous run")

    def test_wrong_snapshot_link(self):
        def mutate(value):
            if isinstance(value, dict) and value.get("document_type") == "submission_snapshot_design":
                value["snapshot_id"] = "another-snapshot"
        rewrite(self.export, mutate)
        self.rejects("snapshot differs")

    def test_altered_native_report_not_visible_to_projection(self):
        latest = load(self.export / "report.json")["selection_identity"]
        def mutate(value):
            if isinstance(value, dict) and value.get("selection_identity") == latest:
                value["diagnostics"].append({"unexpected": "changed without changing projected decision"})
        rewrite(self.export, mutate)
        self.rejects("native report differs")

    def test_trusted_selection_prevents_substituted_history(self):
        # All three revisions still have internally consistent hashes and reports;
        # a receiver retaining a different selection must reject this history.
        write(self.selection, {"selected_order": "B"})
        self.rejects("trusted receiver selection differs")

    def test_trusted_selection_inside_archive(self):
        self.selection = self.export / "selection.json"
        self.rejects("outside the export")

    def test_file_size_bound(self):
        with (self.export / "report.json").open("ab") as stream:
            stream.truncate(replay_module.MAX_FILE + 1)
        self.rejects("byte bound")


if __name__ == "__main__":
    unittest.main()

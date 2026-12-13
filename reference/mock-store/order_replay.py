"""Bounded detached replay of receiver-selected mock merchant histories."""
from copy import deepcopy
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "reference/recipient-inbox"))
from recipient_inbox import CONTRACT, DELIVERY, PLAN, REF_FIELDS, Engine, PROCESS_ENV, encoded, raw_ref, read_file, sha

MIB = 1024 * 1024
MAX_FILE = 8 * MIB
MAX_TOTAL = 32 * MIB
MAX_FILES = 128
TOP_FILES = {"MANIFEST.json", "selection.json", "report.json", "runs.json", "objects"}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def local_path(path):
    """Reject links before resolving; the caller must choose real local inputs."""
    need(".." not in Path(path).parts, "parent traversal in local path")
    path = Path(os.path.abspath(path))
    # macOS exposes its standard temporary directories through these system
    # aliases. Permit only these exact aliases, never links inside the input.
    if sys.platform == "darwin":
        for alias in ("tmp", "var"):
            prefix = Path("/" + alias)
            if prefix in path.parents and prefix.is_symlink() and os.readlink(prefix) == "private/" + alias:
                path = Path("/private") / path.relative_to("/")
                break
    for part in (path, *path.parents):
        need(not part.is_symlink(), "symlink in local path: " + str(part))
    return path


def within_directory(path, directory):
    """Check existing ancestors by identity before creating any missing output directories."""
    return any(part.is_dir() and directory.samefile(part) for part in (path, *path.parents))


def without_duration(report):
    value = deepcopy(report)
    duration = value["usage"].pop("elapsed_milliseconds")
    need(type(duration) is int and duration >= 0, "invalid measured execution duration")
    return encoded(value)


def referenced_paths(metadata):
    """Walk Inbox metadata only. Delivered originals are opaque bytes."""
    if isinstance(metadata, dict):
        if metadata.keys() == REF_FIELDS:
            yield metadata["path"]
        else:
            for item in metadata.values():
                yield from referenced_paths(item)
    elif isinstance(metadata, list):
        for item in metadata:
            yield from referenced_paths(item)


def replay(export: Path, selection_path: Path, output: Path, project, *, revisions=3, retained_runs=None):
    """Recompute native reports, then call the sample's order projection.

    The selection file is a separately retained receiver input, not a file
    chosen by the archive. Manifest hashes establish local integrity only.
    """
    export, selection_path, output = map(local_path, (export, selection_path, output))
    need(export.is_dir(), "expected a local export directory")
    need(not output.exists(), "replay output already exists")
    need(not within_directory(output, export), "output must be outside the export")
    need(not within_directory(selection_path, export), "trusted selection must be outside the export")
    selected_raw = read_file(selection_path, MIB)
    engine = Engine(ROOT)
    v = engine.validation
    v.decode(selected_raw)
    names = {p.name for p in export.iterdir()}
    need(names == TOP_FILES, "unexpected export layout")
    objects = local_path(export / "objects")
    need(objects.is_dir(), "expected an objects directory")
    manifest = v.decode(read_file(export / "MANIFEST.json", MIB))
    v.exact(manifest, ("contract", "files"))
    need(manifest["contract"] == CONTRACT and type(manifest["files"]) is dict,
         "unknown export manifest contract")
    records = manifest["files"]
    need(len(records) <= MAX_FILES, "export file count bound")
    actual = names - {"objects", "MANIFEST.json"}
    for path in objects.iterdir():
        need(len(actual) < MAX_FILES, "export file count bound")
        need(path.is_file() and not path.is_symlink() and len(path.name) == 64
             and all(c in "0123456789abcdef" for c in path.name), "unexpected export object")
        actual.add("objects/" + path.name)
    # Compare inventory before joining any manifest-controlled path.
    need(set(records) == actual, "manifest file inventory differs")
    data, total = {}, 0
    for name in sorted(actual):
        raw = read_file(export / name, MAX_FILE)
        total += len(raw)
        need(total <= MAX_TOTAL, "export total byte bound")
        recorded = records[name]
        need(type(recorded) is dict and type(recorded.get("byte_length")) is int
             and recorded == {"raw_sha256": sha(raw), "byte_length": len(raw)},
             "manifest digest or length differs: " + name)
        if name.startswith("objects/"):
            need(name == "objects/" + sha(raw), "object filename differs from raw digest")
        data[name] = raw

    used = set()

    def get(ref):
        v.ref_shape(ref, MAX_FILE)
        name = ref["path"]
        need(ref["path_base"] == "inbox" and name.startswith("objects/")
             and name in data, "reference is not a manifested local object")
        raw = data[name]
        need(ref == raw_ref(raw, ref["media_type"]), "reference differs from object bytes")
        used.add(name)
        return raw

    def obj(ref):
        need(ref["media_type"] == "application/json", "expected JSON metadata reference")
        return v.decode(get(ref), 64)

    chain = v.decode(data["runs.json"])
    v.exact(chain, ("contract", "runs", "selected"))
    need(type(revisions) is int and revisions in (2, 3), "unsupported mock-store revision count")
    need(chain["contract"] == CONTRACT and type(chain["runs"]) is list
         and len(chain["runs"]) == revisions, "expected exactly " + {2: "two", 3: "three"}[revisions] + " revisions")
    for row in chain["runs"]:
        need(isinstance(row, dict) and "run_id" in row, "runs.json: missing revision run_id")
        v.exact(row, ("run_id", "status", "job_ref", "result_ref"))
    if retained_runs is not None:
        need(type(retained_runs) is list and len(retained_runs) == 2
             and encoded(chain["runs"][-2:]) == encoded(retained_runs), "receiver's retained Inbox history differs")
    need(chain["selected"] == chain["runs"][0]["run_id"], "selected run is not the exported head")
    jobs, seen_ids, previous = [], set(), None
    for revision, row in enumerate(reversed(chain["runs"]), 1):
        job, result = obj(row["job_ref"]), obj(row["result_ref"])
        v.exact(job, ("contract", "run_id", "stream_id", "previous_id", "revision", "receiver_id",
                     "namespace", "max_delivery_sequence", "plan_ref", "review_set_ref", "snapshot_ref",
                     "selection_ref", "source_root", "engine_identity", "assets"))
        v.exact(result, ("status", "report_ref", "stdout_ref", "stderr_ref", "returncode", "errors"))
        need(job["contract"] == CONTRACT and job["engine_identity"] == engine.identity,
             "wrong source engine or runtime")
        v.label(job["run_id"])
        need(row["run_id"] == job["run_id"] and job["run_id"] not in seen_ids, "duplicate or wrong run id")
        seen_ids.add(job["run_id"])
        need(type(job["revision"]) is int and job["revision"] == revision
             and type(job["max_delivery_sequence"]) is int and job["max_delivery_sequence"] == revision,
             "noncontiguous sample revision or delivery sequence")
        need(row["status"] == result["status"] == "completed" and type(result["returncode"]) is int
             and result["returncode"] == 0 and result["errors"] == [], "revision did not complete successfully")
        need(job["previous_id"] == (previous["job"]["run_id"] if previous else None), "broken previous run link")
        get(result["stdout_ref"]); get(result["stderr_ref"])
        need(type(job["assets"]) is list and len(job["assets"]) <= MAX_FILES, "asset inventory bound")
        asset_paths = []
        for ref in job["assets"]:
            get(ref)
            asset_paths.append(ref["path"])
        need(len(asset_paths) == len(set(asset_paths)), "duplicate job asset")
        plan, selection = obj(job["plan_ref"]), obj(job["selection_ref"])
        review, snapshot = obj(job["review_set_ref"]), obj(job["snapshot_ref"])
        report = obj(result["report_ref"])
        for key in ("plan_ref", "selection_ref", "review_set_ref", "snapshot_ref"):
            need(job[key]["path"] in asset_paths, "job metadata is absent from assets")
        v.exact(plan, ("document_type", "version", "receiver_id", "review_set", "review_set_selected_at",
                       "assessment_cutoff", "assessment_time", "inventory_state", "collection_basis_ref",
                       "selection_basis_ref", "native_policy_refs", "revision_basis_ref"))
        need(plan["document_type"] == PLAN and type(plan["version"]) is int and plan["version"] == 1,
             "unexpected source plan")
        need(plan["native_policy_refs"] == {"s3": None, "signature": None}, "unexpected native sample policy")
        v.review_shape(plan["review_set"])
        need(plan["review_set"]["revision"] == 1, "plan is not a revision-1 template")
        expected_selection = {"document_type": "receiver_selection_design", "design_revision": 2,
            "receiver_id": plan["receiver_id"], "review_set_selected_at": plan["review_set_selected_at"],
            "snapshot_selected_at": plan["assessment_time"], "assessment_time": plan["assessment_time"],
            "assessment_cutoff": plan["assessment_cutoff"], "review_set_ref": job["review_set_ref"],
            "submission_snapshot_ref": job["snapshot_ref"], "selection_basis_ref": plan["selection_basis_ref"],
            "native_policy_refs": plan["native_policy_refs"]}
        need(selection == expected_selection, "selection does not match prepared plan and snapshot")
        need(get(selection["selection_basis_ref"]) == selected_raw, "trusted receiver selection differs")
        stream = sha(encoded([plan["receiver_id"], review["namespace"], review["review_set_id"]]))
        need(job["stream_id"] == stream and job["receiver_id"] == plan["receiver_id"]
             and job["namespace"] == review["namespace"], "job stream identity differs")
        expected_review = deepcopy(plan["review_set"])
        expected_previous = None
        if previous:
            expected_previous = {"previous_report_ref": previous["result"]["report_ref"],
                "previous_review_set_ref": previous["job"]["review_set_ref"],
                "revision_basis_ref": plan["revision_basis_ref"]}
            expected_review.update(revision=revision, **expected_previous)
            need(plan["revision_basis_ref"] is not None, "missing revision basis")
            get(plan["revision_basis_ref"])
            old_plan = previous["plan"]
            need(all(plan[key] == old_plan[key] for key in plan
                     if key not in {"assessment_cutoff", "assessment_time", "revision_basis_ref"}),
                 "receiver plan changed within sample history")
            need(v.stamp(plan["assessment_cutoff"]) > v.stamp(old_plan["assessment_cutoff"])
                 and v.stamp(plan["assessment_time"]) > v.stamp(old_plan["assessment_time"]),
                 "revision times are not chronological")
        else:
            need(plan["revision_basis_ref"] is None, "first revision has a previous basis")
        need(review == expected_review and report["previous"] == expected_previous, "broken review/report history refs")
        cutoff, assessed = v.stamp(plan["assessment_cutoff"]), v.stamp(plan["assessment_time"])
        v.snapshot_shape(snapshot, cutoff, assessed)
        need(snapshot["snapshot_id"] == job["run_id"] and snapshot["inventory_state"] == plan["inventory_state"]
             and snapshot["collection_basis_ref"] == plan["collection_basis_ref"], "snapshot differs from job/plan")
        need(report.get("selection") == selection and report.get("selection_identity") == v.identity(get(job["selection_ref"]))
             and report.get("review_set_identity") == v.identity(get(job["review_set_ref"]))
             and report.get("submission_snapshot_identity") == v.identity(get(job["snapshot_ref"])),
             "report input identities differ")
        need(report.get("review_set_status") == "selected_empty" and report.get("requirements") == []
             and report.get("invocation_errors") is False, "unexpected sample inventory review")
        # Inbox collects refs from the plan, review and snapshot, then adds the
        # intake events. Never interpret merchant-provided bytes as intake metadata.
        source_paths = set(referenced_paths([plan, review, snapshot, selection]))
        source_paths.update(job[k]["path"] for k in ("plan_ref", "review_set_ref", "snapshot_ref", "selection_ref"))
        need(source_paths <= set(asset_paths), "source reference missing from job assets")
        event_paths = set(asset_paths) - source_paths
        if previous:
            # A later original can repeat the exact bytes of an earlier intake event.
            event_paths.update(previous["event_paths"])
        deliveries = [(ref, obj(ref)) for ref in job["assets"] if ref["path"] in event_paths]
        need(len(deliveries) == revision and all(e.get("document_type") == DELIVERY for _, e in deliveries),
             "delivery history does not match revision")
        slots, event_ids = {}, set()
        for _, event in deliveries:
            v.exact(event, ("document_type", "version", "source_namespace", "event_id", "entry_id",
                            "native_input_kind", "received_at", "receipt_basis_ref", "originals"))
            need(event["source_namespace"] == job["namespace"] and type(event["version"]) is int and event["version"] == 1,
                 "delivery namespace or version differs")
            v.label(event["event_id"])
            need(event["event_id"] not in event_ids, "duplicate delivery event id")
            event_ids.add(event["event_id"])
            need(type(event["originals"]) is dict and len(event["originals"]) == 1,
                 "sample requires one original per delivery")
            for name, ref in event["originals"].items():
                get(ref)
                key = (event["entry_id"], name)
                need(key not in slots, "duplicate delivered slot")
                slots[key] = (event, ref)
        found = set()
        for entry in snapshot["entries"]:
            need("detached_proofs" not in entry, "sample does not use detached proofs")
            for name, observation in entry["originals"].items():
                if observation is None:
                    continue
                key = (entry["entry_id"], name)
                need(key in slots, "snapshot slot has no delivery")
                event, ref = slots[key]
                expected = {"ref": ref, "received_at": event["received_at"],
                    "receipt_basis_ref": event["receipt_basis_ref"],
                    "cutoff_membership": "included" if v.stamp(event["received_at"]) <= cutoff else "after"}
                need(observation == expected and entry["native_input_kind"] == event["native_input_kind"]
                     and entry["source_namespace"] == event["source_namespace"],
                     "snapshot differs from received originals")
                found.add(key)
        need(found == set(slots) and len(slots) == revision, "sample delivery/snapshot inventory differs")
        actual_events = {ref["path"] for ref, _ in deliveries}
        if previous:
            need(previous["event_paths"] < actual_events, "earlier deliveries were replaced")
        current = {"job": job, "result": result, "plan": plan, "report": report, "event_paths": actual_events}
        jobs.append(current)
        previous = current
    need(data["selection.json"] == get(jobs[-1]["job"]["selection_ref"])
         and data["report.json"] == get(jobs[-1]["result"]["report_ref"]), "top-level head files differ")
    need(used == {name for name in data if name.startswith("objects/")}, "unreferenced export object")

    # Re-evaluate an immutable private copy of validated bytes, so later edits
    # or links in the supplied export cannot redirect the native reader.
    output.mkdir(parents=True, exist_ok=False)
    decisions = []
    with tempfile.TemporaryDirectory(prefix="mock-order-replay-") as temporary:
        base = Path(temporary).resolve()
        (base / "objects").mkdir()
        for name in used:
            with (base / name).open("xb") as stream:
                stream.write(data[name])
        for revision, saved in enumerate(jobs, 1):
            report_path = output / f"revision-{revision}-inbox-report.json"
            subprocess.run([sys.executable, "-B", str(ROOT / "reference/required-records/required_records.py"),
                "--selection", str(base / saved["job"]["selection_ref"]["path"]),
                "--base", "inbox=" + str(base), "--source-root", str(ROOT), "--output", str(report_path)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                env=PROCESS_ENV, timeout=90, check=True)
            current = v.decode(read_file(report_path, MAX_FILE), 64)
            need(without_duration(saved["report"]) == without_duration(current),
                 "recomputed native report differs beyond measured execution duration")
            decisions.append(project(current, get, selected_raw))
    engine.check()
    with (output / "decisions.json").open("xb") as stream:
        stream.write(encoded(decisions) + b"\n")
    return decisions

"""Select CI jobs from the merge diff and verify their results independently."""

from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
STATUS = {"status-supported", "status-unsupported"}
MUSUBI = {"musubi-receiving", "musubi-acceptance"}
EXTERNAL = MUSUBI | {"adc-fixed-pack", "amep-handoff", "a2a-purchase", "dps"}
LOCAL = {"core", "authority", "receipts", "purchase", "planned-migration", "runtime-handoff",
         "node", "revocation", "receiving-examples", "nenrin", "a2a-replay"}
LINUX = LOCAL | EXTERNAL | STATUS | {"archives", "npm-audit"}
JOBS = LINUX | {"macos-platform"}

# Small, frequently edited examples. Keep the tests of direct consumers together.
ORDER_CONSUMERS = ("test_order_handoff.py", "test_lookup_handoff.py",
                   "test_approved_order.py", "test_supplier_change.py")
FOCUS = {
    "orders": ("mock-store", ORDER_CONSUMERS),
    "folders": ("request-binding", ("test_folder_sharing.py", "test_folder_reauthorization.py")),
    "reauthorization": ("mock-store", ("test_purchase_reauthorization.py", *ORDER_CONSUMERS)),
}
FAST = {
    "mock-store/order_handoff.py": "orders",
    "mock-store/run_handoff.py": "orders",
    "mock-store/lookup_desk.py": "orders",
    "mock-store/run_lookup_handoff.py": "orders",
    "mock-store/run_approved_order.py": "orders",
    "mock-store/supplier_change.py": "orders",
    "mock-store/run_supplier_change.py": "orders",
    "request-binding/folder_distribution.py": "folders",
    "request-binding/folder_sharing.py": "folders",
    "request-binding/purchase_reauthorization.py": "reauthorization",
    "mock-store/run_reauthorization.py": "reauthorization",
}
for group, (folder, names) in FOCUS.items():
    for name in names:
        # A test shared by two groups needs only one group on a test-only edit.
        FAST.setdefault(f"{folder}/{name}", group)

PROSE = {
    "README.md", "FAQ.md", "ROADMAP.md", "CONTRIBUTING.md", "SECURITY.md",
    "reference/mock-store/README.md", "reference/mock-store/ORDER-HANDOFF.md",
    "reference/mock-store/APPROVED-ORDER.md", "reference/mock-store/SUPPLIER-CHANGE.md",
    "reference/receiver-authority-selection/README.md", "reference/receiver-authority-selection/COMPARISON.md",
    "reference/unused-expiry-handoff/README.md", "reference/unused-expiry-handoff/COMPARISON.md",
    "reference/attenuation-control/README.md", "reference/attenuation-control/COMPARISON.md",
    "reference/mock-store/LOOKUP-HANDOFF.md", "reference/request-binding/README.md",
    "reference/request-binding/FOLDER-SHARING.md", "reference/request-binding/ENTRYPOINTS.md",
    "reference/request-binding/PURCHASE-REAUTHORIZATION.md", "reference/authority-keychain/README.md",
}
MAC_PATHS = {
    "paths": {"scripts/test_corpus_references.py", "scripts/_vate_conformance/artifact_access.py",
              "scripts/_vate_conformance/corpus.py", "scripts/_vate_conformance/publication.py",
              "reference/request-binding/test_runner_binding.py", "reference/request-binding/runner_binding.py"},
    "orders": {"scripts/check_relocated_orders.sh", "reference/mock-store/order_replay.py",
               "reference/mock-store/test_order_replay.py", "reference/mock-store/run_issuer_trial.py",
               "reference/mock-store/order_report_issuer.py"},
    "keychain": {"reference/planned-migration/run_native.py", "reference/authority-issuer/run_native.py",
                 "reference/authority-issuer/run_lifecycle.py"},
    "recovery": {"reference/runtime-key-recovery/receiver.py"},
}


def platform_checks(paths):
    if set(paths) & {".github/workflows/macos-platform.yml", "scripts/run_ci_tests.py"}:
        return set(MAC_PATHS)
    checks = {key for key, triggers in MAC_PATHS.items() if triggers.intersection(paths)}
    if any(path.startswith("reference/authority-keychain/") and path not in PROSE for path in paths):
        checks.add("keychain")
    return checks


# The group on the right includes consumers outside the changed directory.
SHARED = {"core", "authority", "receipts", "purchase", "runtime-handoff", "planned-migration",
          "receiving-examples", "a2a-replay", "nenrin", "node"}
REFERENCE = {
    "a2a-admission-replay": {"a2a-replay"},
    "a2a-metadata-adapter-demo": {"core", "node"},
    "a2a-task-evidence-purchase": {"a2a-purchase"},
    "adc-verifier": {"adc-fixed-pack", "core"},
    "amep": {"amep-handoff"},
    "attenuation-control": {"core", "authority", "node"},
    "unused-expiry-handoff": {"core", "authority", "node"},
    "execution-evidence-demo": SHARED,
    "historical-runtime": SHARED,
    "http-verifier-demo": {"core"},
    "minimal-al2-demo": SHARED,
    "mock-store": {"purchase"},
    "musubi-set2-receiving-sample": MUSUBI,
    "nenrin-s3-crosswalk-example": {"nenrin"},
    "planned-migration": {"planned-migration"},
    "post-admission-revocation-sample": STATUS,
    "quickstart-demo": {"core"},
    "receiver-authority-selection": {"core", "receipts", "node"},
    "recipient-inbox": {"receipts", "purchase", "receiving-examples", "musubi-receiving"},
    "request-binding": {"authority", "planned-migration", "purchase", "core"},
    "runtime-handoff-delayed-ticket": {"runtime-handoff", "amep-handoff"},
    "runtime-handoff-sample": {"runtime-handoff", "adc-fixed-pack", "amep-handoff"},
    "runtime-key-recovery": STATUS,
    "runtime-support": SHARED,
    "shared-budget-examples": {"purchase"},
    "vate-verifier-core": SHARED,
    "border-receiving-cli": {"node"},
}
for folder in ("authority-issuer", "authority-keychain", "authority-updates", "caller-authority", "runtime-jwt"):
    REFERENCE[folder] = {"authority", "planned-migration"}
for folder in ("acs-log-reader", "authzen-receipt-vectors", "restoration-rb-receiving",
               "uibc-receiving-example", "uibc-v03-receiving-example", "x402-mcp-receiving"):
    REFERENCE[folder] = {"receiving-examples"}
for folder in ("receipt-linkage-example", "recipient-assessment", "recipient-jcs-signature-authority",
               "recipient-signature-authority", "required-records", "s3-observation-example"):
    REFERENCE[folder] = {"receipts", "purchase", "receiving-examples", "a2a-replay", "nenrin"}

REFERENCE["recipient-assessment"].update({"core", "node"})

SPECIAL = {
    "reference/post-admission-revocation-sample/fixtures/ml-dsa-65/known-answer.json":
        STATUS | {"receiving-examples", "core", "receipts", "node"},
    ".github/workflows/receiving-examples.yml": {"receiving-examples"},
    ".github/workflows/agentic-datacenter-verifier.yml": {"adc-fixed-pack"},
    ".github/workflows/nenrin-s3-crosswalk.yml": {"nenrin"},
    ".github/workflows/macos-platform.yml": {"macos-platform"},
    "scripts/check_workflows.sh": set(),  # actionlint runs in the common job
    "scripts/check_relocated_orders.sh": {"purchase"},
    "scripts/check_npm_audit.py": {"npm-audit"},
    "scripts/check_musubi_sample.py": MUSUBI,
    "scripts/prepare_musubi_acceptance_tests.py": MUSUBI,
    "scripts/test_prepare_musubi_acceptance_tests.py": MUSUBI,
    "scripts/check_post_admission_revocation_sample.py": STATUS,
    "scripts/check_runtime_handoff_sample.py": {"runtime-handoff", "core"},
    "scripts/test_check_runtime_handoff_sample.py": {"runtime-handoff", "core"},
    "scripts/sync_runtime_handoff_sample.py": {"runtime-handoff", "core"},
    "scripts/runtime_handoff_inventory.json": {"runtime-handoff", "core"},
    "CHANGELOG.md": {"core"},
    ".github/FUNDING.yml": set(),
    "scripts/check_repo.py": {"core"},
    "scripts/check_repo_strict.py": {"core"},
    "scripts/check_runner_structure.py": {"core"},
    "scripts/sync_evaluator_pins.py": SHARED,
    "reference/request-binding/parity_vectors.py": {"node", "authority"},
}
MANUAL = {
    "linux": LINUX,
    "release": JOBS,
    "macos": {"macos-platform"},
    "external": EXTERNAL | {"nenrin", "a2a-replay", "receiving-examples"},
    "status": STATUS,
    "core": {"core", "node"},
    "orders": {"purchase"},
    "authority": {"authority", "planned-migration", "runtime-handoff"},
}


# Additional consumers of data or code outside their own directory.
CONSUMERS = {
    "reference/caller-authority/": {"purchase"},
    "reference/runtime-jwt/": {"purchase"},
    "reference/request-binding/request_binding.py": {"node", "a2a-replay"},
    "reference/request-binding/runner_binding.py": {"node"},
    "reference/request-binding/receiver-selection": {"node", "a2a-replay"},
    "reference/authzen-receipt-vectors/cases/": {"amep-handoff"},
    "reference/post-admission-revocation-sample/sample/": {"receiving-examples"},
    "reference/recipient-assessment/": {"a2a-purchase", "adc-fixed-pack"},
    "reference/receipt-linkage-example/": {"a2a-purchase"},
    "reference/vate-verifier-core/": {"a2a-purchase"},
    "examples/a2a/": {"node"},
    "examples/receipts/": {"a2a-purchase"},
}


def affected(path):
    if path in PROSE:
        return set()
    if path in SPECIAL:
        return SPECIAL[path]
    if path.startswith("reference/"):
        return REFERENCE.get(path.split("/")[1], LINUX)
    if path.startswith(("docs/interop/horizon51-set2-replay/", "docs/interop/horizon51-set2-audit-receiving/")):
        return {"musubi-receiving"}
    if path.startswith("docs/interop/dps-scitt-refund/"):
        return {"dps"}
    if path.startswith(("packages/", "types/")) or path in {"package.json", "package-lock.json", "tsconfig.base.json"}:
        jobs = {"node", "purchase", "receipts", "core"}
        if path.endswith(("/package.json", "/package-lock.json")) or path in {"package.json", "package-lock.json"}:
            jobs.add("npm-audit")
        return jobs
    if path.startswith(("scripts/_vate_conformance/", "schemas/", "conformance/", "registries/")) or path in {
        "scripts/vate_inputs.py", "scripts/vate_conformance.py"
    }:
        return SHARED
    if path.startswith(("examples/", "docs/", "policies/", "scripts/test_")):
        return {"core"}
    # Includes changes to the shared workflow, the planner, and new directories.
    return LINUX


WORKFLOW = ".github/workflows/ci.yml"


def workflow_changes(before, after):
    """Only narrow edits confined to existing, independent job steps.

    Compare literal sections, leaving workflow syntax validation to actionlint.
    New jobs, shared controls, YAML anchors and unfamiliar layouts go broad.
    """
    def sections(text):
        header, marker, body = text.partition("\njobs:\n")
        if not marker or re.search(r"^\S", body, re.M):
            return None
        parts = re.split(r"^  ([a-z0-9-]+):\n", body, flags=re.M)
        if parts[0] or len(parts[1::2]) != len(set(parts[1::2])):
            return None
        return header, dict(zip(parts[1::2], parts[2::2]))

    left, right = sections(before), sections(after)
    if not left or not right or left[0] != right[0] or left[1].keys() != right[1].keys():
        return LINUX
    changed = {name for name, job in right[1].items() if left[1][name] != job}
    if not changed or not changed <= LINUX:
        return LINUX
    for name in changed:
        old, new = left[1][name], right[1][name]
        if ("    steps:\n" not in old or "    steps:\n" not in new
                or old.partition("    steps:\n")[0] != new.partition("    steps:\n")[0]
                or re.search(r"(?:^|\s)&[A-Za-z]", old + new)):
            return LINUX
    return changed


def plan(event, scope="", paths=(), workflow_jobs=None):
    if event == "workflow_dispatch":
        return MANUAL[scope], set()
    if event == "schedule":
        return LOCAL | {"npm-audit", "archives"}, set()
    if event == "push":
        return set(), set()
    if event != "pull_request":
        raise ValueError(f"unexpected event {event!r}")
    inventory = json.loads((ROOT / "scripts/runtime_handoff_inventory.json").read_text())
    sources = set(inventory["original_files"]) | set(inventory["added_files"])
    jobs, focus = set(), set()
    for path in paths:
        relative = path.removeprefix("reference/")
        if path == WORKFLOW and workflow_jobs:
            jobs.update(workflow_jobs)
        elif path.startswith("reference/") and relative in FAST:
            focus.add(FAST[relative])
        else:
            jobs.update(affected(path))
        for prefix, extra in CONSUMERS.items():
            if path.startswith(prefix):
                jobs.update(extra)
        if path in sources:
            jobs.add("runtime-handoff")
    if platform_checks(paths):
        jobs.add("macos-platform")
    if "purchase" in jobs:
        focus -= {"orders", "reauthorization"}
    if jobs & {"authority", "core"}:
        focus.discard("folders")
    return jobs, focus


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def changed_paths():
    # Checkout the test merge with both parents. No API pagination or rename heuristics.
    parents = git("rev-list", "--parents", "-n", "1", "HEAD").decode().split()
    if len(parents) != 3 or parents[0] != os.environ["GITHUB_SHA"] or parents[2] != os.environ["PR_HEAD"]:
        raise ValueError("expected a test merge with the PR head as second parent")
    # The first parent of the actual merge is the base for both comparisons.
    try:
        git("diff", "--check", "HEAD^1", "HEAD")
    except subprocess.CalledProcessError as error:
        for line in error.output.decode(errors="replace").splitlines():
            print("git diff --check:", line, file=sys.stderr)
        raise
    raw = git("diff", "--no-renames", "--name-only", "-z", "HEAD^1", "HEAD")
    return [os.fsdecode(item) for item in raw.split(b"\0") if item]


def verify(needs, jobs, focus, mac=()):
    if set(needs) != JOBS | {"plan"} or not jobs <= JOBS or not focus <= FOCUS.keys():
        raise ValueError("unexpected or missing jobs in CI plan")
    expected = {"groups": sorted(jobs), "focus": sorted(focus), "mac": sorted(mac)}
    outputs = needs["plan"]["outputs"]
    if outputs.get("tests") != "passed" or outputs.get("smoke") != "passed":
        raise ValueError("missing common checks")
    if focus and outputs.get("focused") != "passed":
        raise ValueError("missing focused tests")
    for key, value in expected.items():
        if json.loads(outputs[key]) != value:
            raise ValueError(f"incorrect {key} selection")
    for name, job in needs.items():
        required = "success" if name in jobs or name == "plan" else "skipped"
        if job["result"] != required:
            raise ValueError(f"{name}: expected {required}, got {job['result']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("select", "verify"))
    args = parser.parse_args()
    event = os.environ["GITHUB_EVENT_NAME"]
    paths = changed_paths() if event == "pull_request" else []
    workflow_jobs = None
    if WORKFLOW in paths:
        workflow_jobs = workflow_changes(git("show", f"HEAD^1:{WORKFLOW}").decode(),
                                         git("show", f"HEAD:{WORKFLOW}").decode())
    jobs, focus = plan(event, os.environ.get("SCOPE", ""), paths, workflow_jobs)
    mac = platform_checks(paths) if event == "pull_request" else (set(MAC_PATHS) if "macos-platform" in jobs else set())
    if args.command == "verify":
        verify(json.loads(os.environ["CI_NEEDS"]), jobs, focus, mac)
        return

    if not jobs <= JOBS or not focus <= FOCUS.keys():
        raise ValueError("unregistered check")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        print("### CI selection", file=summary)
        print("Always run the registered CI tests, source sync, quickstart and report checks.", file=summary)
        print("\nSelected:", ", ".join(sorted(jobs | focus)) or "common checks only", file=summary)
        print("\nOmitted:", ", ".join(sorted(JOBS - jobs)), file=summary)
        print("\nTrigger:", event, os.environ.get("SCOPE", ""), file=summary)
        if paths:
            print("\nChanged paths (first 50 of %d)\n" % len(paths), file=summary)
            for path in paths[:50]:
                targets, local = plan(event, paths=[path], workflow_jobs=workflow_jobs)
                print("    " + ascii(path), "->", ", ".join(sorted(targets | local)) or "common", file=summary)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print("mac=" + json.dumps(sorted(mac)), file=output)
        print("groups=" + json.dumps(sorted(jobs)), file=output)
        print("focus=" + json.dumps(sorted(focus)), file=output)


if __name__ == "__main__":
    main()

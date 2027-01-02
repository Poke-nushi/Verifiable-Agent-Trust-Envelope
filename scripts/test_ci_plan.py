"""Exercise PR selection and the contract between plan, jobs and CI complete."""

import os
import re
import unittest
from unittest.mock import patch

if __package__:
    from . import ci_plan as ci
else:
    import ci_plan as ci


def pr(*paths):
    return ci.plan("pull_request", paths=paths)


def workflow_job(name):
    workflow = (ci.ROOT / ci.WORKFLOW).read_text()
    return re.split(r"^  [a-z0-9-]+:", workflow.split(f"\n  {name}:\n", 1)[1], flags=re.M)[0]


class PlanTests(unittest.TestCase):
    def test_runner_binding_changes_select_live_typescript_parity(self):
        jobs, _ = pr("reference/request-binding/runner_binding.py")
        self.assertTrue({"core", "authority", "node", "macos-platform"} <= jobs)

    def test_attenuation_control_selection(self):
        root = "reference/attenuation-control/"
        self.assertEqual(pr(root + "README.md", root + "COMPARISON.md"), (set(), set()))
        for path in ("CONTRACT.md", "attenuation_control.py", "run_examples.py", "parity_vectors.py",
                     "lineage_comparison.py", "test_lineage_comparison.py", "schemas/permit.schema.json",
                     "schemas/comparison-report.schema.json", "comparisons/expected-comparison.json",
                     "comparisons/scenarios.json", "schemas/binding.schema.json", "examples/guardrail-cap-narrow.json"):
            with self.subTest(path=path):
                self.assertEqual(pr(root + path), ({"core", "authority", "node"}, set()))
        authority = workflow_job("authority")
        self.assertIn("python -bb -E -s -B scripts/run_ci_tests.py attenuation-control",
                      [line.strip() for line in authority.splitlines()])
        self.assertIn("python -I -B -S " + root + "run_examples.py --check", authority)
        self.assertIn("python -I -B -S " + root + "lineage_comparison.py --check", authority)
        self.assertTrue((ci.ROOT / root / "test_attenuation_control.py").is_file())
        self.assertTrue((ci.ROOT / root / "test_lineage_comparison.py").is_file())
        self.assertIn("python scripts/check_repo_strict.py", workflow_job("core"))
        self.assertIn("npm run ts:test", workflow_job("node"))
        self.assertTrue((ci.ROOT / "packages/vate-core-ts/test/attenuation-control.test.ts").is_file())

    def test_unused_expiry_handoff_selection(self):
        root = "reference/unused-expiry-handoff/"
        self.assertEqual(pr(root + "README.md", root + "COMPARISON.md"), (set(), set()))
        for path in ("CONTRACT.md", "unused_expiry_handoff.py", "slot_engine.py", "run_examples.py",
                     "plain_ledger.py", "handoff_comparison.py", "parity_vectors.py", "test_slot_engine.py",
                     "test_unused_expiry_handoff.py", "examples/post-expiry-unused-fenced-retry.json",
                     "schemas/scenario-input.schema.json", "schemas/assessment.schema.json",
                     "schemas/external-reader-results.schema.json", "schemas/comparison-report.schema.json",
                     "comparisons/scenarios.json", "comparisons/expected-comparison.json"):
            with self.subTest(path=path):
                self.assertTrue((ci.ROOT / root / path).is_file())
                self.assertEqual(pr(root + path), ({"core", "authority", "node"}, set()))
        authority = workflow_job("authority")
        self.assertIn("python -bb -E -s -B scripts/run_ci_tests.py unused-expiry-handoff", authority)
        for name in ("run_examples.py", "handoff_comparison.py"):
            self.assertIn("python -I -B -S " + root + name + " --check", authority)
        self.assertIn(root + "*.py", workflow_job("core"))
        self.assertTrue((ci.ROOT / "packages/vate-core-ts/test/unused-expiry-handoff.test.ts").is_file())

    def test_receiver_authority_selection_selection(self):
        root = "reference/receiver-authority-selection/"
        self.assertEqual(pr(root + "README.md", root + "COMPARISON.md"), (set(), set()))
        for path in ("CONTRACT.md", "receiver_selection.py", "inbox_application.py", "test_inbox_application.py",
                     "test_receiver_selection.py", "jcs_p256_stdlib.py", "plain_ledger.py", "run_examples.py",
                     "parity_vectors.py", "selection_comparison.py", "examples/complete-two-operation-satisfied.json",
                     "comparisons/scenarios.json", "comparisons/expected-comparison.json", "schemas/assessment.schema.json",
                     "schemas/scenario-input.schema.json", "schemas/comparison-report.schema.json",
                     "schemas/external-reader-results.schema.json"):
            with self.subTest(path=path):
                self.assertTrue((ci.ROOT / root / path).is_file())
                self.assertEqual(pr(root + path), ({"core", "receipts", "node"}, set()))
        receipts = workflow_job("receipts")
        self.assertIn("python -bb -E -s -B scripts/run_ci_tests.py receiver-authority-selection", receipts)
        for name in ("run_examples.py", "selection_comparison.py"):
            self.assertIn("python -I -B -S " + root + name + " --check", receipts)
        self.assertIn(root + "*.py", workflow_job("core"))
        self.assertTrue((ci.ROOT / "packages/vate-core-ts/test/receiver-authority-selection.test.ts").is_file())

    def test_recipient_workflow(self):
        root = "reference/recipient-assessment/"
        for path in ("WORKFLOW-CONTRACT.md", "WORKFLOW-SOURCES.json", "vate_recipient.py", "_worker_v2.py",
                     "workflow_engine.py", "jcs_agile_stdlib.py", "workflow_comparison.py", "workflow_plain_ledger.py",
                     "run_workflow_examples.py", "workflow_parity_vectors.py", "test_workflow_v2.py",
                     "examples/hold-and-reauthorize.json", "comparisons/workflow-scenarios.json",
                     "comparisons/expected-workflow-comparison.json", "schemas/workflow-scenario.schema.json",
                     "schemas/workflow-assessment.schema.json", "schemas/workflow-external-results.schema.json",
                     "schemas/workflow-comparison-report.schema.json"):
            with self.subTest(path=path):
                self.assertTrue((ci.ROOT / root / path).is_file())
                self.assertLessEqual({"core", "node", "receipts"}, pr(root + path)[0])
        sample = "reference/post-admission-revocation-sample/fixtures/ml-dsa-65/known-answer.json"
        self.assertLessEqual({"core", "node", "receipts"} | ci.STATUS, pr(sample)[0])
        receipts = workflow_job("receipts")
        self.assertIn("python -bb -E -s -B scripts/run_ci_tests.py recipient-workflow", receipts)
        for name in ("run_workflow_examples.py", "workflow_comparison.py"):
            self.assertIn("python -I -B -S " + root + name + " --check", receipts)
        self.assertIn(root + "*.py", workflow_job("core"))
        self.assertTrue((ci.ROOT / "packages/vate-core-ts/test/recipient-workflow.test.ts").is_file())

    def test_order_consumers(self):
        root = "reference/mock-store/"
        for name in ("order_handoff", "lookup_desk", "run_approved_order", "supplier_change",
                     "run_supplier_change", "test_approved_order", "test_supplier_change"):
            self.assertEqual(pr(root + name + ".py"), (set(), {"orders"}))
        self.assertEqual(pr(root + "APPROVED-ORDER.md", root + "SUPPLIER-CHANGE.md"), (set(), set()))
        self.assertEqual(pr("reference/request-binding/purchase_reauthorization.py"),
                         (set(), {"reauthorization"}))
        for group in ("orders", "reauthorization"):
            self.assertTrue({"test_order_handoff.py", "test_lookup_handoff.py",
                             "test_approved_order.py", "test_supplier_change.py"} <= set(ci.FOCUS[group][1]))
        plan = workflow_job("plan")
        self.assertIn("timeout-minutes: 12", plan)
        focused = plan.split("id: focused")[1]
        shared = focused.split("then", 1)[1].split("\n          fi", 1)[0]
        for group in ("orders", "reauthorization"):
            self.assertIn(f'"{group}"', focused.split("then", 1)[0])
        purchase = workflow_job("purchase")
        for name in ("run_handoff.py", "run_lookup_handoff.py", "run_approved_order.py", "run_supplier_change.py",
                     "run_reauthorization.py"):
            cmd = "python -IB " + root + name
            self.assertEqual(purchase.count(cmd), 1)
            self.assertEqual(focused.count(cmd), 1)
            if name != "run_reauthorization.py":
                self.assertIn(cmd, shared)

    def test_recent_local_changes(self):
        self.assertEqual(pr("README.md", "FAQ.md"), (set(), set()))
        self.assertEqual(pr("reference/mock-store/lookup_desk.py",
                            "reference/mock-store/ORDER-HANDOFF.md"), (set(), {"orders"}))
        self.assertEqual(pr("reference/request-binding/folder_distribution.py",
                            "reference/request-binding/test_folder_sharing.py"), (set(), {"folders"}))
        self.assertEqual(pr("reference/request-binding/purchase_reauthorization.py",
                            "reference/mock-store/run_reauthorization.py"), (set(), {"reauthorization"}))
        self.assertIn("core", pr("CHANGELOG.md")[0])
        self.assertIn("core", pr("docs/artifacts.md")[0])

    def test_shared_sources_and_platform_boundaries(self):
        jobs, focus = pr("reference/request-binding/durable_state.py",
                         "reference/runtime-handoff-sample/SOURCE-MANIFEST.json")
        self.assertTrue({"planned-migration", "authority", "runtime-handoff"} <= jobs)
        self.assertNotIn("macos-platform", jobs)
        self.assertFalse(focus)
        for path in ("reference/authority-keychain/keychain_bridge.swift",
                     "reference/runtime-key-recovery/receiver.py",
                     "scripts/_vate_conformance/artifact_access.py"):
            self.assertIn("macos-platform", pr(path)[0])
        self.assertEqual(pr("scripts/prepare_musubi_acceptance_tests.py")[0], ci.MUSUBI)
        self.assertIn("runtime-handoff", pr("reference/recipient-inbox/recipient_inbox.py")[0])

    def test_union_and_broad_fallback(self):
        jobs, focus = pr("reference/mock-store/order_handoff.py",
                         "reference/request-binding/folder_sharing.py", "reference/mock-store/store.py")
        self.assertEqual(jobs, {"purchase"})
        self.assertEqual(focus, {"folders"})
        for path in ("new/example.py", "reference/new/test_1.py", ".github/workflows/ci.yml",
                     "scripts/ci_plan.py"):
            self.assertEqual(pr(path)[0], ci.LINUX)
        self.assertEqual(pr(".github/workflows/receiving-examples.yml")[0], {"receiving-examples"})

    def test_direct_consumers(self):
        for path, expected in {
            "reference/request-binding/request_binding.py": {"node", "a2a-replay"},
            "reference/request-binding/parity_vectors.py": {"node"},
            "reference/request-binding/receiver-selection/case.json": {"node", "a2a-replay"},
            "reference/a2a-metadata-adapter-demo/response_uri_vectors.py": {"node"},
            "reference/caller-authority/caller_jwt.py": {"purchase"},
            "reference/runtime-jwt/runtime_jwt.py": {"purchase"},
            "docs/interop/horizon51-set2-replay/SHA256SUMS": {"musubi-receiving"},
            "docs/interop/horizon51-set2-audit-receiving/SHA256SUMS": {"musubi-receiving"},
            "reference/recipient-assessment/vate_recipient.py": {"adc-fixed-pack", "a2a-purchase"},
            "reference/post-admission-revocation-sample/sample/contract.py": {"receiving-examples"},
            "reference/authzen-receipt-vectors/cases/a.json": {"amep-handoff"},
            "examples/receipts/admission.json": {"a2a-purchase"},
            "examples/a2a/one.json": {"node"},
            "reference/authority-issuer/run_lifecycle.py": {"macos-platform"},
        }.items():
            with self.subTest(path=path):
                self.assertLessEqual(expected, pr(path)[0])

    def test_only_edits_inside_independent_job_steps_can_narrow_ci_changes(self):
        before = """name: CI
jobs:
  plan:
    outputs:
      groups: steps.select.outputs.groups
  node:
    steps:
      - run: initial-command
  receipts:
    steps:
      - run: receipt-test
"""
        after = before.replace("initial-command", "updated-command")
        self.assertEqual(ci.workflow_changes(before, after), {"node"})
        for changed in (after.replace("name: CI", "name: New CI"),
                        after.replace("steps.select.outputs.groups", "other"),
                        after.replace("  receipts:", "  other:"),
                        after.replace("updated-command", "&shared echo test")):
            self.assertEqual(ci.workflow_changes(before, changed), ci.LINUX)

    def test_only_the_relevant_platform_groups(self):
        self.assertEqual(ci.platform_checks(["scripts/_vate_conformance/corpus.py"]), {"paths"})
        self.assertEqual(ci.platform_checks(["reference/mock-store/order_replay.py",
                                             "reference/authority-keychain/keychain_bridge.swift"]),
                         {"orders", "keychain"})
        self.assertEqual(ci.platform_checks(["scripts/run_ci_tests.py"]), set(ci.MAC_PATHS))
        for script in ("run_issuer_trial.py", "order_report_issuer.py"):
            self.assertEqual(ci.platform_checks(["reference/mock-store/" + script]), {"orders"})

    def test_manual_schedule_and_push(self):
        self.assertEqual(ci.plan("push"), (set(), set()))
        self.assertEqual(ci.plan("workflow_dispatch", "release")[0], ci.JOBS)
        self.assertIn("archives", ci.plan("schedule")[0])
        self.assertFalse(ci.plan("schedule")[0] & (ci.EXTERNAL | {"macos-platform"}))
        for event, scope in (("unrecognized", ""), ("workflow_dispatch", "typo")):
            with self.assertRaises((ValueError, KeyError)):
                ci.plan(event, scope)

    def test_merge_diff_keeps_old_and_new_paths_and_validates_both_parents(self):
        raw = b"reference/mock-store/order_handoff.py\0docs/moved file\nwith newline.md\0"
        with patch.dict(os.environ, GITHUB_SHA="merge", PR_HEAD="head"):
            with patch.object(ci, "git", side_effect=[b"merge base head\n", b"", raw]) as git:
                paths = ci.changed_paths()
                self.assertIn("--no-renames", git.call_args.args)
                self.assertEqual(paths[1], "docs/moved file\nwith newline.md")
                self.assertEqual(pr(*paths), ({"core"}, {"orders"}))
            with patch.object(ci, "git", return_value=b"merge head base\n"):
                with self.assertRaises(ValueError):
                    ci.changed_paths()

    def test_workflow_and_selector_agree(self):
        text = (ci.ROOT / ".github/workflows/ci.yml").read_text()
        ids = set(re.findall(r"^  ([a-z0-9-]+):$", text.split("\njobs:\n")[1], re.M))
        self.assertEqual(ids, ci.JOBS | {"plan", "ci-complete"})
        needs = text.split("\n  ci-complete:\n")[1].split("needs: [")[1].split("]")[0]
        self.assertEqual(set(needs.split(", ")), ci.JOBS | {"plan"})
        for job in ci.JOBS:
            block = text.split(f"\n  {job}:\n", 1)[1].split("\n  ", 1)[0]
            self.assertIn(f"contains(fromJSON(needs.plan.outputs.groups), '{job}')", block)
        for directory in (ci.ROOT / "reference").iterdir():
            if directory.is_dir() and any(directory.rglob("test_*.py")):
                self.assertIn(directory.name, ci.REFERENCE)


    def test_reference_discovery_boundaries(self):
        # Top-level suites use unittest discovery. Explicit file invocations,
        # separate distributions and frozen upstream copies need their own rules.
        direct = {
            "a2a-admission-replay", "a2a-metadata-adapter-demo", "acs-log-reader",
            "adc-verifier", "attenuation-control", "authority-issuer", "authority-keychain", "authority-updates",
            "authzen-receipt-vectors", "caller-authority", "execution-evidence-demo",
            "http-verifier-demo", "minimal-al2-demo", "mock-store", "planned-migration",
            "quickstart-demo", "receipt-linkage-example", "recipient-assessment",
            "receiver-authority-selection",
            "recipient-inbox", "recipient-jcs-signature-authority", "recipient-signature-authority",
            "request-binding", "required-records", "runtime-handoff-delayed-ticket",
            "runtime-jwt", "runtime-key-recovery", "shared-budget-examples",
            "uibc-receiving-example", "x402-mcp-receiving", "nenrin-s3-crosswalk-example/tests",
            "uibc-v03-receiving-example/reader", "unused-expiry-handoff",
        }
        explicit = {
            "a2a-task-evidence-purchase/test_purchase.py",
            "shared-budget-examples/mock-checkout/test_budget.py",
            "s3-observation-example/test_native_fixture.py", "s3-observation-example/test_assessment.py",
            "s3-observation-example/test_assess_cli.py", "uibc-v03-receiving-example/test_native_signatures.py",
            "restoration-rb-receiving/test_rb_receiving.py", "restoration-rb-receiving/test_capture.py",
            "restoration-rb-receiving/test_check_recorded_set.py",
        }
        for source, script in (("runtime-handoff-sample", "check_runtime_handoff_sample.py"),
                               ("post-admission-revocation-sample", "check_post_admission_revocation_sample.py")):
            checker = (ci.ROOT / "scripts" / script).read_text()
            explicit.update(source + "/" + name for name in re.findall(r'"([a-z_/-]*test_\w+\.py)"', checker))
        root = ci.ROOT / "reference"
        for path in root.rglob("test_*.py"):
            item = path.relative_to(root)
            if item.parts[0] == "historical-runtime" or item.parts[:2] == ("uibc-v03-receiving-example", "source"):
                continue  # fixed source copies
            if item.match("amep/case-*/test_check.py") or item.parent.as_posix() in direct:
                continue
            self.assertIn(item.as_posix(), explicit, f"register a CI invocation for {item}")


class GateTests(unittest.TestCase):
    def setUp(self):
        self.jobs = {"core"}
        self.focus = {"orders"}
        self.needs = {job: {"result": "skipped"} for job in ci.JOBS}
        self.needs["core"]["result"] = "success"
        self.outputs = {"mac": "[]", "tests": "passed", "smoke": "passed", "focused": "passed",
                        "groups": '["core"]', "focus": '["orders"]'}
        self.needs["plan"] = {"result": "success", "outputs": self.outputs}

    def verify(self):
        ci.verify(self.needs, self.jobs, self.focus)

    def test_only_intentional_skips_pass(self):
        self.verify()
        for name, result in (("core", "failure"), ("core", "cancelled"), ("core", "skipped"),
                             ("plan", "failure"), ("receipts", "success"), ("node", "failure")):
            with patch.dict(self.needs[name], result=result), self.assertRaises(ValueError):
                self.verify()
        del self.needs["core"]
        with self.assertRaises(ValueError):
            self.verify()

    def test_missing_markers_and_changed_plan(self):
        for key in self.outputs:
            with patch.dict(self.outputs, {key: "null"}), self.assertRaises(ValueError):
                self.verify()
        for value in ("", "null", '["core", "core"]'):
            with patch.dict(self.outputs, groups=value), self.assertRaises(ValueError):
                self.verify()

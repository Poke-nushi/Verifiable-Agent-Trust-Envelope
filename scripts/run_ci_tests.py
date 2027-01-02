"""Run registered CI suites with no silent skips."""

from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys
import unittest

import check_repo
import ci_plan


ROOT = Path(__file__).resolve().parents[1]
ATTENUATION_TESTS = (
    "test_attenuation_control.ExampleTests.test_regenerate_and_reassess_fixed_examples",
    "test_lineage_comparison.LineageTests.test_permit_selection_is_external_and_byte_exact",
    "test_lineage_comparison.LineageTests.test_semantic_vectors",
    "test_lineage_comparison.ComparisonTests.test_fixed_decisions",
    "test_lineage_comparison.ComparisonTests.test_strict_comparison",
)
HANDOFF_TESTS = (
    "test_slot_engine.SlotTests.test_peek_does_not_fence_an_earlier_claim",
    "test_slot_engine.SlotTests.test_expired_claim_commits_clock",
    "test_slot_engine.SlotTests.test_seal_and_claim_are_serialized",
    "test_slot_engine.SlotTests.test_clock_write_and_claim_are_serialized",
    "test_slot_engine.SlotTests.test_concurrent_workers_sample_clock_under_write_lock",
    "test_slot_engine.SlotTests.test_delayed_worker_uses_live_clock_without_faulting_other_attempts",
    "test_slot_engine.SlotTests.test_generation_and_claim_are_serialized",
    "test_unused_expiry_handoff.ReaderTests.test_fixed_examples",
    "test_unused_expiry_handoff.ReaderTests.test_semantic_vectors",
    "test_unused_expiry_handoff.ReaderTests.test_route_matrix",
    "test_unused_expiry_handoff.ReaderTests.test_private_imports_from_file",
    "test_unused_expiry_handoff.ReaderTests.test_safe_path_scripts",
    "test_unused_expiry_handoff.ComparisonTests.test_fixed_decisions",
    "test_unused_expiry_handoff.ComparisonTests.test_conventional_observation_boundary",
    "test_unused_expiry_handoff.ComparisonTests.test_unmanaged_route_blocks_recovery_in_both_ledgers",
    "test_unused_expiry_handoff.ComparisonTests.test_strict_comparison",
    "test_unused_expiry_handoff.ComparisonTests.test_external_cli",
)
WORKFLOW_TESTS = tuple("test_workflow_v2.WorkflowTests." + name for name in (
    "test_ml_response_boundary", "test_registry_and_signed_controls", "test_two_argument_error_pickle", "test_cli_exact_options",
    "test_known_answer", "test_proof_precedence", "test_fixed_decisions", "test_replay_and_controls",
    "test_invalid_domain_and_amounts", "test_external_levels", "test_external_cli", "test_front_door",
    "test_source_pins", "test_python_310_syntax", "test_all_stored_proofs",
))
RECEIVER_TESTS = (
    "test_inbox_application.ApplicationTests.test_late_delivery_and_changed_grant_preserve_export",
    "test_inbox_application.ApplicationTests.test_changed_engine_requires_new_preparation",
    "test_receiver_selection.ReaderTests.test_fixed_examples",
    "test_receiver_selection.ReaderTests.test_semantic_vectors",
    "test_receiver_selection.ReaderTests.test_invalid_inputs",
    "test_receiver_selection.ReaderTests.test_detached_signatures",
    "test_receiver_selection.ReaderTests.test_private_imports_from_file",
    "test_receiver_selection.ComparisonTests.test_fixed_decisions",
    "test_receiver_selection.ComparisonTests.test_strict_comparison",
    "test_receiver_selection.ComparisonTests.test_external_cli",
)
MAC_PATHS = ("scripts", "test_corpus_references.py", (
    "test_corpus_references.CorpusReferenceTests.test_mac_tmp_artifact_keeps_system_parent_alias_outside_the_corpus",
))
MAC_SUITES = (
    MAC_PATHS,
    ("reference/authority-keychain", "test_*.py", (
        "test_native_keychain.NativeKeychainTests.test_native_signatures_verified_independently_by_node",
    )),
    ("reference/request-binding", "test_*.py", (
        "test_runner_binding.RunnerBindingTests.test_first_fixture_error_survives_manifest_collection_in_both_temp_spellings",
        "test_runner_binding.RunnerBindingTests.test_manifest_first_receipt_failure_keeps_errno_and_role",
    )),
)


class RecordedResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.passed = Counter()

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed[test.id()] += 1


def test_ids(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from test_ids(test)
        else:
            yield test.id()


def run_suite(suite, required=()):
    planned = Counter(test_ids(suite))
    if not planned or any(count != 1 for count in planned.values()):
        raise RuntimeError("empty suite or duplicate test identifiers")
    missing = set(required) - planned.keys()
    if missing:
        raise RuntimeError(f"missing required tests: {sorted(missing)}")
    result = unittest.TextTestRunner(verbosity=2, resultclass=RecordedResult).run(suite)
    if not result.wasSuccessful() or result.skipped or result.passed != planned:
        raise RuntimeError(f"expected every test to pass, missing {sorted(planned - result.passed)}")
    return result.testsRun


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=("checks", "focused", "attenuation-control", "unused-expiry-handoff",
                                          "receiver-authority-selection", "recipient-workflow",
                                          "macos", "macos-paths", "macos-binding", "macos-keychain"))
    args = parser.parse_args()
    if args.group == "focused":
        groups = json.loads(os.environ["CI_FOCUS"])
        if not isinstance(groups, list) or not groups or groups != sorted(set(groups)):
            parser.error("expected distinct, nonempty, sorted groups")
        suites = []
        for group in groups:
            directory, files = ci_plan.FOCUS[group]
            suites.extend(("reference/" + directory, name, ()) for name in files)
        # Order and reauthorization changes can select the same consumer.
        suites = list(dict.fromkeys(suites))
    elif args.group == "attenuation-control":
        suites = [("reference/attenuation-control", "test_*.py", ATTENUATION_TESTS)]
    elif args.group == "recipient-workflow":
        suites = [("reference/recipient-assessment", "test_workflow_v2.py", WORKFLOW_TESTS)]
    elif args.group == "receiver-authority-selection":
        suites = [("reference/receiver-authority-selection", "test_*.py", RECEIVER_TESTS)]
    elif args.group == "unused-expiry-handoff":
        suites = [("reference/unused-expiry-handoff", "test_*.py", HANDOFF_TESTS)]
    elif args.group != "checks":
        if sys.platform != "darwin":
            parser.error("macos requires a macOS host")
        suites = {
            "macos": MAC_SUITES,
            "macos-paths": (MAC_PATHS,),
            "macos-binding": (MAC_SUITES[2],),
            "macos-keychain": (MAC_SUITES[1],),
        }[args.group]
    else:
        check_repo.check_runner_test_registration()
        suites = [("scripts", name + ".py", ()) for name in check_repo.CI_ONLY_TESTS]

    total = 0
    for directory, pattern, required in suites:
        print(f"Checking {directory}/{pattern}", flush=True)
        suite = unittest.TestLoader().discover(str(ROOT / directory), pattern=pattern)
        total += run_suite(suite, required)
    if not total:
        raise RuntimeError("no tests registered")
    print(f"{args.group}: {total} tests passed (suites: {len(suites)})")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write(f"{args.group}=passed\n")


if __name__ == "__main__":
    main()

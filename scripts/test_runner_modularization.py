"""Compatibility of the runner entry point, including unregistered file loads."""

import argparse
from functools import wraps
import gc
import hashlib
from importlib.machinery import EXTENSION_SUFFIXES
import importlib.util
import inspect
import json
import os
from pathlib import Path
import py_compile
import runpy
import shutil
import subprocess
import sys
import tempfile
from types import ModuleType
import typing
import unittest
from unittest.mock import patch
import weakref

import vate_conformance as runner


# Only the runner contract is public. Patch implementation imports at their use site.
PUBLIC = set("""
ALLOWED_PROTOCOL_HINTS_BY_TYPE ATTENUATION_MODES BUNDLE_VERIFICATION_VERSION
CANONICAL_EVIDENCE_TYPES CANONICAL_MONEY_VALUE_RE CANONICAL_POLICY_VIOLATION_TOKENS
CANONICAL_PROTOCOL_HINTS CONFORMANCE_REPORT_VERSION CORPUS_INDEX_FILENAME CORPUS_INDEX_VERSION
EVIDENCE_VOCABULARY_PATH EVIDENCE_VOCABULARY_VERSION
GENERATED_ARTIFACT_NAMES IMPLEMENTATION_REPORT_VERSION
JOSE_NAMED_CHECKS JsonDepthError LINKAGE_PATHS LINKAGE_REASON_CODES_BY_KIND
MAX_GENERATED_ARTIFACT_BYTES MAX_JSON_DEPTH PAIRING_FORBIDDEN_STABLE_FIELDS
PAIRING_REQUIRED_FIELDS PAIRING_ROLES POLICY_VIOLATION_REASON_CODES PROFILE PROFILE_HASH_RE
REPORT_WRAPPER_DEPTH RFC3339_TIMESTAMP_RE ROOT ReportInputs SHA256_HEX_RE
STATUS_CONTEXT_VERSION SUT_ARTIFACT_MODES SUT_ARTIFACT_MODE_CORPUS SUT_ARTIFACT_MODE_GENERATED
SUT_RESULTS_VERSION TERMINAL_REASON_CODES UNREQUESTED_BINDING VATE_A2A_EXTENSION_URI
actual_decision actual_linkage_reason_codes actual_reason_codes actual_should_execute
add_bundle_check add_decimal_amounts_exact add_generated_artifact_bundle_checks
add_implementation_report_args add_optional_integrity_metadata admission_decision_error
admission_executable_for_post_execution admission_execution_blocker admission_expectation_failures
admission_link_relation_state admission_receipt_semantic_projection admission_time_window_valid
admission_window_observation admitted_effective_constraints admitted_effective_request_hash
append_binding_once append_unique artifact_entries_by_logical_key
artifact_file_binding artifact_mode_counts_contract_failures artifact_selector
attenuation_failure_reason attenuation_validation_failures b64url_decode_text b64url_encode_bytes
binding_comparison_failures binding_file_failure binding_fixture_read_failure
binding_io_reason binding_review_details bool_for_named_check bundle_object
bundle_verification_contract_failures canonical_bytes case_artifact_sha256 case_artifacts
case_check_collection_failures case_collection_failures case_envelope_failures case_expectations
case_file_name case_index_entry category_counts changed_manifest_inputs check_referenced_paths
check_report_paths check_selected_binding_receipts checked_linkage_kind compare_sut_results
conformance_case_consistency_failures conformance_case_contract_failures
conformance_case_expectation_failures conformance_cases_consistency_failures
conformance_report_contract_failures conformance_report_status conformance_summary_failures
context_binding_match_failures context_binding_shape_failures context_digest_matches
context_evidence_type corpus_json_files corpus_manifest corpus_pairing_failures
corpus_sut_input_contract_failures decimal_amount_failures decode_json_pointer_segment
default_sut_artifact_mode destination_conflict destination_key digest_contract_failures
digest_descriptor digest_descriptor_failures digest_descriptors_match
directly_dereferenced_artifact_failures display_path effective_artifact_mode
effective_sut_artifact_mode_counts evaluate_al2_context_checks
evaluate_artifact_reference_checks evaluate_attenuation_checks evaluate_case
evaluate_context_binding_check evaluate_context_freshness_check evaluate_context_record_binding
evaluate_context_replay_check evaluate_context_status_check evaluate_evidence_vocabulary_checks
evaluate_expected_check evaluate_integrity_checks evaluate_jose_check evaluate_jose_checks
evaluate_linkage_checks evaluate_loaded_case evaluate_policy_snapshot_checks
evaluate_request_binding evaluate_runtime_context_results evaluate_trust_check
evaluate_trust_checks evidence_bindings expected_linkage_violation expected_outcome
expected_should_execute explicit_digest_mismatch fixture_check_name fixture_diagnostics
fixture_read_diagnostic generated_admission_needs_binding_reader
generated_admission_receipt_shape_failures generated_decision_shape_failures
generated_link_relation_failures generated_post_execution_receipt_shape_failures
generated_proof_shape_failures generated_receipt_identity_failures generated_receipt_names
generated_sut_artifact_failures get_path has_path implementation_case_contract_failures
implementation_case_result implementation_case_results_match implementation_metadata
implementation_report_contract_failures independent_binding_cases is_profile_hash
is_string_enum iso_now iter_attenuation_validation_failures
iter_evaluate_evidence_vocabulary_checks iter_generated_admission_receipt_shape_failures
iter_generated_decision_shape_failures iter_post_execution_side_effect_failures
jose_byte_observations jose_fixture_digest_text json_semantic_equal json_value_equal
link_or_copy_new linkage_check_contract_failures linkage_check_violation
linkage_constraint_input_error linkage_hash_paths linkage_paths linkage_relation load_artifact
load_case_expectations load_corpus_case_records load_evidence_vocabulary load_fixture_inputs
load_sut_generated_artifact loaded_pairing_failures loaded_sut_input_failures main
make_corpus_index make_implementation_report named_check_failures non_empty_string_failure
non_empty_string_field_failures non_negative_integer_failure normalize_sut_results observe_linkage
observed_outcome pairing_string_array_failures parse_args parse_finite_json_float parse_time
policy_snapshot_reference_contract_failures post_execution_linkage_failures
post_execution_policy_violation_token_failures post_execution_receipt_semantic_projection
post_execution_side_effect_failures prepare_fixture_bases prepared_inputs primary_reason_code
profile_hash_failures publish_reports read_bundle_json read_case_artifact read_json
reason_code_order_failures receipt_projection_failures recompute_submitted_binding
record_read_error referenced_paths reject_non_finite_json_constant replaceable_output
report_corpus_contract_failures report_path_error request_binding_coverage
request_binding_referenced_paths request_binding_report_contract_failures request_binding_satisfied
request_binding_selector_failures request_binding_support required_context_bindings
required_sut_artifacts resolve_artifact_path resolve_sut_generated_artifact_path run_corpus
safe_attenuation_path_failures selected_binding_failures semantic_projection_failures sha256_file
sha256_value sources status_context_shape_failures strict_json_loads
string_array_contract_failures submitted_binding_manifest submitted_relative_path summary_status
sut_artifact_digest_match_failures sut_artifact_ref_failures sut_implementation_metadata
sut_input_artifact_failures sut_input_contract_failures sut_proof_artifact_failures
sut_receipt_ref_failures sut_result_artifact_failures sut_result_envelope_failures
sut_result_report_projection_failures sut_verification_context_failures text_field
try_parse_time usable_path_text validate_args validate_evidence_vocab_object
validated_context_binding_key value_binding verify_report_bundle write_comparison_diagnostic
write_json write_reports
""".split())
PRIVATE = {
    "_CaseReview", "_CorpusSnapshot", "_RUN_READ_ERRORS", "_compare_sut_results",
    "_evaluate_fixture", "_make_corpus_index", "_read_case_source", "_run_corpus",
    "_source_io_failure", "_verify_report_bundle",
}
ROOT = Path(__file__).resolve().parents[1]
AL2 = ROOT / "conformance/al2-vate-v0.3"
BINDING = ROOT / "conformance/request-binding-v1"
SUBMISSION = ROOT / "examples/conformance/request-binding/sut-results-generated.json"


def load_runner(path, name="unregistered_runner"):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FacadeTests(unittest.TestCase):
    def test_cli_through_directory_individual_and_standalone_links(self):
        scripts = ROOT / "scripts"
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "linked-scripts").symlink_to(scripts, target_is_directory=True)
            for folder in ("individual", "standalone"):
                (work / folder).mkdir()
                (work / folder / "vate_conformance.py").symlink_to(scripts / "vate_conformance.py")
            for name in ("_vate_conformance", "vate_inputs.py"):
                (work / "individual" / name).symlink_to(scripts / name, target_is_directory=(scripts / name).is_dir())
            for folder in ("linked-scripts", "individual", "standalone"):
                with self.subTest(folder=folder):
                    entry = work / folder / "vate_conformance.py"
                    result = subprocess.run([sys.executable, "-B", entry, "--help"], cwd=work,
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("verify-bundle", result.stdout)
                    self.assertEqual(runpy.run_path(str(entry))["ROOT"], ROOT)

    def test_link_uses_its_own_tree_even_beside_another_copy(self):
        sample = ROOT / "reference/runtime-handoff-sample"
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / "vate_inputs.py").symlink_to(ROOT / "scripts/vate_inputs.py")
            (work / "_vate_conformance").symlink_to(ROOT / "scripts/_vate_conformance", target_is_directory=True)
            entry = work / "vate_conformance.py"
            entry.symlink_to(sample / "scripts/vate_conformance.py")
            loaded = runpy.run_path(str(entry))
            self.assertEqual(loaded["ROOT"], sample)
            self.assertEqual(Path(loaded["sources"].__file__).resolve(), sample / "scripts/vate_inputs.py")
            self.assertEqual(Path(loaded["_package"].json_codec.__file__).resolve(),
                             sample / "scripts/_vate_conformance/json_codec.py")
            self.assertIsNot(loaded["sources"].ACTIVE, runner.sources.ACTIVE)

    def test_bare_filename_from_scripts(self):
        result = subprocess.run(
            [sys.executable, "-B", "-c", "import runpy; print(runpy.run_path('vate_conformance.py')['ROOT'])"],
            cwd=ROOT / "scripts", capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(Path(result.stdout.strip()), ROOT)
        subprocess.run([sys.executable, "-B", "vate_conformance.py", "--help"], cwd=ROOT / "scripts",
                       stdout=subprocess.DEVNULL, check=True)

    @patch.object(sys, "pycache_prefix", None)
    def test_only_explicit_source_files_load_even_with_matching_bytecode(self):
        for kind in ("extension", "package", "bytecode"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / "handoff"
                shutil.copytree(ROOT / "reference/runtime-handoff-sample", root)
                with patch.object(sys, "dont_write_bytecode", True):
                    checker = load_runner(root / "check_environment.py")
                    checker.verify_sources()
                    source = root / "scripts/_vate_conformance/json_codec.py"
                    poison = b'raise RuntimeError("test shadow")\n'
                    if kind == "extension":
                        source.with_suffix(EXTENSION_SUFFIXES[0]).write_bytes(b"invalid test extension")
                    elif kind == "package":
                        source.with_suffix("").mkdir()
                        (source.with_suffix("") / "__init__.py").write_bytes(poison)
                    else:
                        original, stamp = source.read_bytes(), source.stat()
                        source.write_bytes(poison.ljust(len(original)))
                        os.utime(source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
                        py_compile.compile(str(source), doraise=True,
                                           invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
                        source.write_bytes(original)
                        os.utime(source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
                        # A normal file-location loader really does accept this cache.
                        with self.assertRaisesRegex(RuntimeError, "test shadow"):
                            load_runner(source)
                    loaded = load_runner(root / "scripts/vate_conformance.py")
                    self.assertEqual(loaded._package.__path__, [])
                    self.assertEqual(loaded.digest_descriptor({"a": 1}), runner.digest_descriptor({"a": 1}))
                    with self.assertRaisesRegex(ValueError, "unlisted importable file.*json_codec"):
                        checker.verify_sources()

    @patch.object(sys, "pycache_prefix", None)
    @patch.object(sys, "dont_write_bytecode", True)
    def test_binding_chain_ignores_timestamp_valid_bytecode(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            for name in ("request-binding/runner_binding.py", "request-binding/request_binding.py",
                         "vate-verifier-core/vate_verifier_core.py"):
                path = root / "reference" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                original = (ROOT / "reference" / name).read_bytes()
                path.write_bytes(b'raise RuntimeError("cached binding")\n'.ljust(len(original)))
                stamp = path.stat()
                py_compile.compile(str(path), doraise=True,
                                   invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
                path.write_bytes(original)
                os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
                with self.assertRaisesRegex(RuntimeError, "cached binding"):
                    load_runner(path)
            other = load_runner(runner.__file__)
            with patch.object(other, "ROOT", root):
                contract = other.request_binding_support().binding
            self.assertIs(vars(sys.modules[contract.__name__]), vars(contract))
            for module in (contract, contract.core):
                source = Path(module.__file__)
                self.assertTrue(source.is_relative_to(root))
                self.assertEqual(module.LOADED_SOURCE_SHA256, hashlib.sha256(source.read_bytes()).hexdigest())

    def test_binding_rejects_changed_source_without_leaving_a_registered_contract(self):
        read = Path.read_bytes
        gc.collect()
        for filename in ("request_binding.py", "vate_verifier_core.py"):
            other = load_runner(runner.__file__)
            before = {name for name in sys.modules if name.startswith("vate_binding_runner_contract_")}
            loaded = False

            def changed(path):
                nonlocal loaded
                raw = read(path)
                if path.name == filename:
                    if loaded:
                        return raw + b"\nchanged_after_load = True\n"
                    loaded = True
                return raw

            with self.subTest(filename=filename), patch.object(Path, "read_bytes", changed):
                with self.assertRaisesRegex(RuntimeError, "identity mismatch: " + filename):
                    other.request_binding_support()
                self.assertEqual(
                    {name for name in sys.modules if name.startswith("vate_binding_runner_contract_")}, before,
                )

    def test_contract_registration_while_only_the_adapter_is_live(self):
        with patch.dict(sys.modules):
            del sys.modules["vate_conformance"], sys.modules["vate_inputs"]
            current = importlib.import_module("vate_conformance")
            for kind in ("unregistered", "reload"):
                with self.subTest(kind=kind):
                    other = load_runner(runner.__file__) if kind == "unregistered" else current
                    adapter = other.request_binding_support()
                    ref = weakref.ref(adapter)
                    name = adapter.binding.__name__
                    if kind == "reload":
                        importlib.reload(current)
                    del other
                    gc.collect()
                    self.assertIs(vars(sys.modules[name]), vars(adapter.binding))
                    del adapter
                    gc.collect()
                    self.assertIsNone(ref())
                    self.assertNotIn(name, sys.modules)

    def check_live_contract(self, contract):
        self.assertIs(vars(sys.modules[contract.__name__]), vars(contract))
        self.assertIs(typing.get_type_hints(contract.RuntimeEvidenceContext)["now"], contract.datetime)
        with tempfile.TemporaryDirectory() as directory:
            store = contract.durable_state_module().DurableStateStore.create(
                Path(directory) / "state", scope="test", verifier_id="test",
            )
            verifier = contract.core.VateVerifier(
                verifier_id="test", state_store=store,
                dispatch_boundary=contract.DispatchBoundary(execute=lambda *_: None),
                runtime_evidence_verifier=contract.RuntimeEvidenceVerifier("test", "test", 1, lambda *_: None),
            )
            config = json.loads(contract._store_configuration(verifier))
            self.assertEqual(config["sources"]["reference/request-binding/request_binding.py"],
                             contract.LOADED_SOURCE_SHA256)

    def test_contract_or_function_alone_keeps_the_registration_live(self):
        with patch.dict(sys.modules):
            del sys.modules["vate_conformance"], sys.modules["vate_inputs"]
            current = importlib.import_module("vate_conformance")
            for kind in ("module", "function"):
                with self.subTest(kind=kind):
                    contract = current.request_binding_support().binding
                    name = contract.__name__
                    ref = weakref.ref(contract)
                    if kind == "function":
                        configure = contract._store_configuration
                        del contract
                    importlib.reload(current)
                    gc.collect()
                    self.assertIsNotNone(ref())
                    self.check_live_contract(ref())
                    with patch.dict(sys.modules):
                        if kind == "function":
                            self.assertIs(configure, sys.modules[name]._store_configuration)
                            del configure
                        else:
                            del contract
                        gc.collect()
                        self.assertIsNone(ref())
                        self.assertNotIn(name, sys.modules)
                    # patch.dict just restored the old entry after finalization.
                    # An uncached filename forces inspect to walk sys.modules.
                    self.assertIsNone(inspect.getmodule(object(), name + ".py"))
                    restored = sys.modules.pop(name)
                    self.assertIsInstance(restored, ModuleType)
                    self.assertEqual(restored.__name__, name)
                    self.assertNotIn("_store_configuration", vars(restored))
                    self.assertFalse(hasattr(restored, "__file__"))

    def test_snapshot(self):
        self.assertEqual({name for name in vars(runner) if not name.startswith("_")}, PUBLIC)
        self.assertLessEqual(PRIVATE, vars(runner).keys())

    def test_inputs_imported_before_facade(self):
        subprocess.run(
            [sys.executable, "-B", "-c", "import vate_inputs, vate_conformance\n"
             "if vate_conformance.sources is not vate_inputs: raise RuntimeError('different inputs')"],
            cwd=ROOT / "scripts", check=True,
        )

    def test_partial_or_busy_inputs_are_not_adopted(self):
        path = ROOT / "scripts/vate_inputs.py"
        partial = ModuleType("vate_inputs")
        partial.__file__ = str(path)
        busy = load_runner(path, "vate_inputs")
        with busy.invocation():
            for existing in (partial, busy):
                with self.subTest(existing=existing), patch.dict(sys.modules, vate_inputs=existing):
                    del sys.modules["vate_conformance"]
                    current = importlib.import_module("vate_conformance")
                    self.assertIsNot(current.sources, existing)
                    self.assertIsNone(current.sources.ACTIVE.get())
                    self.assertFalse(hasattr(existing, "_vate_runner_owner"))

    def test_preimported_inputs_must_match_source_functions_and_methods(self):
        path = ROOT / "scripts/vate_inputs.py"
        for target in ("module", "class", "contextmanager"):
            existing = load_runner(path, "vate_inputs")
            if target == "module":
                existing.read = lambda path: b"stale"
            elif target == "class":
                existing.Sources.read = lambda self, path: b"stale"
            else:
                existing.Sources.judge = existing.invocation
            with self.subTest(target=target), patch.dict(sys.modules, vate_inputs=existing):
                del sys.modules["vate_conformance"]
                current = importlib.import_module("vate_conformance")
                self.assertIsNot(current.sources, existing)
                self.assertEqual(current.run_corpus(AL2)["summary"]["passed"], 76)

    @patch.object(sys, "pycache_prefix", None)
    def test_preimported_inputs_with_timestamp_valid_old_bytecode(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            scripts = root / "scripts"
            scripts.mkdir()
            shutil.copytree(ROOT / "registries", root / "registries")
            shutil.copytree(ROOT / "scripts/_vate_conformance", scripts / "_vate_conformance")
            shutil.copyfile(runner.__file__, scripts / "vate_conformance.py")
            source = scripts / "vate_inputs.py"
            original = (ROOT / "scripts/vate_inputs.py").read_bytes()
            source.write_bytes(original.replace(b'return observe("resolve", path)', b'return observe("invalid", path)'))
            stamp = source.stat()
            py_compile.compile(str(source), doraise=True, invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
            source.write_bytes(original)
            os.utime(source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            with patch.dict(sys.modules), patch.object(sys, "path", [str(scripts), *sys.path]):
                del sys.modules["vate_conformance"], sys.modules["vate_inputs"]
                existing = importlib.import_module("vate_inputs")
                with self.assertRaises(AttributeError):
                    existing.resolve(source)
                current = importlib.import_module("vate_conformance")
                self.assertIsNot(current.sources, existing)
                self.assertEqual(current.sources.resolve(source), source)

    def test_patch_exit_after_reload_cannot_restore_old_reader_during_judging(self):
        with patch.dict(sys.modules):
            del sys.modules["vate_conformance"], sys.modules["vate_inputs"]
            current = importlib.import_module("vate_conformance")
            previous = current._read_case_source
            with patch.object(current, "_read_case_source"):
                importlib.reload(current)
            self.assertIs(current._read_case_source, previous)  # Restored by mock.
            opened, judged = [], []
            opener = Path.open

            def observe(path, *args, **kwargs):
                active = current.sources.ACTIVE.get()
                if active is not None:
                    (judged if active.judging else opened).append(path)
                return opener(path, *args, **kwargs)

            with patch.object(Path, "open", observe):
                self.assertEqual(current.run_corpus(AL2)["summary"]["passed"], 76)
            self.assertTrue(opened)
            self.assertEqual(len(judged), 0)
            @wraps(previous)
            def replacement(*args, **kwargs):
                raise AssertionError("patched")

            with patch.object(current, "_read_case_source", replacement):
                with self.assertRaisesRegex(AssertionError, "patched"):
                    current.run_corpus(AL2)

    def test_retained_runs_judge_only_their_own_captured_inputs(self):
        # Isolate the registered import so other tests retain their original helper.
        with patch.dict(sys.modules):
            del sys.modules["vate_conformance"], sys.modules["vate_inputs"]
            current = importlib.import_module("vate_conformance")
            old_run, old_sources = current.run_corpus, current.sources
            importlib.reload(current)
            self.assertIsNot(current.sources.ACTIVE, old_sources.ACTIVE)
            self.assertIs(sys.modules["vate_inputs"], current.sources)
            for run, sources in ((old_run, old_sources), (current.run_corpus, current.sources)):
                opened, judged = [], []
                opener = Path.open

                def observe(path, *args, **kwargs):
                    active = sources.ACTIVE.get()
                    if active is not None:
                        (judged if active.judging else opened).append(path)
                    return opener(path, *args, **kwargs)

                with self.subTest(run=run), patch.object(Path, "open", observe):
                    with sources.invocation() as inputs, patch.object(inputs, "judge", wraps=inputs.judge) as judge:
                        self.assertEqual(run(AL2)["summary"]["passed"], 76)
                        judge.assert_called()
                    self.assertTrue(opened)
                    self.assertEqual(judged, [])
            with patch.object(current, "ROOT", BINDING):
                self.assertEqual(current.resolve_artifact_path({}, "cases"), BINDING / "cases")
                self.assertEqual(old_run(AL2)["summary"]["passed"], 76)

    def test_vocabulary_and_path_patches_remain_local_to_the_loaded_tree(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(sys.modules):
            root = Path(directory).resolve() / "other"
            shutil.copytree(ROOT / "reference/runtime-handoff-sample", root)
            vocabulary = root / runner.EVIDENCE_VOCABULARY_PATH.relative_to(ROOT)
            registry = json.loads(vocabulary.read_bytes())
            registry["evidence_types"].append({"id": "other-tree", "allowed_protocol_hints": []})
            vocabulary.write_text(json.dumps(registry))
            del sys.modules["vate_conformance"], sys.modules["vate_inputs"]
            current = importlib.import_module("vate_conformance")
            old_loader = current.load_evidence_vocabulary
            old_paths = current.ROOT, current.EVIDENCE_VOCABULARY_PATH
            old_contracts = current._package.contracts
            original = old_loader()
            with patch.object(sys, "path", [str(root / "scripts"), *sys.path]), \
                    patch.object(current, "ROOT", AL2), \
                    patch.object(current, "EVIDENCE_VOCABULARY_PATH", vocabulary):
                self.assertIn("other-tree", old_loader()[0])
                self.assertEqual(current.resolve_artifact_path({}, "cases"), AL2 / "cases")
                importlib.reload(current)
                self.assertIn("other-tree", current.load_evidence_vocabulary()[0])
                with patch.object(old_contracts, "_validate_evidence_vocabulary",
                                  wraps=old_contracts._validate_evidence_vocabulary) as validate:
                    self.assertEqual(old_loader(), original)
                    validate.assert_called_once()
            self.assertEqual((current.ROOT, current.EVIDENCE_VOCABULARY_PATH), (root, vocabulary))
            self.assertIsInstance(current, ModuleType)
            self.assertEqual(current.resolve_artifact_path({}, "cases"), root / "cases")
            self.assertEqual(current.request_binding_support().binding.ROOT, root)
            self.assertIn("other-tree", current.load_evidence_vocabulary()[0])
            # Deliberately reuse the very same objects as ordinary patches.
            with patch.object(current, "ROOT", old_paths[0]), \
                    patch.object(current, "EVIDENCE_VOCABULARY_PATH", old_paths[1]), \
                    patch.object(current, "strict_json_loads", wraps=current.strict_json_loads) as loads:
                self.assertEqual(current.resolve_artifact_path({}, "cases"), ROOT / "cases")
                self.assertEqual(current.load_evidence_vocabulary(), original)
                self.assertEqual(old_loader(), original)
                loads.assert_called_once()
            self.assertEqual((current.ROOT, current.EVIDENCE_VOCABULARY_PATH), (root, vocabulary))

    def test_path_patch_can_span_multiple_reloads_before_switching_trees(self):
        sample = ROOT / "reference/runtime-handoff-sample"
        with patch.dict(sys.modules):
            del sys.modules["vate_conformance"], sys.modules["vate_inputs"]
            current = importlib.import_module("vate_conformance")
            with patch.object(current, "ROOT", AL2):
                importlib.reload(current)
                with patch.object(sys, "path", [str(sample / "scripts"), *sys.path]):
                    importlib.reload(current)
            self.assertIsInstance(current, ModuleType)
            self.assertEqual(current.ROOT, sample)
            self.assertEqual(current.request_binding_support().binding.ROOT, sample)

    def test_same_value_path_patches_restore_the_reloaded_tree(self):
        sample = ROOT / "reference/runtime-handoff-sample"
        with patch.dict(sys.modules):
            del sys.modules["vate_conformance"], sys.modules["vate_inputs"]
            current = importlib.import_module("vate_conformance")
            root, vocabulary = current.ROOT, current.EVIDENCE_VOCABULARY_PATH
            with patch.object(current, "ROOT", root), \
                    patch.object(current, "EVIDENCE_VOCABULARY_PATH", vocabulary), \
                    patch.object(sys, "path", [str(sample / "scripts"), *sys.path]):
                importlib.reload(current)
                reloaded = current.ROOT, current.EVIDENCE_VOCABULARY_PATH
            self.assertEqual(reloaded, (sample, sample / vocabulary.relative_to(ROOT)))
            self.assertIs(current.ROOT, reloaded[0])
            self.assertIs(current.EVIDENCE_VOCABULARY_PATH, reloaded[1])
            self.assertEqual(current.request_binding_support().binding.ROOT, sample)
            # The same old objects must remain usable for a later, intentional patch.
            with patch.object(current, "ROOT", root), patch.object(current, "EVIDENCE_VOCABULARY_PATH", vocabulary):
                self.assertIs(current.ROOT, root)
                self.assertIs(current.EVIDENCE_VOCABULARY_PATH, vocabulary)
            self.assertEqual((current.ROOT, current.EVIDENCE_VOCABULARY_PATH), reloaded)

    def test_path_assignment_after_unregistered_reexecution(self):
        with patch.dict(sys.modules):
            del sys.modules["vate_conformance"], sys.modules["vate_inputs"]
            current = importlib.import_module("vate_conformance")
            with patch.object(current, "ROOT", AL2):
                importlib.reload(current)
                del sys.modules["vate_conformance"]
                current.__spec__.loader.exec_module(current)
            with patch.object(current, "ROOT", AL2):
                self.assertEqual(current.resolve_artifact_path({}, "cases"), AL2 / "cases")
            del current._package
            current.ROOT = BINDING
            self.assertIs(current.ROOT, BINDING)

    def test_failed_reload_preserves_every_export_and_cleans_modules(self):
        with patch.dict(sys.modules):
            del sys.modules["vate_conformance"], sys.modules["vate_inputs"]
            current = importlib.import_module("vate_conformance")
            previous = {name: vars(current)[name] for name in PUBLIC | PRIVATE | {"_package"}}
            before = self.runner_modules()
            read = Path.read_bytes

            def interrupt(path):
                if path.name == "publication.py":
                    raise OSError("late load failure")
                return read(path)

            with patch.object(Path, "read_bytes", interrupt), self.assertRaisesRegex(OSError, "late load"):
                importlib.reload(current)
            for name, value in previous.items():
                self.assertIs(vars(current)[name], value, name)
            self.assertIs(current.sources, sys.modules["vate_inputs"])
            self.assertEqual(self.runner_modules(), before)
            self.assertEqual(current.run_corpus(AL2)["summary"]["passed"], 76)

    @staticmethod
    def runner_modules():
        return {key for key in sys.modules if key.startswith("_vate_conformance_load_")}

    def test_unregistered_loads_leave_no_package_entries(self):
        before = self.runner_modules()
        for _ in range(3):
            other = load_runner(runner.__file__)
            self.assertEqual(self.runner_modules(), before)
            self.assertIs(other.sources, other._package.vate_inputs)

    def test_separate_trees_and_unregistered_loads(self):
        import vate_inputs

        self.assertIs(runner.sources, vate_inputs)
        sample = ROOT / "reference/runtime-handoff-sample"
        # Never create bytecode in the distributed source inventory.
        with patch.object(sys, "dont_write_bytecode", True):
            other = load_runner(runner.__file__, "vate_conformance")
            shipped = load_runner(sample / "scripts/vate_conformance.py")
            copies = (runner, other, shipped)
            contracts = [copy.request_binding_support().binding for copy in copies]
        self.assertIs(sys.modules["vate_inputs"], vate_inputs)
        self.assertEqual(len({copy._package for copy in copies}), 3)
        self.assertEqual(len({copy.sources.ACTIVE for copy in copies}), 3)
        self.assertEqual(len({copy._CaseReview for copy in copies}), 3)
        self.assertEqual(len({module.__name__ for module in contracts}), 3)
        for copy, contract in zip(copies, contracts):
            self.assertEqual(copy._package.__path__, [])
            self.assertIs(vars(sys.modules[contract.__name__]), vars(contract))
            self.assertEqual(contract.ROOT, copy.ROOT)
        with runner.sources.invocation() as main, shipped.sources.invocation() as sample_inputs:
            self.assertIs(runner.sources.ACTIVE.get(), main)
            self.assertIs(shipped.sources.ACTIVE.get(), sample_inputs)
            self.assertIsNone(other.sources.ACTIVE.get())
            self.assertIsNot(main, sample_inputs)
            self.assertEqual(shipped.resolve_artifact_path({}, "scripts"), sample / "scripts")

    def test_registered_reload_cannot_adopt_another_runners_inputs(self):
        spec = importlib.util.spec_from_file_location("vate_conformance", runner.__file__)
        second = importlib.util.module_from_spec(spec)
        # The caller registers a fresh module under the original public name.
        sys.modules[spec.name] = second
        try:
            spec.loader.exec_module(second)
            self.assertIsNot(second.sources.ACTIVE, runner.sources.ACTIVE)
            self.assertIs(sys.modules["vate_inputs"], runner.sources)
        finally:
            sys.modules[spec.name] = runner

    def test_seams_only_expose_declared_peers_and_lower_layers(self):
        package = runner._package
        owners = package.seams._DEFINING_MODULE
        for key, module_name in owners.items():
            owner = runner if module_name is None else getattr(package, module_name)
            self.assertIs(getattr(owner, key), getattr(runner, key))
        for layer, name in enumerate(runner._LAYERS):
            module = getattr(package, name)
            if name in ("json_codec", "contracts", "receipt_rules"):
                self.assertFalse(hasattr(module, "seams"))
                continue
            for key in [*owners, "main", "run_corpus", "sources", "PROFILE", "_CaseReview"]:
                with self.subTest(module=name, key=key):
                    if key in owners and (owners[key] is None or runner._LAYERS.index(owners[key]) <= layer):
                        self.assertIs(getattr(module.seams, key), getattr(runner, key))
                    else:
                        with self.assertRaises(AttributeError):
                            getattr(module.seams, key)

    def test_patch_reaches_internal_caller(self):
        # Like the request-binding adapter's tests, do not register the facade.
        other = load_runner(runner.__file__)
        with patch.object(other, "ROOT", AL2):
            self.assertEqual(other.resolve_artifact_path({}, "cases"), AL2 / "cases")
            self.assertEqual(runner.resolve_artifact_path({}, "cases"), ROOT / "cases")

        # Always enter via a real operation, never by calling the patched function.
        operations = [
            (other.run_corpus, (AL2,), (
                "_read_case_source", "read_case_artifact", "sha256_file", "evaluate_loaded_case",
                "load_fixture_inputs", "checked_linkage_kind", "required_sut_artifacts",
                "_evaluate_fixture", "evaluate_artifact_reference_checks", "strict_json_loads",
            )),
            (other.run_corpus, (BINDING,), ("evaluate_request_binding", "request_binding_support")),
            (other.compare_sut_results, (BINDING, SUBMISSION), (
                "load_sut_generated_artifact", "generated_sut_artifact_failures",
                "case_expectations", "prepare_fixture_bases",
            )),
        ]
        for operation, args, names in operations:
            for name in names:
                sentinel = type(f"Reached_{name}", (BaseException,), {})
                with self.subTest(name=name), patch.object(other, name, side_effect=sentinel):
                    with self.assertRaises(sentinel):
                        operation(*args)


class OptimizationTests(unittest.TestCase):
    def test_path_text_preserves_the_original_predicate(self):
        def original(name):
            return (isinstance(name, str) and bool(name) and "\x00" not in name
                    and not any(0xD800 <= ord(ch) <= 0xDFFF for ch in name))

        samples = [None, True, 0, b"file", Path("file"), "", " ", "a/b", "\x00", "a\x00b",
                   "例/🌍", "e\u0301", "\ud7ff", "\ue000", "\U0010ffff", "\ud800\udfff"]
        samples.extend("a" + chr(n) + "b" for n in range(0xD800, 0xE000))
        for value in samples:
            self.assertIs(runner.usable_path_text(value), original(value), repr(value))

    def test_review_paths_are_lazy_and_private_with_the_original_origin(self):
        case = {"artifacts": {"a": "first.json", "bad": "bad\x00", "abs": str(AL2)}}
        one, two = (runner._CaseReview(case, {}) for _ in range(2))
        self.assertNotIn("paths", vars(one))
        case["artifacts"]["a"] = "later.json"
        with patch.object(runner, "ROOT", BINDING):
            self.assertEqual(one.paths, {"a": ROOT / "first.json", "abs": AL2})
        one.paths["a"] = BINDING
        self.assertEqual(one.paths["a"], BINDING)
        self.assertEqual(two.paths["a"], ROOT / "first.json")
        self.assertEqual(case["artifacts"]["a"], "later.json")

    def test_parent_reuse_preserves_leaf_checks_and_ends_with_acquisition(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            parent = root / "shared"
            parent.mkdir()
            leaves = [parent / "a", parent / "b"]
            for path in leaves:
                path.touch()
            selected = [(path.name, runner._ArtifactSelection("file", None, path)) for path in leaves]
            sources = runner.sources
            with sources.invocation() as inputs, patch.object(sources, "info", wraps=sources.info) as info:
                self.assertEqual(runner._artifact_selection_failures(selected), ({}, set()))
                probes = [c.args[0] for c in info.call_args_list if c.kwargs.get("follow") is False]
                self.assertEqual(probes.count(parent), 1)
                for path in [*leaves, parent, *parent.parents]:
                    self.assertIn(("lstat", path), inputs.observations)
                self.assertEqual([p for p in probes if p in leaves], leaves)
                # Even a previously inspected parent must be checked as a leaf.
                info.reset_mock()
                runner._artifact_selection_failures(selected + [("dir", runner._ArtifactSelection("d", None, parent))])
                self.assertEqual(sum(c.args[0] == parent for c in info.call_args_list), 2)
            parent.rename(root / "original")
            parent.symlink_to(root / "original", target_is_directory=True)
            with sources.invocation():
                failures, unreadable = runner._artifact_selection_failures(selected)
                self.assertFalse(unreadable)
                self.assertEqual(set(failures), {"a", "b"})
                for name, messages in failures.items():
                    self.assertIn(f"case {name!r}: file: {parent / name} (link: {parent})", messages[0])

    def test_failed_parent_inspection_is_replayed_for_each_case(self):
        parent = AL2 / "cases"
        selected = [(name, runner._ArtifactSelection("file", None, parent / name))
                    for name in ("first", "second")]
        lstat = Path.lstat

        def denied(path):
            if path == parent:
                raise PermissionError("test parent")
            if path.parent == parent:
                return lstat(AL2 / "corpus.json")
            return lstat(path)

        with runner.sources.invocation() as inputs, patch.object(Path, "lstat", denied):
            result = runner._artifact_selection_failures(selected)
            self.assertEqual(result, ({}, {
                f"case artifact path could not be inspected for case {name!r}: "
                f"conformance/al2-vate-v0.3/cases/{name} (PermissionError)"
                for name in ("first", "second")
            }))
            with inputs.judge(), patch.object(Path, "lstat", side_effect=AssertionError("late I/O")):
                self.assertEqual(runner._artifact_selection_failures(selected), result)
                self.assertTrue(inputs.incomplete)

    def test_output_key_is_checked_before_and_after_the_input_scan(self):
        publication = runner._package.publication
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "new.json"
            args = argparse.Namespace(command="run", report=output, corpus_root=AL2, implementation_report=None)
            with patch.object(publication, "destination_key", wraps=runner.destination_key) as key:
                self.assertIsNone(runner.report_path_error(args))
            self.assertGreater(len(key.call_args_list), 76)
            self.assertEqual(sum(c.args[0] == output for c in key.call_args_list), 2)

    def test_changed_report_parent_is_rejected_through_publication(self):
        publication = runner._package.publication
        for phase in ("scan", "before", "staging"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                safe, other = root / "safe", root / "other"
                safe.mkdir()
                other.mkdir()
                alias = root / "alias"
                alias.symlink_to(safe, target_is_directory=True)
                output = alias / "report.json"
                protected = other / output.name
                # Empty reservations are replaceable, so format checks cannot hide the switch.
                protected.touch()
                args = argparse.Namespace(command="run", report=output, corpus_root=AL2, implementation_report=None)

                def switch():
                    alias.unlink()
                    alias.symlink_to(other, target_is_directory=True)

                def probe(*args, **kwargs):
                    if alias.resolve() == safe:
                        switch()
                    return original(*args, **kwargs)

                if phase == "scan":
                    original = publication._destination_conflict
                    with patch.object(publication, "_destination_conflict", side_effect=probe) as checked:
                        self.assertIn("destination changed", runner.report_path_error(args))
                        checked.assert_called()
                else:
                    runner.check_report_paths(args)
                    if phase == "before":
                        switch()
                    original = publication._ReportStage.prepare
                    with patch.object(publication._ReportStage, "prepare", autospec=True, side_effect=probe) as staged:
                        with self.assertRaisesRegex(SystemExit, "destination changed"):
                            runner.write_reports(args, {})
                        self.assertEqual(staged.call_count, int(phase == "staging"))
                self.assertEqual(protected.read_bytes(), b"")
                self.assertEqual(list(safe.iterdir()), [])

    def test_same_path_cannot_hide_a_different_directory_or_file(self):
        publication = runner._package.publication
        for change in ("parent", "ancestor", "parent-with-file", "new-file", "replacement", "removal"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                parent = root / "reports"
                parent.mkdir()
                output = parent / ("new/report.json" if change == "ancestor" else "report.json")
                if change in ("replacement", "removal"):
                    output.touch()
                args = argparse.Namespace(command="run", report=output, corpus_root=AL2, implementation_report=None)
                runner.check_report_paths(args)
                if change in ("parent", "ancestor", "parent-with-file"):
                    parent.rename(root / "old")
                    parent.mkdir()
                if output.exists():
                    output.rename(root / "previous")
                if change in ("parent-with-file", "new-file", "replacement"):
                    output.write_bytes(b"unrelated")
                before = list(parent.iterdir())
                with patch.object(publication, "_ReportStage", wraps=publication._ReportStage) as stage:
                    with self.assertRaisesRegex(SystemExit, "destination changed"):
                        runner.write_reports(args, {})
                    stage.assert_not_called()
                self.assertEqual(list(parent.iterdir()), before)
                if output.exists():
                    self.assertEqual(output.read_bytes(), b"unrelated")

    def test_replacement_after_staging_cannot_overwrite_an_unrelated_file(self):
        publication = runner._package.publication
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            output = root / "report.json"
            output.touch()
            args = argparse.Namespace(command="run", report=output, corpus_root=AL2, implementation_report=None)
            runner.check_report_paths(args)

            install = publication._install_new

            def swap_after_backup(source, backup, parent):
                identity = install(source, backup, parent)
                output.rename(root / "previous")
                output.write_bytes(b"unrelated")
                return identity

            with patch.object(publication, "_install_new", side_effect=swap_after_backup), \
                    patch.object(os, "replace", wraps=os.replace) as replace:
                with self.assertRaisesRegex(SystemExit, "destination changed"):
                    runner.write_reports(args, {})
                replace.assert_not_called()
            self.assertEqual(output.read_bytes(), b"unrelated")
            self.assertFalse(list(root.glob(".vate-*")))

    def test_staging_identity_is_checked_for_both_publication_paths(self):
        publication = runner._package.publication
        matches = publication._Destination.matches
        for existing in (False, True):
            for change in ("folder", "new", "symlink"):
                with self.subTest(existing=existing, change=change), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory).resolve()
                    first, second = root / "report", root / "implementation"
                    if existing:
                        first.write_bytes(b"previous")
                    moved = root / "moved"

                    def swap(destination, path):
                        if path == second and not moved.exists():
                            folder, = root.glob(".vate-*")
                            staged = folder / "new"
                            if change == "folder":
                                folder.rename(moved)
                                folder.mkdir()
                                os.link(moved / "new", staged)  # Only the directory changed.
                            else:
                                staged.rename(moved)
                                if change == "symlink":
                                    staged.symlink_to(moved)
                                else:
                                    staged.write_bytes(b"unrelated")
                        return matches(destination, path)

                    with patch.object(publication._Destination, "matches", swap), \
                            self.assertRaisesRegex(OSError, "identity changed"):
                        runner.publish_reports([(first, {"x": 1}), (second, {})])
                    self.assertEqual(first.read_bytes() if first.exists() else None, b"previous" if existing else None)
                    self.assertFalse(second.exists())
                    staged, = root.glob(".vate-*/new")
                    if change == "new":
                        self.assertEqual(staged.read_bytes(), b"unrelated")
                    else:
                        self.assertEqual(staged.is_symlink(), change == "symlink")
                        self.assertEqual(runner.read_json(staged), {"x": 1})

    def test_rollback_refuses_a_replaced_backup_or_folder(self):
        for change in ("folder", "previous", "symlink"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                first, second, moved = root / "report", root / "implementation", root / "moved"
                first.write_bytes(b"old report")
                second.write_bytes(b"old implementation")
                replace = os.replace

                def interrupt(source, target):
                    if target == second:
                        folder, = (p for p in root.glob(".vate-*") if p != source.parent)
                        backup = folder / "previous"
                        if change == "folder":
                            folder.rename(moved)
                            folder.mkdir()
                            os.link(moved / "previous", backup)
                        else:
                            backup.rename(moved)
                            if change == "symlink":
                                backup.symlink_to(moved)
                            else:
                                backup.write_bytes(b"unrelated")
                        raise OSError("interrupted")
                    replace(source, target)

                with patch.object(os, "replace", interrupt), self.assertRaisesRegex(OSError, "rollback.*identity"):
                    runner.publish_reports([(first, {"x": 1}), (second, {})])
                self.assertEqual(runner.read_json(first), {"x": 1})
                self.assertEqual(second.read_bytes(), b"old implementation")
                backup, = root.glob(".vate-*/previous")
                self.assertEqual(backup.is_symlink(), change == "symlink")
                self.assertEqual(backup.read_bytes(), b"unrelated" if change == "previous" else b"old report")

    def test_cleanup_removes_only_the_entries_created_by_this_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            output = root / "report"
            link = os.link

            def inject(source, target):
                link(source, target)
                (source.parent / "previous").write_bytes(b"not a backup")
                (source.parent / "other").mkdir()
                (source.parent / "other/keep").write_bytes(b"unrelated")

            with patch.object(os, "link", inject):
                runner.publish_reports([(output, {"x": 1})])
            self.assertEqual(runner.read_json(output), {"x": 1})
            folder, = root.glob(".vate-*")
            self.assertFalse((folder / "new").exists())
            self.assertEqual((folder / "previous").read_bytes(), b"not a backup")
            self.assertEqual((folder / "other/keep").read_bytes(), b"unrelated")

    def test_rollback_leaves_a_later_writers_pair_intact(self):
        for mode in ("new", "existing", "copy"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                first, second = root / "report", root / "implementation"
                if mode == "existing":
                    first.write_bytes(b"previous report")
                    second.write_bytes(b"previous implementation")
                later = [(first, {"writer": "B"}), (second, {"writer": "B"})]
                link, replace, copy = os.link, os.replace, shutil.copyfileobj
                published = False

                def publish_later():
                    nonlocal published
                    if not published:
                        published = True
                        runner.publish_reports(later)

                def install(source, target):
                    if mode == "copy":
                        raise OSError("hard links unavailable")
                    (replace if mode == "existing" else link)(source, target)
                    if target == first:
                        publish_later()

                def copy_and_publish(src, dst):
                    copy(src, dst)
                    dst.flush()
                    if Path(dst.name) == first:
                        publish_later()

                with patch.object(os, "replace" if mode == "existing" else "link", install), \
                        patch.object(shutil, "copyfileobj", copy_and_publish):
                    with self.assertRaisesRegex(OSError, "rollback") as error:
                        runner.publish_reports([(first, {"writer": "A"}), (second, {"writer": "A"})])
                self.assertTrue(published)
                for path, data in later:
                    self.assertEqual(runner.read_json(path), data)
                backups = list(root.glob(".vate-*/previous"))
                if mode == "existing":
                    self.assertEqual([p.read_bytes() for p in backups], [b"previous report"])
                    self.assertIn(str(backups[0]), str(error.exception))
                else:
                    self.assertFalse(backups)

    def test_rollback_and_cleanup_do_not_follow_a_replaced_parent(self):
        for same_file in (False, True):
            with self.subTest(same_file=same_file), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                parent, old = root / "reports", root / "moved"
                parent.mkdir()
                first, second = parent / "report", parent / "implementation"
                first.write_bytes(b"previous")
                second.write_bytes(b"previous")
                replace = os.replace

                def swap(source, target):
                    replace(source, target)
                    if target == first:
                        parent.rename(old)
                        parent.mkdir()
                        if same_file:
                            os.link(old / first.name, first)
                        else:
                            first.write_bytes(b"unrelated")
                        second.write_bytes(b"unrelated")
                        for folder in old.glob(".vate-*"):
                            (parent / folder.name).mkdir()
                            (parent / folder.name / "keep").touch()

                with patch.object(os, "replace", swap), self.assertRaisesRegex(OSError, "rollback"):
                    runner.publish_reports([(first, {"x": 1}), (second, {"y": 2})])
                self.assertEqual(first.read_bytes(), (old / first.name).read_bytes() if same_file else b"unrelated")
                self.assertEqual(second.read_bytes(), b"unrelated")
                self.assertEqual(len(list(parent.glob(".vate-*/keep"))), 2)
                self.assertIn(b"previous", [p.read_bytes() for p in old.glob(".vate-*/previous")])

    def test_failed_copy_cannot_remove_a_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report"

            def interrupt(src, dst):
                output.rename(output.with_suffix(".partial"))
                output.write_bytes(b"replacement")
                raise OSError("interrupted")

            with patch.object(os, "link", side_effect=OSError("unsupported")), \
                    patch.object(shutil, "copyfileobj", interrupt), self.assertRaisesRegex(OSError, "interrupted"):
                runner.publish_reports([(output, {"x": 1})])
            self.assertEqual(output.read_bytes(), b"replacement")

    def test_rollback_does_not_follow_a_link_to_the_installed_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            first, second, moved = root / "report", root / "implementation", root / "moved"
            link = os.link

            def switch(source, target):
                link(source, target)
                if target == first:
                    first.rename(moved)
                    first.symlink_to(moved)
                    second.write_bytes(b"another writer")

            with patch.object(os, "link", switch), self.assertRaisesRegex(OSError, "rollback"):
                runner.publish_reports([(first, {"x": 1}), (second, {"y": 2})])
            self.assertTrue(first.is_symlink())
            self.assertEqual(runner.read_json(moved), {"x": 1})
            self.assertEqual(second.read_bytes(), b"another writer")

    def test_stopped_compare_only_publishes_the_diagnostic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            report, implementation = root / "new/report.json", root / "implementation.json"
            earlier = root / "earlier.json"
            earlier.write_bytes(b"preserve")
            implementation.symlink_to(earlier)
            args = argparse.Namespace(command="compare", report=report, corpus_root=AL2,
                                      sut_results=root / "submission/missing.json",
                                      implementation_report=implementation)
            self.assertIsNone(runner.report_path_error(args, stopped=True))
            runner.write_comparison_diagnostic(args, {"cases": []})
            self.assertEqual(runner.read_json(report), {"cases": []})
            self.assertTrue(implementation.is_symlink())
            self.assertEqual(earlier.read_bytes(), b"preserve")


if __name__ == "__main__":
    unittest.main()

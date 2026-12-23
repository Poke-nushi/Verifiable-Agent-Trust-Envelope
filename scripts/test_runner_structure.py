"""Negative controls for the repository's runner boundary checks."""
import ast
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest

import check_repo
import check_runner_structure as guard


ROOT = guard.ROOT
SCRIPTS = ROOT / "scripts"
LAYERS = guard.literal(guard.parse(SCRIPTS / "vate_conformance.py"), "_LAYERS")
OWNERS = guard.literal(guard.parse(SCRIPTS / "_vate_conformance/seams.py"), "_DEFINING_MODULE")


class RunnerStructureTests(unittest.TestCase):
    def test_current_runner(self):
        guard.check()

    def test_invalid_edges_and_io_are_rejected(self):
        for module, statements in {
            "contracts": ("from .receipt_rules import get_path", "from . import contracts",
                          "from .. import json_codec", "from . import vate_inputs",
                          "import vate_inputs as data", "from . import seams", "import sources",
                          "import subprocess as proc", "from tempfile import TemporaryDirectory",
                          "from builtins import open as read", "open(path)", "Path.open(p)",
                          "p.read_bytes()", "p.read_text()", "p.write_bytes(b'')", "p.write_text('')",
                          "import sys as s\ns.stderr.write('')", "from sys import stdout as out", "print(0)"),
            "evidence_checks": ("from . import vate_inputs as data", "open(path)", "path.read_text()"),
            "bundle": ("from .comparison import run_corpus", "from . import comparison as score",
                       "import scripts._vate_conformance.comparison", "from . import publication"),
            "seams": ("from . import contracts",),
        }.items():
            for statement in statements:
                with self.subTest(module=module, statement=statement), self.assertRaises(ValueError):
                    guard.check_module(module, ast.parse(statement), LAYERS, OWNERS)

    def test_seam_bypasses_unknown_names_and_upward_views(self):
        for statement in (
            "read_case_artifact(case, key)", "r = _read_case_source", "other.sha256_file(path)",
            "from .artifact_access import read_case_artifact as read", "from .contracts import *",
            "seams.case_expectations()", "seams.main()", "s = seams", "getattr(seams, name)",
            "seams = other", "def f(seams): pass", "seams.ROOT = '/tmp'",
        ):
            with self.subTest(statement=statement), self.assertRaises(ValueError):
                guard.check_module("sut_artifacts", ast.parse(statement), LAYERS, OWNERS)
        valid = "from . import vate_inputs as _inputs\ndef f(): return seams.required_sut_artifacts(seams.ROOT)"
        self.assertEqual(guard.check_module("sut_artifacts", ast.parse(valid), LAYERS, OWNERS),
                         {"required_sut_artifacts", "ROOT"})

    def test_pure_rules_cannot_acquire_modules_code_or_seams(self):
        for statement in (
            "import os", "import pathlib", "from socket import socket", "import builtins as b",
            "eval('0')", "exec('pass')", "compile('1', 'text', 'exec')", "__import__('os')",
            "import json\ngetattr(json, '__builtins__')",
            "from .json_codec import strict_json_loads as decode", "from .json_codec import ROOT",
            "def f(): return strict_json_loads('0')", "def f(): return ROOT",
        ):
            with self.subTest(statement=statement), self.assertRaises(ValueError):
                guard.check_module("contracts", ast.parse(statement), LAYERS, OWNERS)

    def test_seams_require_call_time_and_named_imports(self):
        for statement in (
            "cached = seams.ROOT", "seams.strict_json_loads('0')",
            "class C: cached = seams.sha256_file", "def f(fn=seams.sha256_file): pass",
            "from . import artifact_access as access", "from . import vate_inputs as source",
            "from .artifact_access import seams as cached", "def seams(): pass",
            "def f(): from .json_codec import digest_descriptor",
            "def f(obj, key): return getattr(obj, key)",
            "from builtins import getattr as lookup\ndef f(obj, key): return lookup(obj, key)",
            "import builtins\ndef f(obj, key): return builtins.getattr(obj, key)",
            "def f(obj): return getattr(obj, 'sha256_file')",
        ):
            with self.subTest(statement=statement), self.assertRaises(ValueError):
                guard.check_module("sut_artifacts", ast.parse(statement), LAYERS, OWNERS)

    def test_missing_globals_are_not_hidden_by_another_local_scope(self):
        valid = ("from .json_codec import digest_descriptor as describe\n"
                 "def f(values):\n"
                 "    def inner(item): return describe(item)\n"
                 "    return [inner(x) for x in values if isinstance(x, dict)]\n")
        guard.check_module("contracts", ast.parse(valid), LAYERS, OWNERS)
        with self.assertRaisesRegex(ValueError, "undefined name inner"):
            guard.check_module("contracts", ast.parse(valid + "def g(): return inner({})"), LAYERS, OWNERS)

    def test_layers_cannot_access_the_namespace_indirectly(self):
        for layer in LAYERS:
            for statement in (
                "globals()['__all__'] = []", "globals().update(__all__=[])",
                "ns = locals", "vars()['__all__'] += ['extra']", "lookup = globals",
                "from builtins import vars as lookup", "import builtins\nlookup = builtins.locals",
                "import builtins\nlookup = getattr(builtins, 'globals')",
            ):
                with self.subTest(layer=layer, statement=statement), self.assertRaisesRegex(
                    ValueError, "namespace|unapproved receipt dependency builtins",
                ):
                    guard.check_module(layer, ast.parse(statement), LAYERS, OWNERS)

    def test_all_must_be_fully_declared_at_module_level(self):
        declaration = "__all__ = ['first']\n"
        self.assertEqual(guard.layer_exports("sample", ast.parse(declaration + "__all__ += ['last']")),
                         ["first", "last"])
        for update in (
            "__all__ = ['other']", "__all__.append('other')", "__all__.extend(['other'])",
            "__all__[0] = 'other'", "del __all__[:]", "__all__ *= 2", "__all__ += names",
            "alias = __all__\nalias.append('other')", "if flag: __all__ = []",
            "if flag: __all__ += ['other']", "def f():\n    global __all__\n    __all__ = []",
            "__all__: list = []", "x = __all__ = []", "del __all__",
            "match items:\n    case [*__all__]: pass",
        ):
            with self.subTest(update=update), self.assertRaisesRegex(ValueError, "__all__"):
                guard.layer_exports("sample", ast.parse(declaration + update))
        with self.assertRaisesRegex(ValueError, "__all__"):
            guard.layer_exports("sample", ast.parse("__all__ = ()\n__all__ += ['other']"))

    def test_facade_reservations_match_actual_bindings(self):
        source = (SCRIPTS / "vate_conformance.py").read_text()
        for edited in (
            source + "\n_new_helper = 1", source + "\nimport os as _os",
            source + "\nif True:\n    def _extra(): pass",
            source.replace('"_load_file",', '"_absent",', 1),
            source.replace('"_load_file",', '"_load_file", "_load_file",', 1),
        ):
            with self.assertRaisesRegex(ValueError, "_FACADE_EXPORTS"):
                guard.export_origins(ast.parse(edited), {})

    def test_literal_patches_must_reach_a_declared_target(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test_patch.py"
            for call in ("patch.object(runner, 'sha256_flie', stub)",
                         "mock.patch.object(subject, 'run_corpus', stub)",
                         "p = patch.object\np(runner, '_run_corpus', stub)",
                         "def test():\n    p = mock.patch.object\n    p(target=subject, attribute='_run_corpus')",
                         "for key in ('_run_corpus',): patch.object(runner, key, stub)",
                         "keys = ['sha256_file', '_run_corpus']\nfor key in keys: mock.patch.object(subject, key)",
                         "p = mock.patch.object\nfor key in ['ROOT', '_run_corpus']: p(subject, key)",
                         "patch.object(runner._CaseReview, 'missing_method', stub)",
                         "alias = subject\nother = alias\npatch.object(other, 'datetime')",
                         "x, y = (subject, obj)\npatch.object(x, 'datetime')",
                         "for module in (other, runner): patch.object(module, 'datetime')",
                         "pairs = ((a, b), (c, subject))\nfor caller, m in pairs: patch.object(m, 'datetime')",
                         "alias = load_runner(subject.__file__)\nmock.patch.object(alias, 'json')",
                         "mock.patch.object(check_repo.load_vate_conformance_module(), 'json')",
                         "patch('vate_conformance.datetime')", "mock.patch('scripts.vate_conformance.datetime')",
                         "patch.multiple('vate_conformance', ROOT=stub, datetime=stub)",
                         "mock.patch.multiple(subject, **{'datetime': stub})",
                         "from unittest.mock import patch as p\np.object(target=runner, attribute='datetime')"):
                path.write_text("import vate_conformance as subject\nrunner = subject\n" + call)
                with self.subTest(call=call), self.assertRaisesRegex(ValueError, "unregistered runner patch"):
                    guard.check_patches(path, OWNERS, {"_CaseReview": {"read_fixture"}})

    def test_patch_targets_follow_file_loads_and_rebinding(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test_patch.py"
            for source in (
                "runner = unittest.TextTestRunner()",
                "import vate_conformance as runner\nrunner = unittest.TextTestRunner()",
                "spec = util.spec_from_file_location('other', 'other.py')\nrunner = util.module_from_spec(spec)",
            ):
                path.write_text(source + "\npatch.object(runner, 'run', stub)\n")
                with self.subTest(source=source):
                    guard.check_patches(path, OWNERS, {})
            for source in (
                "spec = util.spec_from_file_location('bound_runner_tests', root / 'scripts/vate_conformance.py')\n"
                "runner = util.module_from_spec(spec)\nspec.loader.exec_module(runner)\nsubject = runner",
                "path = root / 'vate_conformance.py'\nspec = util.spec_from_file_location('local', path)\n"
                "subject = util.module_from_spec(spec)",
                "path = root / 'vate_conformance.py'\nsubject = load_runner(path)",
                "subject = check_repo.load_vate_conformance_module()",
                "subject = importlib.import_module('vate_conformance')",
                "import scripts.vate_conformance\nsubject = scripts.vate_conformance",
            ):
                path.write_text(source + "\npatch.object(subject, 'json', stub)\n")
                with self.subTest(source=source), self.assertRaisesRegex(ValueError, "unregistered runner patch"):
                    guard.check_patches(path, OWNERS, {})

    def test_runner_patch_targets_survive_reload_iteration_and_attribute_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test_patch.py"
            for call in (
                "runner = importlib.reload(runner)\np(runner, '_run_corpus')",
                "from importlib import reload as refresh\np(refresh(runner), '_run_corpus')",
                "refresh = importlib.reload\nalias = refresh(runner)\np(alias, '_run_corpus')",
                "[p(runner, key) for key in ('_run_corpus',)]",
                "list(p(subject, key) for subject in [runner] for key in ['_run_corpus'])",
                "{key: p(runner, key) for key in ['_run_corpus']}",
                "{p(runner, key) for _, key in enumerate(['_run_corpus'])}",
                "cases = [('ROOT', 1), ('_run_corpus', 2)]\n"
                "for i, (key, n) in enumerate(cases, 1): p(runner, key)",
                "self.x = runner\np(self.x, '_run_corpus')",
                "cls.review = runner._CaseReview\np(cls.review, 'missing')",
                "class Test:\n    def test(self): p(self.subject, '_run_corpus')\n"
                "    def setUp(self): self.subject = runner",
                "class Test:\n    @classmethod\n    def setUpClass(cls): cls.subject = runner\n"
                "    def test(self): p(self.subject, '_run_corpus')",
                "p(sys.modules['vate_conformance'], '_run_corpus')",
                "from sys import modules as registry\np(registry['vate_conformance'], 'missing')",
                "import sys as system\nalias = system.modules['scripts.vate_conformance']\np(alias, 'missing')",
                "from vate_conformance import _CaseReview as Review\np(Review, 'missing')",
                "def load_runner(): return runner\np(load_runner(), '_run_corpus')",
                "spec = util.spec_from_file_location('subject', Path(path).with_name('vate_conformance.py'))\n"
                "p(util.module_from_spec(spec), '_run_corpus')",
                "key = '_run_corpus'\nif flag: key = 'ROOT'\np(runner, key)",
                "key = '_run_corpus'\npatch(f'vate_conformance.{key}')",
            ):
                path.write_text("import vate_conformance as runner\np = patch.object\n" + call)
                with self.subTest(call=call), self.assertRaisesRegex(ValueError, "unregistered runner patch"):
                    guard.check_patches(path, OWNERS, {"_CaseReview": {"read_fixture"}})

    def test_partial_or_unknown_attribute_names_fail_closed_on_runner_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test_patch.py"
            for call in (
                "patch.object(r, key())", "patch.object(r._CaseReview, key)",
                "patch.object(target=r, attribute=key)", "patch.multiple(r, **options)",
                "patch.multiple(r, **{key: stub})", "patch.multiple(r, **{'ROOT': stub, **options})",
                "for key in ('ROOT', unknown): patch.object(r, key)",
                "for _, key in enumerate(unknown): patch.object(r, key)",
                "key = get_name() if flag else 'ROOT'\npatch.object(r, key)",
                "keys = ['ROOT', unknown]\n[patch.object(r, key) for key in keys]",
                "if flag: key = unknown\nelse: key = 'ROOT'\npatch.object(r, key)",
                "patch('vate_conformance.' + key)", "patch(f'scripts.vate_conformance._CaseReview.{method}')",
            ):
                path.write_text("import vate_conformance as r\n" + call)
                with self.subTest(call=call), self.assertRaisesRegex(ValueError, "unresolved runner patch"):
                    guard.check_patches(path, OWNERS, {"_CaseReview": {"read_fixture"}})

    def test_class_and_exception_paths_preserve_runner_aliases(self):
        for source in (
            "class T(TestCase):\n    subject = runner\n    def test(self): p(self.subject, 'bad')",
            "class T(TestCase):\n    subject = runner\n    def test(self): p(T.subject, 'bad')",
            "class T:\n    subject = runner\n    @classmethod\n    def test(cls): p(cls.subject, 'bad')",
            "class Base: subject = runner\nclass Mid(Base): pass\n"
            "class T(Mid):\n    def test(self): p(self.subject, 'bad')",
            "class Base:\n    def setUp(self): self.subject = runner\n"
            "class T(Base):\n    def test(self): p(self.subject, 'bad')",
            "class Base:\n    @classmethod\n    def setUpClass(cls): cls.subject = runner\n"
            "class T(Base):\n    def test(self): p(self.subject, 'bad')",
            "try: import vate_conformance as subject\nexcept ImportError: subject = None\np(subject, 'bad')",
            "try: subject = runner\nexcept OSError: subject = None\n"
            "except Exception: subject = other\nfinally: p(subject, 'bad')",
            "try: f()\nexcept ValueError: subject = runner\nelse: subject = other\np(subject, 'bad')",
        ):
            tree = ast.parse("import vate_conformance as runner\np = patch.object\n" + source)
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "unregistered runner patch"):
                guard.PatchTargets("test_patch.py", OWNERS, {}).visit(tree)

    def test_computed_runner_patch_strings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test_patch.py"
            for source in (
                "patch('vate_' + 'conformance.datetime')",
                "suffix = 'conformance'\npatch(f'vate_{suffix}.{key}')",
            ):
                path.write_text(source)
                with self.subTest(source=source), self.assertRaisesRegex(ValueError, "runner patch"):
                    guard.check_patches(path, OWNERS, {})
        for source in (
            "MODULE = 'vate_conformance'\npatch(MODULE + '.datetime')",
            "name = 'run_corpus'\npatch(f'vate_conformance._{name}')",
            "mod = 'vate_conformance'\nkey = 'datetime'\npatch(f'scripts.{mod}.{key}')",
            "name = 'datetime'\npatch('vate_conformance.{}'.format(name))",
            "name = 'datetime'\npatch('vate_conformance.%s' % name)",
            "module = 'vate_conformance'\npatch.multiple('scripts.' + module, datetime=stub)",
        ):
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "unregistered runner patch"):
                guard.PatchTargets("test_patch.py", OWNERS, {}).visit(ast.parse(source))
        for expr in (
            "f'vate_conformance.{key}'", "f'vate_conformance._{name}'", "f'{prefix}.vate_conformance.{key}'",
            "'vate_conformance' + suffix", "'vate_conformance.{}'.format(key)", "'vate_conformance.%s' % key",
            "f'vate_conformance.{key!r}'", "f'vate_conformance.{key:10}'",
            "'{}.{}'.format('vate_conformance', key)", "'%s.%s' % ('vate_conformance', key)",
            "'vate_conformance.ROOT' if flag else unknown",
        ):
            for call in ("patch(target)", "patch.multiple(target=target, ROOT=stub)"):
                source = f"target = {expr}\nif flag: target = 'other.module'\n{call}"
                with self.subTest(source=source), self.assertRaisesRegex(ValueError, "unresolved runner patch"):
                    guard.PatchTargets("test_patch.py", OWNERS, {}).visit(ast.parse(source))

    def test_patch_tracking_distinguishes_unrelated_loaders_and_local_scopes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "test_patch.py"
            for source in (
                "def load_runner(): return unittest.TextTestRunner()\npatch.object(load_runner(), 'run')",
                "import vate_conformance\ndef load_runner(path): return unittest.TextTestRunner()\n"
                "patch.object(load_runner(vate_conformance.__file__), 'run')",
                "from other import load_runner\npatch.object(load_runner(), 'run')",
                "patch.object(other.modules['vate_conformance'], 'run')",
                "runner = load_runner('other.py')\npatch.object(runner, key)",
                "import vate_conformance as r\ndef f(r): patch.object(r, key)",
                "import vate_conformance as r\nkey = 'ROOT'\n"
                "[patch.object(r, key) for key in ('sha256_file',)]\npatch.object(r, key)",
                "import vate_conformance as r\n[patch.object(r, key) for r in [other]]",
                "import vate_conformance as r\nfor i, (key, n) in enumerate([('ROOT', 1)]): patch.object(r, key)",
                "import vate_conformance as r\npatch.object(r.sources, key)\npatch.object(r._package.bundle, key)",
                "import vate_conformance as r\nself.x = r\nself.x = other\npatch.object(self.x, key)",
                "import vate_conformance as r\npatch.object(r, 'ROOT' if flag else 'sha256_file')",
                "key = 'ROOT' if flag else 'sha256_file'\npatch(f'vate_conformance.{key}')",
                "mod = 'vate_conformance'\nkey = 'ROOT'\npatch(f'scripts.{mod}.{key}')",
                "mod = 'vate_conformance'\npatch(mod + '.ROOT')\npatch.multiple('scripts.' + mod, ROOT=stub)",
                "patch('vate_conformance.{}'.format('ROOT'))\npatch('vate_conformance.%s' % 'sha256_file')",
                "target = f'other.{key}'\npatch(target)\npatch.multiple(target, datetime=stub)",
                "import vate_conformance as r\nclass Base: subject = r\n"
                "class Other:\n    subject = other\n    def test(self): patch.object(self.subject, key)",
                "import vate_conformance as r\ntry: x = r\nexcept: x = None\n"
                "finally: x = other\npatch.object(x, key)",
            ):
                path.write_text(source)
                with self.subTest(source=source):
                    guard.check_patches(path, OWNERS, {})

    def test_valid_patches_use_the_actual_helper_or_owner(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "helper.py"
            path.write_text(
                "from scripts import vate_conformance as r\n"
                "runner = r\n"
                "patch.object(r.sources, 'read')\n"
                "patch('vate_conformance.sources.info')\n"
                "patch.multiple(r, ROOT=stub, strict_json_loads=stub)\n"
                "patch.object(r._CaseReview, 'read_fixture')\n"
                "def one():\n"
                "    p = mock.patch.object\n"
                "    for key in ('ROOT', '_read_case_source'): p(r, key)\n"
                "    p = another_function\n"
                "    p(r, '_run_corpus')\n"
                "def two(): p(r, '_run_corpus')\n"
                "for caller, impl in ((b.core, b.core), (runner, runner._package.json_codec)):\n"
                "    patch.object(impl, 'datetime')\n"
            )
            guard.check_patches(path, OWNERS, {"_CaseReview": {"read_fixture"}})


class RunnerMaintenanceTests(unittest.TestCase):
    def test_registration_covers_scripts_and_separate_ci_commands(self):
        check_repo.check_runner_test_registration()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scripts = root / "scripts"
            scripts.mkdir()
            for path in SCRIPTS.glob("test_*.py"):
                (scripts / path.name).touch()
            check_repo.check_runner_test_registration(root)
            extra = scripts / "test_new.py"
            extra.touch()
            with self.assertRaisesRegex(RuntimeError, "unregistered.*test_new"):
                check_repo.check_runner_test_registration(root)
            extra.unlink()
            workflow = root / ".github/workflows/ci.yml"
            workflow.parent.mkdir(parents=True)
            commands = [f"  run: python -B -m unittest discover -s scripts -p '{test}.py' -v\n"
                        for test in check_repo.CI_ONLY_TESTS]
            workflow.write_text("".join(commands))
            check_repo.check_runner_test_registration(root)
            workflow.write_text(f"  run: python -m py_compile scripts/{check_repo.CI_ONLY_TESTS[0]}.py\n"
                                + "# " + "".join(commands))
            with self.assertRaisesRegex(RuntimeError, check_repo.CI_ONLY_TESTS[0]):
                check_repo.check_runner_test_registration(root)
            (scripts / "test_runner_structure.py").unlink()
            with self.assertRaisesRegex(RuntimeError, "missing files.*test_runner_structure"):
                check_repo.check_runner_test_registration(root)

    def test_local_environments_are_excluded_but_fixture_links_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "scripts"
            source.mkdir()
            for name in ("venv", ".venv", "__pycache__", "node_modules"):
                (source / name).mkdir()
                (source / name / "python").symlink_to(sys.executable)
            check_repo.copy_fixture_tree(source, root / "copy")
            self.assertEqual(list((root / "copy").iterdir()), [])
            (source / "helper.py").symlink_to(sys.executable)
            with self.assertRaisesRegex(RuntimeError, "linked fixture"):
                check_repo.copy_fixture_tree(source, root / "copy-with-link")


class RunnerInventoryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        handoff = "reference/runtime-handoff-sample"
        shutil.copytree(ROOT / handoff, self.root / handoff)
        inventory = json.loads((SCRIPTS / "runtime_handoff_inventory.json").read_bytes())
        files = {*inventory["original_files"], *inventory["added_files"],
                 "scripts/sync_evaluator_pins.py", "scripts/sync_runtime_handoff_sample.py",
                 "reference/receipt-linkage-example/expected-results.json",
                 "reference/recipient-jcs-signature-authority/jcs_recipient_trial.py"}
        for name in files:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, path)

    def check_sync(self, name, drift):
        result = subprocess.run([sys.executable, "-B", self.root / "scripts" / name, "--check"],
                                capture_output=True, text=True, cwd=self.root)
        self.assertEqual(result.returncode, int(drift), result.stderr)
        response = json.loads(result.stdout)
        self.assertEqual(response["status"], "drift" if drift else "ok")
        return response["changed"]

    def test_patch_checks_include_helpers_but_skip_frozen_history(self):
        for folder in ("scripts/.venv", "scripts/__pycache__", "reference/venv", "reference/adapter/node_modules"):
            path = self.root / folder / "helper.py"
            path.parent.mkdir(parents=True)
            path.write_text("patch('vate_conformance.datetime')\n")
        for name in ("scripts/helper.py", "reference/adapter/helper.py",
                     "reference/historical-runtime/helper.py"):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("from unittest.mock import patch\npatch('vate_conformance.datetime')\n")
            with self.subTest(name=name):
                if "historical-runtime" in path.parts:
                    guard.check(self.root)
                else:
                    with self.assertRaisesRegex(ValueError, "unregistered runner patch"):
                        guard.check(self.root)
            path.unlink()

    def test_duplicate_exports_fail_statically_and_at_load(self):
        facade = self.root / "scripts/vate_conformance.py"
        module = self.root / "scripts/_vate_conformance/publication.py"
        original = module.read_text()
        for key, owner in (
            ("digest_descriptor", "json_codec"), ("_run_corpus", "comparison"),
            ("write_json", "publication"), ("_main", "publication"),
            ("ROOT", "vate_conformance"), ("EVIDENCE_VOCABULARY_PATH", "vate_conformance"),
            ("sources", "vate_conformance"), ("_package", "vate_conformance"),
            ("load_evidence_vocabulary", "vate_conformance"),
            ("_LAYERS", "vate_conformance"), ("_PRIVATE", "vate_conformance"),
            ("_FACADE_EXPORTS", "vate_conformance"), ("_load_file", "vate_conformance"),
            ("_sys", "vate_conformance"),
        ):
            if key == "digest_descriptor":
                module.write_text(original + f"\n__all__ += ({key!r},)\n")
            else:
                module.write_text(original.replace("__all__ = (", f"__all__ = ({key!r},", 1))
            error = f"duplicate runner export '{key}': {owner} and publication"
            with self.subTest(key=key, mode="static"), self.assertRaisesRegex(ValueError, error):
                guard.check(self.root)
            with self.subTest(key=key, mode="runtime"), self.assertRaisesRegex(RuntimeError, error):
                runpy.run_path(str(facade))

    def test_dunders_and_private_collisions_fail_statically_and_at_load(self):
        facade = self.root / "scripts/vate_conformance.py"
        module = self.root / "scripts/_vate_conformance/publication.py"
        loader, layer = facade.read_text(), module.read_text()
        for key in ("__name__", "__spec__", "__all__", "__custom__", "_load_runner", "_Path"):
            for private in (False, True):
                facade.write_text(loader.replace('"_main",', f'"_main", {key!r},', 1) if private else loader)
                module.write_text(layer if private else layer + f"\n__all__ += ({key!r},)\n")
                error = f"runner export '{key}'"
                with self.subTest(key=key, private=private), self.assertRaisesRegex(ValueError, error):
                    guard.check(self.root)
                with self.subTest(key=key, private=private), self.assertRaisesRegex(RuntimeError, error):
                    runpy.run_path(str(facade))

    def test_new_layer_needs_no_seam_renumbering(self):
        scripts = self.root / "scripts"
        facade = scripts / "vate_conformance.py"
        facade.write_text(facade.read_text().replace('    "artifact_access",', '    "extra", "artifact_access",', 1))
        extra = scripts / "_vate_conformance/extra.py"
        extra.write_text("__all__ = ['extra_value']\nextra_value = 42\n")
        path = scripts / "runtime_handoff_inventory.json"
        inventory = json.loads(path.read_bytes())
        inventory["added_files"].append(extra.relative_to(self.root).as_posix())
        path.write_text(json.dumps(inventory))
        guard.check(self.root)
        loaded = runpy.run_path(str(facade))
        self.assertEqual(loaded["extra_value"], 42)
        package = loaded["_package"]
        self.assertIs(package.extra.seams.strict_json_loads, loaded["strict_json_loads"])
        self.assertFalse(hasattr(package.extra.seams, "sha256_file"))
        self.assertIs(package.artifact_access.seams.sha256_file, loaded["sha256_file"])
        extra.write_text("__all__ = ()\ndef read(path): return seams.sha256_file(path)\n")
        with self.assertRaisesRegex(ValueError, "higher layer.*artifact_access"):
            guard.check(self.root)

    def test_cli_and_rule_edits_have_different_pin_boundaries(self):
        pins, handoff = "sync_evaluator_pins.py", "sync_runtime_handoff_sample.py"
        self.check_sync(pins, False)
        self.check_sync(handoff, False)
        for part in ("publication", "receipt_rules"):
            relative = f"scripts/_vate_conformance/{part}.py"
            path = self.root / relative
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            changed = self.check_sync(pins, part == "receipt_rules")
            if part == "receipt_rules":
                self.assertIn("reference/receipt-linkage-example/SOURCE-PINS.json", changed)
            self.assertIn(relative, self.check_sync(handoff, True))
            self.assertEqual(path.read_bytes(), original + b"\n")
            path.write_bytes(original)

    def test_mismatched_selectors_or_inventory(self):
        guard.check_sources(self.root, LAYERS)
        for name in ("reference/receipt-linkage-example/recipient_example.py",
                     "scripts/sync_evaluator_pins.py", "scripts/runtime_handoff_inventory.json",
                     "reference/required-records/NATIVE-SOURCES.json",
                     "reference/s3-observation-example/contract.py"):
            path = self.root / name
            before = path.read_bytes()
            changed = before.replace(b"receipt_rules", b"publication")
            self.assertNotEqual(before, changed)
            path.write_bytes(changed)
            with self.subTest(name=name), self.assertRaises(ValueError):
                guard.check_sources(self.root, LAYERS)
            path.write_bytes(before)


if __name__ == "__main__":
    unittest.main()

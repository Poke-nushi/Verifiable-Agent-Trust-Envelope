#!/usr/bin/env python3
"""Runnable VATE AL2 v0.3 conformance corpus checker.

This runner intentionally uses only the Python standard library.
It validates the machine-readable behavior that matters for early interop:
decision outcomes, reason codes, attenuation shape, digest-bound references,
trust-bundle lookups, and post-execution linkage.
"""

import importlib.util as _util
import sys as _sys
from contextvars import ContextVar as _ContextVar
from importlib.machinery import ModuleSpec as _ModuleSpec
from pathlib import Path as _Path
from types import FunctionType as _FunctionType, ModuleType as _ModuleType
from uuid import uuid4 as _uuid4

# Import only these files, in dependency order. The package has no search
# path, so neither a different suffix nor a package directory can win a lookup.
_LAYERS = (
    "json_codec",
    "contracts",
    "receipt_rules",
    "artifact_access",
    "sut_artifacts",
    "evidence_checks",
    "corpus",
    "binding",
    "fixtures",
    "comparison",
    "bundle",
    "publication",
)

# Declare the attributes published only after a successful load. The structure
# check compares all module bindings, including these, with the reservation.
ROOT: _Path
EVIDENCE_VOCABULARY_PATH: _Path
sources: _ModuleType
_package: _ModuleType
load_evidence_vocabulary: _FunctionType
_FACADE_EXPORTS = (
    "ROOT", "EVIDENCE_VOCABULARY_PATH", "sources", "_package", "load_evidence_vocabulary",
    "_util", "_sys", "_ContextVar", "_ModuleSpec", "_Path", "_FunctionType", "_ModuleType", "_uuid4",
    "_LAYERS", "_FACADE_EXPORTS", "_PRIVATE", "_load_file", "_available_inputs", "_load_inputs", "_load_runner",
)

# Keep the original private entry points used by in-process callers. In
# particular, patching methods of either class must reach the real instances.
_PRIVATE = {
    "artifact_access": (
        "_ArtifactSelection", "_SourceFailure", "_known_source_failure", "_remember_source_failure",
        "_RUN_READ_ERRORS", "_record_run_read_failure", "_source_error_kind", "_source_io_failure",
        "_read_case_source", "_CaseReview", "_CASE_REVIEW", "_observe_case_reads",
    ),
    "sut_artifacts": ("_ComparisonInputs",),
    "evidence_checks": ("_FixtureBasis", "_observe_linkage"),
    "corpus": (
        "_CorpusSnapshot", "_select_binding_members", "_select_submission", "_other_linked_definition",
        "_artifact_selection_failures", "_build_corpus_manifest",
    ),
    "binding": ("_binding_with_read_failures", "_finish_reference_case"),
    "fixtures": ("_make_corpus_index", "_evaluate_fixture"),
    "comparison": ("_run_corpus", "_compare_sut_results"),
    "bundle": ("_verify_report_bundle",),
    "publication": ("_main",),
}


def _load_file(package, name: str, path: _Path, *, visible=(), exports=None):
    qualified = f"{package.__name__}.{name}"
    spec = _util.spec_from_file_location(qualified, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"runner module unavailable: {name}")
    module = _util.module_from_spec(spec)
    if visible:
        # The entry point itself need not be in sys.modules.
        module.seams = package.seams._view(globals(), package, exports, visible)
    _sys.modules[qualified] = module
    # A file-location spec still accepts timestamp-valid bytecode. Compile
    # the selected source itself, including when Python is run with -B.
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), vars(module))
    setattr(package, name, module)
    return module


def _available_inputs(existing, path, current):
    if not isinstance(existing, _ModuleType):
        return False
    namespace = vars(existing)
    if "_vate_runner_owner" in namespace:
        return False

    def same_function(actual, expected):
        if (type(actual) is not _FunctionType or actual.__code__ != expected.__code__
                or actual.__defaults__ != expected.__defaults__
                or actual.__kwdefaults__ != expected.__kwdefaults__):
            return False
        if expected.__closure__:
            # @contextmanager closes over the generator. Comparing just the
            # wrapper's code would accept every implementation of that generator.
            return (actual.__globals__ is expected.__globals__
                    and same_function(actual.__closure__[0].cell_contents,
                                      expected.__closure__[0].cell_contents))
        return actual.__globals__ is namespace

    try:
        if _Path(namespace["__file__"]).resolve() != path.resolve():
            return False
        active = namespace.get("ACTIVE")
        if not isinstance(active, _ContextVar) or active.get() is not None:
            return False
        for key, expected in vars(current).items():
            if key.startswith("__") or key == "ACTIVE":
                continue
            actual = namespace.get(key)
            if actual is expected:  # Shared imports.
                continue
            if isinstance(expected, type) and expected.__module__ == current.__name__:
                if (type(actual) is not type or actual.__bases__ != expected.__bases__
                        or vars(actual).keys() != vars(expected).keys()):
                    return False
                if any(not same_function(vars(actual)[name], method)
                       for name, method in vars(expected).items() if type(method) is _FunctionType):
                    return False
            elif type(expected) is not _FunctionType or not same_function(actual, expected):
                return False
        return True
    except (LookupError, OSError, RuntimeError, TypeError, ValueError):
        return False


def _load_inputs(package, path: _Path, top_level: bool):
    # Adopt a helper imported first only on the initial registered import.
    existing = _sys.modules.get("vate_inputs")
    current = _load_file(package, "vate_inputs", path)
    if top_level and "_package" not in globals() and _available_inputs(existing, path, current):
        package.vate_inputs = existing
        _sys.modules[f"{package.__name__}.vate_inputs"] = existing


def _load_runner():
    # An unregistered spec may also be named "vate_conformance". Only the
    # ordinary import owns the top-level alias, in either import order.
    facade = _sys.modules.get(__name__)
    registered = getattr(facade, "__dict__", None) is globals()
    top_level = __name__ == "vate_conformance" and registered
    name = "_vate_conformance_load_" + _uuid4().hex
    spec = _ModuleSpec(name, loader=None, is_package=True)
    spec.submodule_search_locations = []
    package = _util.module_from_spec(spec)
    # Resolve the entry point before choosing either siblings or ancestors.
    entry = _Path(__file__).resolve()
    directory = entry.with_name("_vate_conformance")
    root = entry.parents[1]
    vocabulary = root / "registries" / "evidence-vocabulary.v0.3.json"
    staged = {"ROOT": root, "EVIDENCE_VOCABULARY_PATH": vocabulary}
    previous = globals().get("_package")
    # Reload reuses the namespace. Only the previous layer exports may be
    # supplied again by layers. Also reserve attributes set by the importer.
    reserved = globals().keys() - getattr(previous, "_layer_exports", ())
    origins = dict.fromkeys(reserved.union(_FACADE_EXPORTS), "vate_conformance")
    pure_count = _LAYERS.index("receipt_rules") + 1
    _sys.modules[name] = package
    try:
        for index, part in enumerate(_LAYERS):
            if index == pure_count:
                _load_file(package, "seams", directory / "seams.py")
                _load_inputs(package, entry.with_name("vate_inputs.py"), top_level)
            visible = _LAYERS[:index + 1] if index >= pure_count else ()
            module = _load_file(package, part, directory / f"{part}.py",
                                visible=visible, exports=staged)
            if part == "contracts":
                text = vocabulary.read_text(encoding="utf-8")
                registry = package.json_codec.strict_json_loads(text)
                module._initialize_vocabulary(registry)
            for key in (*module.__all__, *_PRIVATE.get(part, ())):
                if not isinstance(key, str) or not key.isidentifier() or (
                        key.startswith("__") and key.endswith("__")):
                    raise RuntimeError(f"invalid runner export {key!r} in {part}")
                if key in origins:
                    raise RuntimeError(f"duplicate runner export {key!r}: {origins[key]} and {part}")
                origins[key] = part
                staged[key] = getattr(module, key)
        for key, owner in package.seams._DEFINING_MODULE.items():
            if owner is not None:
                function = staged[key]
                function._vate_runner_origin = (package, function)
        view = package.seams._view(globals(), package, staged, _LAYERS[:pure_count])

        def load_evidence_vocabulary() -> tuple[frozenset[str], frozenset[str], dict[str, frozenset[str]]]:
            registry = view.strict_json_loads(view.EVIDENCE_VOCABULARY_PATH.read_text(encoding="utf-8"))
            return package.contracts._validate_evidence_vocabulary(registry)
    finally:
        # Relative imports are complete. Retained functions keep their own
        # package alive through their views, without a permanent registry entry.
        for part in (*_LAYERS, "seams", "vate_inputs"):
            _sys.modules.pop(f"{name}.{part}", None)
        _sys.modules.pop(name, None)

    package._layer_exports = staged.keys() - _FACADE_EXPORTS
    if registered:
        package.seams._bind_paths(facade, package, staged)
    if top_level:
        package.vate_inputs._vate_runner_owner = name
        if previous is not None and _sys.modules.get("vate_inputs") is previous.vate_inputs:
            _sys.modules["vate_inputs"] = package.vate_inputs
        else:
            _sys.modules.setdefault("vate_inputs", package.vate_inputs)
    # Publish the generation marker and all exports together, including ROOT.
    staged.update(sources=package.vate_inputs, _package=package, load_evidence_vocabulary=load_evidence_vocabulary)
    globals().update(staged)


_load_runner()


if __name__ == "__main__":
    raise SystemExit(main())

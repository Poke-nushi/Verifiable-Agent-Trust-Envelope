"""Late binding for the runner's fault-injection points, scoped to one facade."""

from __future__ import annotations

from types import ModuleType

# None denotes the facade. The loader supplies the prefix of _LAYERS
# through the current module, including the module itself.
_DEFINING_MODULE = {
    "ROOT": None,
    "EVIDENCE_VOCABULARY_PATH": None,
    "strict_json_loads": "json_codec",
    "_read_case_source": "artifact_access",
    "read_case_artifact": "artifact_access",
    "sha256_file": "artifact_access",
    "request_binding_support": "artifact_access",
    "load_sut_generated_artifact": "sut_artifacts",
    "required_sut_artifacts": "sut_artifacts",
    "generated_sut_artifact_failures": "evidence_checks",
    "checked_linkage_kind": "evidence_checks",
    "evaluate_artifact_reference_checks": "evidence_checks",
    "evaluate_request_binding": "binding",
    "evaluate_loaded_case": "fixtures",
    "case_expectations": "fixtures",
    "prepare_fixture_bases": "fixtures",
    "load_fixture_inputs": "fixtures",
    "_evaluate_fixture": "fixtures",
}


class _Facade(ModuleType):
    """A patch may assign an old default back after reload changed trees."""

    def __setattr__(self, name, value):
        if name in ("ROOT", "EVIDENCE_VOCABULARY_PATH"):
            # A registered module can later be executed without registration.
            package = self.__dict__.get("_package")
            pending = getattr(package, "_pending_paths", {}).get(name)
            if pending is not None:
                default = package._default_paths[name]
                for index, original in enumerate(pending):
                    if value is original:
                        del pending[index:]
                        value = default
                        break
                else:
                    # Even assigning the default itself can start a patch.
                    # The loader publishes its own values via a dict update.
                    if self.__dict__.get(name) is default:
                        pending.append(default)
        super().__setattr__(name, value)


def _bind_paths(facade, package, exports):
    """Carry saved path objects across reloads without retaining old packages."""
    previous = facade.__dict__.get("_package")
    pending = getattr(previous, "_pending_paths", {})
    package._default_paths = {name: exports[name] for name, owner in _DEFINING_MODULE.items() if owner is None}
    package._pending_paths = {name: list(pending.get(name, ())) for name in package._default_paths}
    facade.__class__ = _Facade


def _view(facade_ns: dict, package, own_exports: dict, visible: tuple[str, ...]):
    allowed = frozenset(name for name, owner in _DEFINING_MODULE.items()
                        if owner is None or owner in visible)

    class View:
        __slots__ = ()

        def __getattr__(self, name: str):
            # Only the active generation sees patches on the public facade.
            namespace = facade_ns if facade_ns.get("_package") is package else own_exports
            if name not in allowed or name not in namespace:
                raise AttributeError(name)
            value = namespace[name]
            # A patch spanning reload can restore a previous generation's
            # function on exit. Mocks synthesize attributes and functools.wraps
            # copies them, so check the original function's identity as well.
            if value is not own_exports[name]:
                origin = getattr(value, "__dict__", {}).get("_vate_runner_origin")
                if origin is not None and origin[0] is not package and origin[1] is value:
                    return own_exports[name]
            return value

    return View()

"""Check the runner's static imports, patch points and distribution boundaries.

Read declarations as data. Do not import the runner or execute a candidate
module to determine its dependencies. File digests are checked by the two
sync tools in check_repo.py.
"""
from __future__ import annotations

import ast
import builtins
from collections import ChainMap
from contextlib import contextmanager
import json
import os
from pathlib import Path
from string import Formatter
import symtable
import sys
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[1]
PURE = ("json_codec", "contracts", "receipt_rules")
NAMESPACE_ACCESS = {"globals", "locals", "vars"}
SKIP_DIRS = {"historical-runtime", ".venv", "venv", "__pycache__", "node_modules"}
IO_NAMES = {"open", "read_bytes", "read_text", "write_bytes", "write_text", "stdout", "stderr"}
PURE_STDLIB = {
    "__future__", "base64", "binascii", "datetime", "decimal", "hashlib",
    "json", "math", "re", "typing", "unicodedata",
}
PURE_FORBIDDEN = IO_NAMES | {
    "vate_inputs", "sources", "seams", "print", "eval", "exec", "compile",
    "__import__", "builtins", "__builtins__",
}


def parse(path: Path) -> ast.Module:
    return ast.parse(path.read_bytes(), filename=str(path))


def literal(tree: ast.Module, name: str):
    values = [node.value for node in tree.body if isinstance(node, ast.Assign)
              if any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    if len(values) != 1:
        raise ValueError(f"expected one literal declaration of {name}")
    return ast.literal_eval(values[0])


def dependencies(node: ast.Import | ast.ImportFrom) -> list[str]:
    if isinstance(node, ast.Import) or not node.module:
        return [item.name for item in node.names]
    return [node.module]


def check_names(name: str, tree: ast.Module) -> None:
    """Let Python resolve locals, nonlocals, closures and comprehension scopes."""
    table = symtable.symtable(ast.unparse(tree), f"{name}.py", "exec")
    known = set(vars(builtins)) | {"__file__", "__name__", "__package__", "__spec__", "__loader__"}
    if name not in PURE and name != "seams":
        known.add("seams")  # Injected by the facade before execution.
    known.update(s.get_name() for s in table.get_symbols() if s.is_assigned() or s.is_imported())
    missing = set()
    pending = [table]
    while pending:
        scope = pending.pop()
        pending.extend(scope.get_children())
        for symbol in scope.get_symbols():
            if symbol.is_referenced() and symbol.is_global() and symbol.get_name() not in known:
                missing.add(symbol.get_name())
    # Ignore implicit interpreter bookkeeping with no Name load in the source.
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in missing:
            raise ValueError(f"{name}.py:{node.lineno}: undefined name {node.id}")


def at_import(node: ast.AST):
    """Include decorators, default arguments and class bodies, excluding function bodies."""
    yield node
    for child in ast.iter_child_nodes(node):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and child in node.body:
            continue
        yield from at_import(child)


def check_module(name: str, tree: ast.Module, layers: tuple[str, ...], owners: dict[str, str | None]) -> set[str]:
    """Return the seam names actually used, rejecting bypasses at the use site."""
    # The dispatch helper is standalone. It cannot import a runner layer.
    layer = 0 if name == "seams" else layers.index(name) + 1
    pure = name in PURE
    routed = layer > len(PURE)
    visible = layers[:layer]
    lower = set(layers[:layer - 1]) if layer else set()
    if name == "bundle":
        lower.discard("comparison")
    if routed and name != "evidence_checks":
        lower.add("vate_inputs")
    used = set()
    eager = set(at_import(tree)) if routed else set()
    views = {node.value for node in ast.walk(tree) if isinstance(node, ast.Attribute)
             and isinstance(node.value, ast.Name) and node.value.id == "seams"}

    lookups = {node.func for node in ast.walk(tree) if isinstance(node, ast.Call)
               and isinstance(node.func, ast.Name) and node.func.id == "getattr"}

    def reject(at: ast.AST, reason: str):
        raise ValueError(f"{name}.py:{at.lineno}: {reason}")

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            relative = isinstance(node, ast.ImportFrom) and node.level
            if relative and node not in tree.body:
                reject(node, "relative imports must be at module level")
            if relative and not node.module and any(
                    item.name != "vate_inputs" or item.asname != "_inputs" for item in node.names):
                reject(node, "import individual runner symbols, not submodules")
            for dep in dependencies(node):
                top = dep.partition(".")[0]
                if relative:
                    if relative != 1 or dep not in lower:
                        reject(node, f"invalid runner dependency {dep}")
                elif top not in sys.stdlib_module_names or top in layers:
                    reject(node, f"expected a standard-library import, got {dep}")
                if pure and not relative and dep not in PURE_STDLIB:
                    reject(node, f"unapproved receipt dependency {dep}")
            for item in node.names:
                if layer and item.name in NAMESPACE_ACCESS:
                    reject(node, f"indirect namespace access via {item.name}")
                if item.name == "*":
                    reject(node, "wildcard import hides dependencies")
                if pure and (item.name in PURE_FORBIDDEN or item.asname in PURE_FORBIDDEN):
                    reject(node, f"I/O import {item.name} in receipt rules")
                if item.name in owners or item.asname in owners:
                    reject(node, f"direct seam import {item.name}")
                if (pure or routed) and item.name == "getattr":
                    reject(node, "use getattr directly for named attributes")
                if routed and (item.name == "seams" or item.asname == "seams"):
                    reject(node, "cannot replace the layer view")
        elif isinstance(node, ast.Name):
            if layer and node.id in NAMESPACE_ACCESS:
                reject(node, f"indirect namespace access via {node.id}")
            if pure and node.id in PURE_FORBIDDEN:
                reject(node, f"forbidden receipt dependency {node.id}")
            if (pure or routed) and node.id == "getattr" and node not in lookups:
                reject(node, "do not alias getattr")
            if node.id in owners:
                reject(node, f"use seams.{node.id}")
            if routed and node.id == "seams" and node not in views:
                if not any(isinstance(stmt, ast.AnnAssign) and stmt.target is node
                           and stmt.value is None for stmt in tree.body):
                    reject(node, "access a named seam directly on the layer view")
        elif isinstance(node, ast.Attribute):
            if layer and node.attr in NAMESPACE_ACCESS:
                reject(node, f"indirect namespace access via {node.attr}")
            if (pure or routed) and node.attr == "getattr":
                reject(node, "use getattr directly for named attributes")
            if (pure and node.attr in PURE_FORBIDDEN
                    and not (node.attr == "compile" and isinstance(node.value, ast.Name) and node.value.id == "re")):
                reject(node, f"forbidden receipt access {node.attr}")
            if name == "evidence_checks" and node.attr in IO_NAMES - {"stderr", "stdout"}:
                reject(node, "read case artifacts through the artifact access layer")
            if routed and node.value in views:
                if node in eager:
                    reject(node, "read seams at call time, not during module initialization")
                if node.attr not in owners or not isinstance(node.ctx, ast.Load):
                    reject(node, f"unavailable seam {node.attr} in {name}")
                owner = owners[node.attr]
                if owner is not None and owner not in visible:
                    reject(node, f"seam {node.attr} belongs to a higher layer ({owner})")
                used.add(node.attr)
            elif node.attr in owners:
                reject(node, f"use seams.{node.attr}")
        elif (routed and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                                          ast.ExceptHandler)) and node.name == "seams"):
            reject(node, "cannot shadow the layer view")
        elif isinstance(node, ast.arg) and routed and node.arg == "seams":
            reject(node, "cannot shadow the layer view")
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if name == "evidence_checks" and node.func.id == "open":
                reject(node, "direct open in evidence checks")
            if (pure or routed) and node.func.id == "getattr":
                if (len(node.args) >= 2 and isinstance(node.args[1], ast.Constant)
                        and node.args[1].value in NAMESPACE_ACCESS):
                    reject(node, "indirect namespace access via getattr")
                if (len(node.args) < 2 or not isinstance(node.args[1], ast.Constant)
                        or node.args[1].value in owners or (pure and node.args[1].value in PURE_FORBIDDEN)):
                    reject(node, "use a named seam instead of dynamic getattr")
    check_names(name, tree)
    return used


class PatchValue(NamedTuple):
    """Known alternatives for one expression. None means incomplete information."""

    targets: frozenset[tuple[str, ...]] = frozenset()
    strings: frozenset[str] | None = None
    items: tuple[PatchValue, ...] | None = None
    symbol: str | None = None
    keys: frozenset[str] | None = None
    unresolved_runner: bool = False

    def mentions_runner(self):
        return self.unresolved_runner or any("vate_conformance" in s for s in self.strings or ())


UNKNOWN = PatchValue()
RUNNER = PatchValue(targets=frozenset({()}))
RUNNER_MODULES = {"vate_conformance", "scripts.vate_conformance"}


def known_strings(values):
    result = set()
    for value in values:
        if value.strings is None:
            return None
        result.update(value.strings)
    return frozenset(result)


def alternatives(values):
    """Keep possible runner targets even if only some alternatives are known."""
    if not values:
        return UNKNOWN
    if len(values) == 1:
        return values[0]
    symbols = {value.symbol for value in values}
    items = None
    if any(value.items is not None for value in values):
        items = tuple(item for v in values for item in (v.items if v.items is not None else (UNKNOWN,)))
    strings = known_strings(values)
    return PatchValue(
        targets=frozenset().union(*(v.targets for v in values)),
        strings=strings, items=items,
        symbol=values[0].symbol if len(symbols) == 1 else None,
        keys=None if any(v.keys is None for v in values) else frozenset().union(*(v.keys for v in values)),
        unresolved_runner=strings is None and any(v.mentions_runner() for v in values),
    )


def unresolved_string(parts):
    return PatchValue(unresolved_runner=any(part.mentions_runner() for part in parts))


def concatenate(parts):
    texts = {""}
    incomplete = False
    for part in parts:
        if part.strings is None:
            # Adjacent known fragments may spell the module name even
            # when an earlier or later field cannot be resolved.
            if part.unresolved_runner or any("vate_conformance" in s for s in texts):
                return PatchValue(unresolved_runner=True)
            incomplete = True
            texts = {""}
            continue
        texts = {prefix + suffix for prefix in texts for suffix in part.strings}
    result = PatchValue(strings=frozenset(texts))
    return unresolved_string([result]) if incomplete else result


def interpolate(template, args, keywords, *, percent=False):
    """Resolve plain string fields only. Never run the candidate's formatter."""
    inputs = [template, *args, *keywords.values()]
    if not template.strings:
        return unresolved_string(inputs)
    choices = []
    for text in template.strings:
        if percent:
            literals = text.split("%s")
            if len(literals) != len(args) + 1 or any("%" in s for s in literals):
                return unresolved_string(inputs)
            fields = zip(literals, [*args, None])
        else:
            fields = []
            automatic = iter(args)
            try:
                for literal, key, spec, conversion in Formatter().parse(text):
                    if spec or conversion:
                        return unresolved_string(inputs)
                    if key is None:
                        value = None
                    elif not key:
                        value = next(automatic)
                    elif key.isdecimal():
                        value = args[int(key)]
                    else:
                        value = keywords[key]
                    fields.append((literal, value))
            except (ValueError, KeyError, IndexError, StopIteration):
                return unresolved_string(inputs)
        parts = []
        for literal, value in fields:
            parts.append(PatchValue(strings=frozenset({literal})))
            if value is not None:
                parts.append(value)
        choices.append(concatenate(parts))
    return alternatives(choices)


def dotted(expr):
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute) and (base := dotted(expr.value)):
        return f"{base}.{expr.attr}"
    return None


class PatchTargets(ast.NodeVisitor):
    """Resolve patch calls without importing the test or executing its helpers."""

    def __init__(self, path, owners, methods):
        self.path, self.owners, self.methods = path, owners, methods
        self.bindings = ChainMap()
        self.classes = {}
        self.returns = []

    @contextmanager
    def scope(self):
        outer, classes = self.bindings, self.classes
        self.bindings = outer.new_child()
        self.classes = classes.copy()
        try:
            yield
        finally:
            self.bindings, self.classes = outer, classes

    def visit_ClassDef(self, node):
        outer = self.bindings
        with self.scope():
            for base in reversed(node.bases):
                self.bindings.update(self.classes.get(dotted(base), {}))
            # unittest initializes these attributes before running any test,
            # irrespective of where the methods occur in the class body.
            methods = [n for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            for child in (*node.decorator_list, *node.bases, *node.keywords, *node.body):
                if child not in methods:
                    self.visit(child)
            local = self.bindings.maps[0]
            for name, value in list(local.items()):
                if name.isidentifier():
                    local["self." + name] = local["cls." + name] = value
            initializers = ("setUpClass", "__init__", "setUp")
            for setup in initializers:
                for method in methods:
                    if method.name == setup:
                        self.visit_FunctionDef(method, setup=True)
            for name, value in local.items():
                if name.startswith("cls."):
                    outer[node.name + "." + name[4:]] = value
            for method in methods:
                if method.name not in initializers:
                    self.visit(method)
        self.classes[node.name] = {k: v for k, v in local.items() if k.startswith(("self.", "cls."))}

    def visit_FunctionDef(self, node, *, setup=False):
        for expr in (*node.decorator_list, node.args):
            self.visit(expr)
        outer, returns = self.bindings, self.returns
        self.returns = []
        with self.scope():
            for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
                self.bindings[arg.arg] = UNKNOWN
            for child in node.body:
                self.visit(child)
            if setup:
                for name, value in self.bindings.maps[0].items():
                    if name.startswith(("self.", "cls.")):
                        outer[name] = value
                        if name.startswith("cls."):
                            outer["self." + name[4:]] = value
        if node.name == "load_runner":
            # A generic file loader needs a VATE path at the call site. A
            # local factory returning an unrelated runner is not a VATE import.
            if any(() in v.targets for v in self.returns):
                outer[node.name] = PatchValue(symbol="load_vate_conformance_module")
            elif any(v.symbol == "file_module" for v in self.returns):
                outer[node.name] = PatchValue(symbol="load_runner")
            else:
                outer[node.name] = UNKNOWN
        self.returns = returns

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Return(self, node):
        self.generic_visit(node)
        self.returns.append(self.value(node.value))

    def visit_Import(self, node):
        for alias in node.names:
            self.bindings[alias.asname or alias.name] = (
                RUNNER if alias.name in RUNNER_MODULES else PatchValue(symbol=alias.name))

    def visit_ImportFrom(self, node):
        for alias in node.names:
            if node.module in RUNNER_MODULES:
                value = PatchValue(targets=frozenset({(alias.name,)}))
            elif alias.name == "vate_conformance":
                value = RUNNER
            elif node.module == "sys" and alias.name == "modules":
                value = PatchValue(symbol="sys.modules")
            elif alias.name == "load_runner" and node.module not in (
                    "test_runner_modularization", "scripts.test_runner_modularization"):
                value = UNKNOWN
            else:
                value = PatchValue(symbol=alias.name)
            self.bindings[alias.asname or alias.name] = value

    def value(self, expr):
        if isinstance(expr, (ast.Name, ast.Attribute)):
            name = dotted(expr)
            if name in self.bindings:
                return self.bindings[name]
            if isinstance(expr, ast.Name):
                return PatchValue(symbol=expr.id)
            base = self.value(expr.value)
            symbol = expr.attr
            if base.symbol == "patch" and expr.attr in ("object", "multiple"):
                symbol = "patch." + expr.attr
            elif base.symbol == "sys" and expr.attr == "modules":
                symbol = "sys.modules"
            elif () in base.targets and expr.attr == "__file__":
                symbol = "runner_file"
            elif () in base.targets and expr.attr == "__name__":
                return PatchValue(strings=frozenset({"vate_conformance"}))
            return PatchValue(frozenset((*prefix, expr.attr) for prefix in base.targets), symbol=symbol)
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            symbol = "runner_file" if Path(expr.value).name == "vate_conformance.py" else None
            return PatchValue(strings=frozenset({expr.value}), symbol=symbol)
        if isinstance(expr, ast.IfExp):
            return alternatives([self.value(expr.body), self.value(expr.orelse)])
        if isinstance(expr, ast.JoinedStr):
            return concatenate([self.value(part) for part in expr.values])
        if isinstance(expr, ast.FormattedValue):
            field = self.value(expr.value)
            if expr.conversion != -1 or expr.format_spec is not None:
                return unresolved_string([field, self.value(expr.format_spec)])
            return field
        if isinstance(expr, (ast.Tuple, ast.List, ast.Set)):
            return PatchValue(items=tuple(self.value(item) for item in expr.elts))
        if isinstance(expr, ast.Dict):
            return PatchValue(keys=known_strings(self.value(key) for key in expr.keys))
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            return concatenate([self.value(expr.left), self.value(expr.right)])
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mod):
            right = self.value(expr.right)
            return interpolate(self.value(expr.left), right.items or (right,), {}, percent=True)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
            if self.value(expr.right).symbol == "runner_file":
                return PatchValue(symbol="runner_file")
        if isinstance(expr, ast.Subscript):
            base, key = self.value(expr.value), self.value(expr.slice)
            if base.symbol == "sys.modules" and key.strings and RUNNER_MODULES.intersection(key.strings):
                return RUNNER
            if base.items and isinstance(expr.slice, ast.Constant) and type(expr.slice.value) is int:
                if -len(base.items) <= expr.slice.value < len(base.items):
                    return base.items[expr.slice.value]
        if isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
                return interpolate(self.value(expr.func.value), [self.value(arg) for arg in expr.args],
                                   {kw.arg: self.value(kw.value) for kw in expr.keywords})
            func = self.value(expr.func).symbol
            args = {kw.arg: kw.value for kw in expr.keywords}
            first = self.value(expr.args[0]) if expr.args else UNKNOWN
            if func == "reload":
                return first if expr.args else self.value(args.get("module"))
            if func == "load_vate_conformance_module":
                return RUNNER
            if func == "import_module" and first.strings and RUNNER_MODULES.intersection(first.strings):
                return RUNNER
            if func in ("Path", "str", "with_name") and first.symbol == "runner_file":
                return first
            if func in ("resolve", "absolute") and isinstance(expr.func, ast.Attribute):
                if self.value(expr.func.value).symbol == "runner_file":
                    return PatchValue(symbol="runner_file")
            if func == "spec_from_file_location":
                location = expr.args[1] if len(expr.args) > 1 else args.get("location")
                if self.value(location).symbol == "runner_file":
                    return PatchValue(symbol="runner_spec")
            if func == "module_from_spec":
                return RUNNER if first.symbol == "runner_spec" else PatchValue(symbol="file_module")
            if func == "load_runner":
                path = first if expr.args else self.value(args.get("path"))
                if path.symbol == "runner_file":
                    return RUNNER
            if func == "enumerate" and first.items is not None:
                return PatchValue(items=tuple(PatchValue(items=(UNKNOWN, row)) for row in first.items))
        return UNKNOWN

    def bind(self, target, values):
        if isinstance(target, (ast.Tuple, ast.List)):
            for index, item in enumerate(target.elts):
                self.bind(item, [v.items[index] if v.items and index < len(v.items) else UNKNOWN
                                 for v in values])
        elif name := dotted(target):
            self.bindings[name] = alternatives(values)

    def visit_Assign(self, node):
        self.visit(node.value)
        value = self.value(node.value)
        for target in node.targets:
            self.bind(target, [value])

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self.visit(node.value)
            self.bind(node.target, [self.value(node.value)])

    visit_NamedExpr = visit_AnnAssign

    def branch(self, statements, initial=None):
        with self.scope():
            if initial:
                self.bindings.update(initial)
            for child in statements:
                self.visit(child)
            return self.bindings.maps[0]

    def merge(self, branches):
        for name in set().union(*branches):
            original = self.bindings.get(name, UNKNOWN)
            self.bindings[name] = alternatives([branch.get(name, original) for branch in branches])

    def visit_If(self, node):
        self.visit(node.test)
        self.merge([self.branch(node.body), self.branch(node.orelse)])

    def visit_Try(self, node):
        body = self.branch(node.body)
        success = self.branch(node.orelse, body)
        # An exception may occur before or after an alias was bound.
        with self.scope():
            self.merge([{}, body])
            handlers = [self.branch([handler], self.bindings.maps[0]) for handler in node.handlers]
        self.merge([success, *handlers])
        for child in node.finalbody:
            self.visit(child)

    visit_TryStar = visit_Try

    def visit_For(self, node):
        self.visit(node.iter)
        self.bind(node.target, self.value(node.iter).items or [UNKNOWN])
        for child in (*node.body, *node.orelse):
            self.visit(child)

    visit_AsyncFor = visit_For

    def visit_ListComp(self, node):
        with self.scope():
            for generator in node.generators:
                self.visit(generator.iter)
                self.bind(generator.target, self.value(generator.iter).items or [UNKNOWN])
                for condition in generator.ifs:
                    self.visit(condition)
            if isinstance(node, ast.DictComp):
                self.visit(node.key)
                self.visit(node.value)
            else:
                self.visit(node.elt)

    visit_SetComp = visit_DictComp = visit_GeneratorExp = visit_ListComp

    def validate(self, node, targets, keys):
        for target in targets:
            if target == ("sources",) or (len(target) > 1 and target[0] == "_package"):
                continue  # The actual implementation, not a facade alias.
            if not keys:
                raise ValueError(f"{self.path}:{node.lineno}: unresolved runner patch attribute")
            allowed = self.owners if not target else self.methods.get(target[0], set())
            for key in keys:
                if len(target) > 1 or key not in allowed:
                    raise ValueError(f"{self.path}:{node.lineno}: unregistered runner patch {key!r}")

    def visit_Call(self, node):
        self.generic_visit(node)
        func = self.value(node.func).symbol
        if func not in ("patch", "patch.object", "patch.multiple"):
            return
        keywords = {item.arg: item.value for item in node.keywords}
        expr = node.args[0] if node.args else keywords.get("target")
        target = self.value(expr)
        if func == "patch.object":
            key = node.args[1] if len(node.args) >= 2 else keywords.get("attribute")
            self.validate(node, target.targets, self.value(key).strings)
            return
        if target.unresolved_runner:
            raise ValueError(f"{self.path}:{node.lineno}: unresolved runner patch target")
        targets = set(target.targets)
        for text in target.strings or ():
            parts = text.split(".")
            if "vate_conformance" in parts:
                targets.add(tuple(parts[parts.index("vate_conformance") + 1:]))
        if func == "patch":
            for parts in targets:
                if not parts:
                    raise ValueError(f"{self.path}:{node.lineno}: unresolved runner patch attribute")
                self.validate(node, {parts[:-1]}, {parts[-1]})
        else:
            options = {"target", "spec", "create", "spec_set", "autospec", "new_callable"}
            for item in node.keywords:
                if item.arg is None:
                    keys = self.value(item.value).keys
                    if keys is None:
                        self.validate(node, targets, None)
                    elif keys - options:
                        self.validate(node, targets, keys - options)
                elif item.arg not in options:
                    self.validate(node, targets, {item.arg})


def check_patches(path: Path, owners: dict[str, str | None], methods: dict[str, set[str]]) -> None:
    source = path.read_bytes()
    # The module name may itself be assembled from several literals.
    if b"patch" in source:
        PatchTargets(path, owners, methods).visit(ast.parse(source, filename=str(path)))


def s3_sources(tree: ast.Module) -> list[str]:
    """Read the contract's local filenames and shared paths without executing it."""
    writes = [node for node in tree.body if isinstance(node, (ast.Assign, ast.AugAssign))
              and any(isinstance(t, ast.Name) and t.id == "SOURCE_PATHS"
                      for t in (node.targets if isinstance(node, ast.Assign) else [node.target]))]
    if len(writes) != 2 or not isinstance(writes[0], ast.Assign) or not isinstance(writes[1], ast.AugAssign):
        raise ValueError("expected local and shared S3 source lists")
    local, shared = (node.value for node in writes)
    if (not isinstance(local, ast.ListComp) or len(local.generators) != 1
            or ast.unparse(local.elt) != "str((HERE / n).relative_to(ROOT))"
            or ast.unparse(local.generators[0].target) != "n" or local.generators[0].ifs
            or not isinstance(writes[1].op, ast.Add) or not isinstance(shared, ast.List)):
        raise ValueError("unexpected S3 source selector")
    recipient = literal(tree, "RECIPIENT")
    names = [f"reference/s3-observation-example/{n}" for n in ast.literal_eval(local.generators[0].iter)]
    names.extend(recipient if isinstance(n, ast.Name) and n.id == "RECIPIENT" else ast.literal_eval(n)
                 for n in shared.elts)
    return names


def check_sources(root: Path, layers: tuple[str, ...]) -> None:
    scripts = root / "scripts"
    reviewer = parse(root / "reference/receipt-linkage-example/recipient_example.py")
    if literal(reviewer, "_RULES") != PURE or layers[:len(PURE)] != PURE:
        raise ValueError("receipt loader and first three runner layers disagree")
    rules = {f"scripts/_vate_conformance/{name}.py" for name in PURE}
    sources = literal(parse(scripts / "sync_evaluator_pins.py"), "RECEIPT_SOURCES")
    if len(sources) != len(set(sources)) or {s for s in sources if s.startswith("scripts/")} != rules:
        raise ValueError("receipt source pins must include exactly the three runner rules")
    reference = root / "reference"
    evaluators = json.loads((reference / "recipient-assessment/EVALUATOR-SOURCES.json").read_bytes())
    observation = s3_sources(parse(reference / "s3-observation-example/contract.py"))
    if (len(observation) != len(set(observation))
            or set(observation) != set(evaluators["s3_observation"]["source_files"])):
        raise ValueError("S3 SOURCE_PATHS and evaluator source pins disagree")
    inventories = [
        json.loads((reference / "receipt-linkage-example/SOURCE-PINS.json").read_bytes())["files"],
        evaluators["receipt_pair"]["source_files"], evaluators["s3_observation"]["source_files"],
        json.loads((reference / "required-records/NATIVE-SOURCES.json").read_bytes()),
    ]
    if any({s for s in files if s.startswith("scripts/")} != rules for files in inventories):
        raise ValueError("active evaluator inventory does not match the receipt rules")
    inventory = json.loads((scripts / "runtime_handoff_inventory.json").read_bytes())
    added = inventory["added_files"]
    required = {f"scripts/_vate_conformance/{name}.py" for name in (*layers, "seams")}
    required.update({"scripts/vate_inputs.py", "scripts/runtime_handoff_inventory.json"})
    if ("scripts/vate_conformance.py" not in inventory["original_files"]
            or len(added) != len(set(added))
            or {s for s in added if s.startswith("scripts/")} != required):
        raise ValueError("handoff inventory must include the complete runner")


def layer_exports(name: str, tree: ast.Module) -> list[str]:
    """Accept one literal declaration and only top-level literal additions."""
    targets = set()
    exports = []
    sequence_type = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and not targets:
            target = node.targets[0]
        elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add) and targets:
            target = node.target
        else:
            continue
        if isinstance(target, ast.Name) and target.id == "__all__":
            if not isinstance(node.value, (ast.Tuple, ast.List)):
                raise ValueError(f"{name}.py:{node.lineno}: expected a literal __all__ sequence")
            if sequence_type is ast.Tuple and isinstance(node.value, ast.List):
                raise ValueError(f"{name}.py:{node.lineno}: cannot append a list to a tuple __all__")
            sequence_type = sequence_type or type(node.value)
            targets.add(target)
            exports.extend(ast.literal_eval(node.value))
    # Also reject loads such as alias = __all__, method calls and subscript
    # writes. None is needed to declare the complete ordered list of exports.
    for node in ast.walk(tree):
        if ((isinstance(node, ast.Name) and node.id == "__all__" and node not in targets)
                or (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler,
                                      ast.MatchAs, ast.MatchStar))
                    and node.name == "__all__")
                or (isinstance(node, ast.MatchMapping) and node.rest == "__all__")
                or (isinstance(node, ast.alias) and (node.asname or node.name) == "__all__")):
            raise ValueError(f"{name}.py:{node.lineno}: unsupported __all__ update or reference")
    if not targets:
        raise ValueError(f"{name}.py: missing __all__ declaration")
    return exports


def export_origins(facade: ast.Module, modules: dict[str, ast.Module]) -> dict[str, str]:
    """Check the ordered declarations before any set conversion can hide duplicates."""
    reserved = literal(facade, "_FACADE_EXPORTS")
    table = symtable.symtable(ast.unparse(facade), "vate_conformance.py", "exec")
    defined = {s.get_name() for s in table.get_symbols() if s.is_imported() or s.is_assigned()}
    origins = dict.fromkeys(reserved, "vate_conformance")
    if len(reserved) != len(origins) or defined != origins.keys():
        raise ValueError(f"_FACADE_EXPORTS must reserve each facade binding once: "
                         f"missing {sorted(defined - origins.keys())}, stale {sorted(origins.keys() - defined)}")
    private = literal(facade, "_PRIVATE")
    unknown = private.keys() - modules.keys()
    if unknown:
        raise ValueError(f"unknown runner modules in _PRIVATE: {sorted(unknown)}")
    for name, tree in modules.items():
        for key in (*layer_exports(name, tree), *private.get(name, ())):
            if not isinstance(key, str) or not key.isidentifier() or (
                    key.startswith("__") and key.endswith("__")):
                raise ValueError(f"invalid runner export {key!r} in {name}")
            if key in origins:
                raise ValueError(f"duplicate runner export {key!r}: {origins[key]} and {name}")
            origins[key] = name
    return origins


def check(root: Path = ROOT) -> None:
    scripts = root / "scripts"
    directory = scripts / "_vate_conformance"
    facade = parse(scripts / "vate_conformance.py")
    layers = literal(facade, "_LAYERS")
    if not isinstance(layers, tuple) or len(set(layers)) != len(layers) or "seams" in layers:
        raise ValueError("_LAYERS must list distinct runner modules, excluding seams.py")
    files = {path.stem for path in directory.glob("*.py")}
    expected = {*layers, "seams"}
    if files != expected:
        raise ValueError(f"runner files differ from _LAYERS and seams.py: missing {sorted(expected - files)}, "
                         f"unlisted {sorted(files - expected)}")
    check_sources(root, layers)
    modules = {name: parse(directory / f"{name}.py") for name in layers}
    origins = export_origins(facade, modules)
    seams = parse(directory / "seams.py")
    owners = literal(seams, "_DEFINING_MODULE")
    definitions = {"ROOT": None, "EVIDENCE_VOCABULARY_PATH": None}
    if {key for key, owner in owners.items() if owner is None} != definitions.keys():
        raise ValueError("the ROOT and EVIDENCE_VOCABULARY_PATH seams must belong to the facade (None)")
    for key, owner in owners.items():
        if owner is not None and owner not in layers:
            raise ValueError(f"unknown defining module {owner!r} for seam {key}")
    methods = {}
    used = check_module("seams", seams, layers, owners)
    used.update(node.attr for node in ast.walk(facade) if isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name) and node.value.id == "view" and node.attr in owners)
    for name, tree in modules.items():
        used.update(check_module(name, tree, layers, owners))
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and origins.get(node.name) == name:
                methods[node.name] = {m.name for m in node.body if isinstance(m, ast.FunctionDef)}
            if isinstance(node, ast.FunctionDef) and node.name in owners:
                if node.name in definitions or origins.get(node.name) != name:
                    raise ValueError(f"{name}.py: duplicate or unexported runner seam {node.name}")
                if owners[node.name] != name:
                    raise ValueError(f"seam {node.name} defined in {name}, declared in {owners[node.name]}")
                definitions[node.name] = name
    if definitions != owners:
        raise ValueError(f"missing seam definitions: {sorted(owners.keys() - definitions.keys())}")
    if used != set(owners):
        raise ValueError(f"unused runner seams: {sorted(set(owners) - used)}")
    for directory in (scripts, root / "reference"):
        for folder, subdirs, filenames in os.walk(directory):
            subdirs[:] = sorted(set(subdirs) - SKIP_DIRS)
            for filename in sorted(filenames):
                if filename.endswith(".py"):
                    check_patches(Path(folder) / filename, owners, methods)


if __name__ == "__main__":
    check()

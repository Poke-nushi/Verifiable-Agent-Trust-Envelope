"""Local artifact-manifest adapter for the ordinary VATE runner.

The selected corpus case, rather than a SUT's declarations, requires binding.
No URI is fetched. Manifest members name regular files beside the manifest.
"""

from __future__ import annotations

import builtins
import errno
import hashlib
import importlib.util
import os
import re
import stat
import sys
import weakref
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import FunctionType, ModuleType, SimpleNamespace
from typing import Any, Callable, Iterator
from uuid import uuid4

HERE = Path(__file__).resolve().parent


class _SourceOnly(SourceFileLoader):
    def get_code(self, fullname):
        return compile(Path(self.path).read_bytes(), self.path, "exec", dont_inherit=True)


def _source_spec(name, path):
    return importlib.util.spec_from_file_location(name, path, loader=_SourceOnly(name, str(path)))


def _contract_import(name, globals=None, locals=None, fromlist=(), level=0):
    # The unchanged contract loads the core via importlib.util. Give just this
    # import a source-only loader, without patching the process import system.
    if name == "importlib.util" and not level:
        util = SimpleNamespace(spec_from_file_location=_source_spec,
                               module_from_spec=importlib.util.module_from_spec)
        return util if fromlist else SimpleNamespace(util=util)
    return builtins.__import__(name, globals, locals, fromlist, level)


def _without_adapter_globals(method):
    # A normal method would keep this adapter's globals (including binding)
    # alive through sys.modules -> registration -> class -> function.
    return FunctionType(method.__code__, {}, closure=method.__closure__)


class _ContractRegistration(ModuleType):
    """Stay a module even if a registry snapshot outlives the contract."""

    __slots__ = ("_ref",)

    @_without_adapter_globals
    def __getattr__(self, name):
        module = self._ref()
        if module is None:
            raise AttributeError(name)
        return getattr(module, name)

    @property
    @_without_adapter_globals
    def __dict__(self):
        module = self._ref()
        return module.__dict__ if module is not None else super().__dict__


def _load_contract():
    path = HERE / "request_binding.py"
    spec = _source_spec("vate_binding_runner_contract_" + uuid4().hex, path)
    module = importlib.util.module_from_spec(spec)
    # Dataclasses and the contract's source identity checks require registration.
    sys.modules[spec.name] = module
    try:
        module.__builtins__ = dict(vars(builtins), __import__=_contract_import)
        spec.loader.exec_module(module)
        module.__builtins__["__import__"] = builtins.__import__
        module.importlib = importlib
        core_path = HERE.parent / "vate-verifier-core/vate_verifier_core.py"
        for loaded, source in ((module, path), (module.core, core_path)):
            expected = hashlib.sha256(source.read_bytes()).hexdigest()
            if (Path(loaded.__file__) != source or getattr(loaded, "LOADED_SOURCE_ERROR", None)
                    or getattr(loaded, "LOADED_SOURCE_SHA256", None) != expected):
                raise RuntimeError(f"request-binding source identity mismatch: {source.name}")
            # The temporary loader's methods retain this adapter's globals.
            # Leave ordinary file metadata once source execution is complete.
            loaded.__loader__ = loaded.__spec__.loader = SourceFileLoader(loaded.__name__, str(source))
        # Functions retain their globals, but a module's globals normally do
        # not retain the module. Keep them together in one collectable cycle.
        # The registry must allow lookups without becoming a permanent owner.
        module._contract_module = module
        registration = _ContractRegistration(spec.name)
        registration._ref = weakref.ref(module)
        sys.modules[spec.name] = registration
        weakref.finalize(module, sys.modules.pop, spec.name, None)
        return module
    except BaseException:
        sys.modules.pop(spec.name, None)
        raise


binding = _load_contract()

MANIFEST_CONTRACT = "vate-request-binding-artifact-manifest-v1"
FILE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.json\Z")


class FinalSymlinkError(OSError):
    """O_NOFOLLOW refused an observed final symbolic link, not a generic I/O failure."""


LINK_REFUSAL = "symbolic link rejected by binding reader. Provide a regular file"


def is_final_symlink(path: Path) -> bool:
    """Do not infer a final link from an intermediate error or a missing target."""
    try:
        return stat.S_ISLNK(path.lstat().st_mode)
    except (OSError, ValueError):
        return False


def read_raw(path: Path) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        # ELOOP can also come from an intermediate path component. Diagnose
        # the reader's final-link rule only when that link can be observed;
        # an inaccessible or changing path retains the original I/O failure.
        if exc.errno == errno.ELOOP and is_final_symlink(path):
            raise FinalSymlinkError(
                exc.errno, "binding reader rejects a final symbolic link. Please provide a regular file", str(path),
            ) from exc
        raise
    with os.fdopen(fd, "rb") as stream:
        binding.need(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "NOT_A_REGULAR_FILE")
        raw = stream.read(binding.MAX_BYTES + 1)
    binding.need(len(raw) <= binding.MAX_BYTES, "ARTIFACT_TOO_LARGE")
    return raw


def matches_digest(raw: bytes, expected: object) -> bool:
    # SUT digest descriptors permit annotations; only alg/value bind the bytes.
    return binding.matches_digest(raw, expected)


# The runner can remember failed reads separately for each purchase and
# each owner. The callback always receives the actual local member path.
Reader = Callable[[Path], bytes]


def _manifest_list(path: Path, expected_digest: dict | None, read: Reader) -> list:
    raw = read(path)
    if expected_digest is not None:
        binding.need(matches_digest(raw, expected_digest), "MANIFEST_DIGEST_MISMATCH")
    manifest = binding.decode(raw)
    binding.exact(manifest, {"contract", "artifacts"})
    binding.need(manifest["contract"] == MANIFEST_CONTRACT, "UNSUPPORTED_ARTIFACT_MANIFEST")
    entries = manifest["artifacts"]
    binding.need(type(entries) is list and 0 < len(entries) <= 16, "SCHEMA_INVALID")
    return entries


def _validate_entry(entry: Any) -> None:
    binding.exact(entry, {"uri", "media_type", "digest", "path"})
    ref = {key: entry[key] for key in ("uri", "media_type", "digest")}
    binding.validate_reference(ref)
    binding.need(isinstance(entry["path"], str) and FILE_RE.fullmatch(entry["path"]) is not None,
                 "UNSAFE_ARTIFACT_PATH")


def manifest_entries(
    path: Path, expected_digest: dict | None = None, *, read: Reader | None = None,
) -> Iterator[dict[str, Any]]:
    """Yield validated local member references in their evaluation order.

    The corpus collector uses the same member path contract as the loader.
    Yielding entries preserves the loader's validation/read ordering, including
    the prefix already consumed when a later entry is invalid.
    """
    seen: set[str] = set()
    for entry in _manifest_list(path, expected_digest, read or read_raw):
        _validate_entry(entry)
        binding.need(entry["uri"] not in seen, "DUPLICATE_ARTIFACT_URI")
        seen.add(entry["uri"])
        yield entry


def _manifest_members(
    path: Path, digest: dict | None, read: Reader, *, members: set[Path] | None = None,
) -> Iterator[tuple[dict, bytes]]:
    for entry in manifest_entries(path, digest, read=read):
        member = path.parent / entry["path"]
        if members is not None:
            members.add(member)
        yield entry, read(member)


def load_manifest(
    path: Path, expected_digest: dict | None = None, *, members: set[Path] | None = None,
    read: Reader | None = None,
) -> dict[str, bytes]:
    result = {}
    for entry, content in _manifest_members(path, expected_digest, read or read_raw, members=members):
        binding.need(binding.matches_digest(content, entry["digest"]), "ARTIFACT_DIGEST_MISMATCH")
        result[entry["uri"]] = content
    return result


def fixture_witnesses(path: Path, *, read: Reader | None = None) -> dict[str, bytes]:
    """A stale pin supplies no evidence. An unreadable declared file stops comparison."""
    return {entry["uri"]: raw for entry, raw in _manifest_members(path, None, read or read_raw)
            if binding.matches_digest(raw, entry["digest"])}


def comparison_witnesses(
    path: Path, digest: dict | None = None, *, read_errors: list[OSError] | None = None,
    read: Reader | None = None,
) -> dict[str, bytes]:
    """Collect individually pinned bytes for disproving a comparison basis only.

    The full binding assessment still requires a complete, valid manifest.
    A stale member must not erase a verified sibling, in either order.
    Report I/O errors separately so the caller can distinguish an unavailable
    reader from a missing member without discarding other witnesses.
    """
    read = read or read_raw
    try:
        entries = _manifest_list(path, digest, read)
    except (OSError, ValueError) as exc:
        if read_errors is not None and isinstance(exc, OSError):
            read_errors.append(exc)
        return {}
    witnesses = {}
    for entry in entries:
        try:
            _validate_entry(entry)
            raw = read(path.parent / entry["path"])
        except (OSError, ValueError) as exc:
            if read_errors is not None and isinstance(exc, OSError):
                read_errors.append(exc)
            continue
        if binding.matches_digest(raw, entry["digest"]):
            witnesses[entry["uri"]] = raw
    return witnesses


def _purchase_value(value: Any, depth: int = 0) -> Any:
    """Can a generated purchase reproduce this projected JSON value?"""
    binding.need(depth <= binding.MAX_DEPTH, "JSON_DEPTH_EXCEEDED")
    if isinstance(value, dict):
        return {k: _purchase_value(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [_purchase_value(v, depth + 1) for v in value]
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def validate_comparison_basis(request: Any, receipt: dict, projection: dict) -> None:
    """Check only what both receipt modes have to reproduce."""
    _validate_purchase_request(request)
    # Semantic comparison permits 1 for 1.0. Never rewrite the actual bytes
    # being assessed, or require reproduction of issuer-specific extensions.
    common = _purchase_value({key: value for key, value in projection.items() if key in receipt})
    binding._json_domain(common)
    common["receipt_id"] = receipt.get("receipt_id")
    _validate_receipt_context(request, common)


def _validate_receipt_context(request: dict, receipt: dict) -> None:
    decision = binding._receipt_context(receipt, request)
    binding._receipt_evidence_references(receipt, request)
    _validate_effective_fields(request, receipt, decision)


def validate_pinned_order(request: dict, receipt: dict, witnesses: dict[str, bytes]) -> None:
    """Use only facts fixed by the case, regardless of who supplies the bytes."""
    for raw in witnesses.values():
        try:
            order = binding.decode(raw)
            if not isinstance(order, dict) or binding.object_hash(order) != request["input_hash"]:
                continue
        except binding.Invalid:
            continue
        binding.validate_operation(order)
        binding.validate_admission(request, order)
        decision = receipt["decision"]
        if decision["outcome"] == "deny":
            return
        effective = order
        if decision["outcome"] == "attenuate":
            change = receipt["attenuation"]
            effective = binding.reconstruct(order, change, decision["reason_codes"])
            binding.need(change["effective_request_hash"] == binding.object_hash(effective),
                         "EFFECTIVE_HASH_MISMATCH")
        binding.need(binding.payload_within_constraints(order) and binding.payload_within_constraints(effective),
                     "PAYLOAD_EXCEEDS_CONSTRAINTS")
        return


def _validate_purchase_request(request: Any) -> None:
    """Check only the wrapper rules that do not require the original operation."""
    binding.exact(request, {"version", "profile", "request_id", "transaction_id", "issued_at", "expires_at",
                            "action", "target", "actor", "principal", "runtime", "audience", "input_hash",
                            "constraints", "evidence_refs"})
    core = binding.core
    binding.need(request["version"] == core.VERSION and request["profile"] == core.PROFILE, "SCHEMA_INVALID")
    for field in ("request_id", "transaction_id", "actor", "principal", "runtime", "audience"):
        binding.text(request[field])
    issued, expires = core.safe_parse_time(request["issued_at"]), core.safe_parse_time(request["expires_at"])
    binding.need(issued is not None and expires is not None and issued <= expires, "INVALID_REQUEST_WINDOW")
    binding.exact(request["target"], {"resource", "audience"})
    binding.text(request["target"]["resource"])
    binding.need(request["action"] == binding.ACTION and request["audience"] == request["target"]["audience"],
                 "ADMISSION_REQUEST_MISMATCH")
    binding.constraints(request["constraints"])
    refs = request["evidence_refs"]
    binding.need(isinstance(refs, list) and bool(refs), "SCHEMA_INVALID")
    for ref in refs:
        binding.need(isinstance(ref, dict) and isinstance(ref.get("type"), str)
                     and ("protocol_hint" not in ref or isinstance(ref["protocol_hint"], str))
                     and core.is_valid_evidence_reference(ref), "SCHEMA_INVALID")
    binding.need(len({(ref["type"], ref["uri"]) for ref in refs}) == len(refs), "DUPLICATE_EVIDENCE_REFERENCE")


def _validate_effective_fields(request: dict, receipt: dict, decision: str) -> None:
    if decision == "deny":
        binding.need("action_binding" not in receipt["request"] and "attenuation" not in receipt,
                     "DENIED_EFFECTIVE_REQUEST")
        return

    # The only supported transformation changes the cap. Check that
    # projection without assuming a payload or hashing a partial operation.
    effective_hash = request["input_hash"]
    if decision == "attenuate":
        attenuation = receipt.get("attenuation")
        changed = binding.reconstruct({"constraints": request["constraints"]}, attenuation,
                                      receipt["decision"]["reason_codes"])
        binding.need(attenuation["original_request_hash"] == request["input_hash"], "ORIGINAL_HASH_MISMATCH")
        binding.need(attenuation["effective_constraints"] == changed["constraints"], "EFFECTIVE_CONSTRAINTS_MISMATCH")
        effective_hash = attenuation["effective_request_hash"]
    else:
        binding.need("attenuation" not in receipt, "UNEXPECTED_ATTENUATION")
    binding.text(effective_hash)
    algorithm, _, value = effective_hash.partition(":")
    binding.need(algorithm == "sha-256" and binding.HASH_RE.fullmatch(value) is not None, "SCHEMA_INVALID")
    binding.need(receipt["request"].get("action_binding") == {
        "type": "profile_defined_digest", "preimage_profile": binding.PREIMAGE_PROFILE,
        "canonicalization": binding.CANONICALIZATION, "digest": {"alg": algorithm, "value": value},
    }, "ACTION_BINDING_MISMATCH")


def validate_receipt_references(receipt: dict) -> None:
    """The decision determines reference presence even without a local witness."""
    binding.need(isinstance(receipt, dict) and isinstance(receipt.get("decision"), dict), "SCHEMA_INVALID")
    declaration = receipt.get("request_binding")
    if not isinstance(declaration, dict):
        return  # The binding assessment reports an absent or malformed declaration.
    outcome = receipt["decision"].get("outcome")
    for key in ("original_ref", "admission_request_ref", "effective_ref"):
        if key in declaration:
            binding.validate_reference(declaration[key])
    original = declaration.get("original_ref")
    admission = declaration.get("admission_request_ref")
    binding.need(original is not None and admission is not None, "SCHEMA_INVALID")
    binding.need(original != admission, "ADMISSION_REFERENCE_MISMATCH")
    if outcome == "deny":
        binding.need("effective_ref" not in declaration, "DENIED_EFFECTIVE_REQUEST")
    else:
        binding.need("effective_ref" in declaration, "EFFECTIVE_REFERENCE_NOT_SUPPLIED")
        effective = declaration["effective_ref"]
        binding.need(effective != admission, "ADMISSION_REFERENCE_MISMATCH")
        if outcome == "attenuate":
            binding.need(effective != original, "EFFECTIVE_RECONSTRUCTION_MISMATCH")


def fixture_pair_problems(admission: bytes, receipt: bytes | None, required_contract: str) -> list[str]:
    """Explain a failed purchase using only the bytes owned by this case."""
    try:
        request = binding.decode(admission)
        _validate_purchase_request(request)
        binding.need(binding.core.is_profile_hash(request["input_hash"]), "SCHEMA_INVALID")
    except binding.Invalid as exc:
        return [f"admission_request: {exc}"]
    if receipt is None:
        return []
    try:
        selected = binding.decode(receipt)
        validate_receipt_references(selected)
    except binding.Invalid as exc:
        return [f"admission_receipt: {exc}"]

    # Check the declaration against the case's own pin. The order itself
    # may be supplied by the SUT, so its absence here proves nothing.
    pin = binding.reference(admission)
    report = binding.assess_request_binding(
        receipt, {pin["uri"]: admission}, required_contract=required_contract,
        expected_admission_request_ref=pin)
    failures = established_failures(report)
    if not failures:
        try:
            _validate_receipt_context(request, selected)
        except binding.Invalid as exc:
            failures.append(str(exc))
    return [f"admission_request / admission_receipt: {cause}" for cause in failures]


def established_failures(report: dict) -> list[str]:
    """A missing witness by itself cannot disprove a fixture."""
    return [item["cause"] for item in report["checks"]
            if "cause" in item and item["cause"] != "ARTIFACT_NOT_SUPPLIED"
            and item["name"] not in {"execution.actual_input", "evidence.authentication"}]


class UnavailableFixture(OSError):
    """Keep a prior read failure on the I/O path, separate from invalid bytes."""

    def __init__(self, path: Path, reason: str, policy_rejected: bool):
        super().__init__(None, reason, str(path))
        self.policy_rejected = policy_rejected


class FixtureReadError(Exception):
    """An input supplied by the case could not be read during assessment."""

    def __init__(self, error: OSError, role: str):
        super().__init__(str(error))
        self.error = error
        self.role = role


class FixtureInputs:
    """The case-owned inputs of one purchase. Never reopen them to explain a failure."""

    def __init__(self, *, read: Reader | None = None):
        self.read = read
        self.admission: bytes | None = None
        self.receipt: bytes | None = None
        self.problems: list[str] = []
        self.members: set[Path] = set()
        self.attempted = False

    def load(self, admission_path: Path, receipt_path: Path | None,
             manifest_path: Path | None = None) -> dict[str, bytes] | None:
        self.attempted = True
        read = self.read or read_raw
        try:
            if receipt_path is not None:
                role = "admission_receipt"
                self.receipt = read(receipt_path)
            role = "admission_request"
            self.admission = read(admission_path)
            if manifest_path is not None:
                role = "request_binding_manifest"
                return load_manifest(manifest_path, members=self.members, read=read)
            return None
        except OSError as exc:
            raise FixtureReadError(exc, role) from exc
        except ValueError as exc:
            # A malformed path can also be rejected before any file opens.
            reason = exc.cause if isinstance(exc, binding.Invalid) else "invalid fixture path"
            self.problems.append(f"{role}: {reason}")
            raise

    def explain(self, required_contract: str) -> list[str]:
        problems = list(self.problems)
        if required_contract != binding.CONTRACT:
            problems.append("required_contract: UNSUPPORTED_BINDING_PROFILE")
        elif self.admission is not None:
            problems.extend(fixture_pair_problems(self.admission, self.receipt, required_contract))
        return problems


def assess(*, required_contract: str, receipt_path: Path, admission_path: Path, manifest_path: Path,
           receipt_digest: dict | None = None, manifest_digest: dict | None = None,
           fixture: FixtureInputs | None = None, read_submitted: Reader | None = None) -> dict[str, Any]:
    # Only submitted receipts and manifests have separate expected digests.
    if receipt_digest is not None:
        receipt = (read_submitted or read_raw)(receipt_path)
        binding.need(matches_digest(receipt, receipt_digest), "RECEIPT_DIGEST_MISMATCH")
    if fixture is None:
        fixture = FixtureInputs()
    artifacts = fixture.load(admission_path, receipt_path if receipt_digest is None else None,
                             manifest_path if manifest_digest is None else None)
    if receipt_digest is None:
        receipt = fixture.receipt
    if manifest_digest is not None:
        artifacts = load_manifest(manifest_path, manifest_digest, read=read_submitted)
    return binding.assess_request_binding(receipt, artifacts, required_contract=required_contract,
                                          expected_admission_request_ref=binding.reference(fixture.admission))

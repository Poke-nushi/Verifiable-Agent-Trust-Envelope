"""Paths, source observations, case-local read failures and binding adapter access."""

from __future__ import annotations

import errno
import importlib.util
import re
import stat
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from functools import cached_property, lru_cache
from pathlib import Path
from typing import Any, Iterator, NamedTuple

from . import vate_inputs as _inputs
from .json_codec import JsonDepthError, MAX_JSON_DEPTH, sha256_bytes

# The facade supplies a view restricted to this layer before module execution.
seams: Any

__all__ = (
    "CONFORMANCE_REPORT_VERSION", "IMPLEMENTATION_REPORT_VERSION", "BUNDLE_VERIFICATION_VERSION",
    "CORPUS_INDEX_VERSION", "CORPUS_INDEX_FILENAME", "REPORT_WRAPPER_DEPTH", "read_json", "iso_now",
    "sha256_file", "display_path", "case_artifacts", "artifact_selector", "resolve_artifact_path",
    "read_case_artifact", "case_artifact_sha256", "load_artifact", "request_binding_support",
    "record_read_error", "binding_io_reason", "usable_path_text",
)


CONFORMANCE_REPORT_VERSION = "vate-conformance-report-2026-09"
IMPLEMENTATION_REPORT_VERSION = "vate-implementation-report-2026-09"
BUNDLE_VERIFICATION_VERSION = "vate-report-bundle-verification-2026-09"
CORPUS_INDEX_VERSION = "vate-conformance-corpus-2026-09"
CORPUS_INDEX_FILENAME = "corpus.json"


# Allow only the containers added by the writer. Select the limit by the
# expected file role, never by an input's own version field.
REPORT_WRAPPER_DEPTH = {
    CONFORMANCE_REPORT_VERSION: 1,  # sut_results.implementation
    CORPUS_INDEX_VERSION: 2,  # cases[].artifacts
    BUNDLE_VERIFICATION_VERSION: 5,  # checks[].actual can quote an index identity
}


def read_json(path: Path, *, report_version: str | None = None) -> Any:
    limit = MAX_JSON_DEPTH + REPORT_WRAPPER_DEPTH.get(report_version, 0)
    return seams.strict_json_loads(_inputs.read(path).decode("utf-8"), limit=limit)


def iso_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_file(path: Path) -> str:
    return sha256_bytes(_inputs.read(path))


def display_path(path: Path, *, preserve_leaf: bool = False) -> str:
    # The submission's parent determines where its relative members live,
    # even if the file itself is a symlink into another directory.
    # Resolve external names too. A cyclic input still needs a label on
    # Python versions where resolve() raises instead of returning the path.
    try:
        resolved = _inputs.resolve(path.parent) / path.name if preserve_leaf else _inputs.resolve(path)
    except (OSError, RuntimeError, ValueError):
        return path.as_posix()
    try:
        return resolved.relative_to(seams.ROOT).as_posix()
    except ValueError:
        return resolved.as_posix()


def case_artifacts(case: dict[str, Any]) -> dict[str, Any]:
    artifacts = case.get("artifacts")
    return artifacts if isinstance(artifacts, dict) else {}


def artifact_selector(case: dict[str, Any], key_or_path: str) -> str:
    artifacts = case_artifacts(case)
    rel = artifacts.get(key_or_path, key_or_path)
    if not isinstance(rel, str) or not rel:
        raise TypeError("artifact path must be a non-empty string")
    return rel


def resolve_artifact_path(case: dict[str, Any], key_or_path: str) -> Path:
    path = Path(artifact_selector(case, key_or_path))
    if path.is_absolute():
        return path
    return seams.ROOT / path


class _ArtifactSelection(NamedTuple):
    field: str
    selector: str | None
    path: Path


class _SourceFailure(NamedTuple):
    message: str
    read_error: bool = False
    policy_rejected: bool = False


def _known_source_failure(failed: dict[Path, _SourceFailure], path: Path) -> _SourceFailure | None:
    failure = failed.get(path)
    if failure is not None:
        return failure
    # The manifest and the case may use different names for the same file.
    # Matching bytes alone do not establish file identity.
    for other, problem in failed.items():
        try:
            if _inputs.same_file(path, other):
                return problem
        except (OSError, ValueError):
            # Do not simplify "../" through a missing or linked directory.
            continue
    return None


def _remember_source_failure(failed: dict[Path, _SourceFailure], path: Path,
                             failure: _SourceFailure, *aliases: Path) -> _SourceFailure:
    """Keep the first read failure when another collector encounters that file."""
    for name in (path, *aliases):
        previous = _known_source_failure(failed, name)
        if previous is not None:
            failure = previous
            break
    for name in (path, *aliases):
        failed.setdefault(name, failure)
    return failure


# Only a synchronous reference run collects these failures. Keeping the scope
# here covers every selected source without reopening inputs or changing the
# comparison readers' return values. _run_corpus always restores its token.
_RUN_READ_ERRORS: ContextVar[list[str] | None] = ContextVar("run_read_errors", default=None)


def _record_run_read_failure(case: dict[str, Any], label: str, failure: _SourceFailure) -> None:
    errors = _RUN_READ_ERRORS.get()
    if errors is not None and failure.read_error:
        errors.append(f"{case['case_id']}.{label}: {failure.message}")


def _source_error_kind(exc: Exception) -> str:
    kind = type(exc).__name__
    if isinstance(exc, OSError) and exc.errno is not None:
        kind += ": " + errno.errorcode.get(exc.errno, f"errno {exc.errno}")
    return kind


def _source_io_failure(exc: OSError, operation: str) -> _SourceFailure:
    # Keep the artifact diagnostic stable whether a missing file was first
    # noticed during manifest construction or by the case reader.
    if isinstance(exc, (FileNotFoundError, NotADirectoryError)):
        return _SourceFailure("artifact missing", read_error=True)
    return _SourceFailure(f"cannot {operation} ({_source_error_kind(exc)})", read_error=True)


def _read_case_source(
    case: dict[str, Any], key_or_path: str,
) -> tuple[dict[str, Any] | None, bytes | None, _SourceFailure | None]:
    """Return the parsed object and the exact bytes from the same read."""
    if not isinstance(key_or_path, str) or not key_or_path:
        return None, None, _SourceFailure("artifact reference must be a non-empty string")
    try:
        path = resolve_artifact_path(case, key_or_path)
    except (TypeError, ValueError):
        return None, None, _SourceFailure("artifact reference is invalid")
    if not usable_path_text(str(path)):
        return None, None, _SourceFailure("artifact reference is invalid")
    try:
        if not stat.S_ISREG(_inputs.info(path).st_mode):
            return None, None, _SourceFailure("artifact must be a regular file")
        raw = _inputs.read(path)
        artifact = seams.strict_json_loads(raw.decode("utf-8"))
    except JsonDepthError as exc:
        return None, None, _SourceFailure(str(exc))
    except OSError as exc:
        failure = _source_io_failure(exc, "read artifact")
        _record_run_read_failure(case, key_or_path, failure)
        return None, None, failure
    except ValueError:
        return None, None, _SourceFailure("artifact is not readable strict JSON")
    if not isinstance(artifact, dict):
        return None, None, _SourceFailure("artifact must be a JSON object")
    return artifact, raw, None


def read_case_artifact(
    case: dict[str, Any], key_or_path: str,
) -> tuple[dict[str, Any] | None, str | None]:
    review = _CASE_REVIEW.get()
    if review and case_artifacts(review.case) is case_artifacts(case):
        artifact, _, failure = review.read_source(key_or_path)
    else:
        artifact, _, failure = seams._read_case_source(case, key_or_path)
    return artifact, failure.message if failure else None


def case_artifact_sha256(case: dict[str, Any], key_or_path: str) -> str | None:
    _, raw, _ = seams._read_case_source(case, key_or_path)
    return sha256_bytes(raw) if raw is not None else None


def load_artifact(case: dict[str, Any], key: str) -> dict[str, Any] | None:
    rel = case_artifacts(case).get(key)
    if not isinstance(rel, str) or not rel:
        return None
    artifact, _ = seams.read_case_artifact(case, key)
    return artifact


class _CaseReview:
    """Record one case's reads separately from its verdict.

    Ordinary cases and purchases share failed corpus reads. Only a
    purchase selects inputs for the independent binding assessment.

    An I/O error belongs to the selected file. A refusal to follow a final
    link belongs only to the strict reader. JSON content errors are findings
    of the reader that parsed the bytes, not failures to obtain the bytes.
    """

    def __init__(self, case: dict[str, Any], failed: dict[Path, _SourceFailure]):
        self.case = case
        # Freeze the original spelling and origin even if the caller later
        # edits the case. Most reviews never need the resolved path map.
        self._path_root = seams.ROOT
        self._path_items = tuple(case_artifacts(case).items())
        self.members: set[Path] = set()
        self.failed = failed
        self.refused: dict[Path, _SourceFailure] = {}
        self.invalid: dict[str, _SourceFailure] = {}
        self.observed: dict[str, Path] = {}
        self.roles = {"admission_request"} if "request_binding" in case else set()
        self.inputs: set[str] = set()
        self.reference = False

        # Selection precedes evaluation. Replay a failed submission read
        # only when the ordered evaluator actually needs that file.
        self.manifest_error: str | None = None
        self.receipt_path_errors: list[str] = []
        self.submitted_io: dict[Path, OSError] = {}
        self.submitted_errors: list[str] = []

    @cached_property
    def paths(self) -> dict[str, Path]:
        # This mutable dictionary belongs only to this review.
        return {name: self._path_root / value
                for name, value in self._path_items if usable_path_text(value)}

    def unavailable(self, path: Path, *, strict: bool = False) -> _SourceFailure | None:
        if strict and path in self.refused:
            return self.refused[path]
        failure = _known_source_failure(self.failed, path)
        if strict and failure and _inputs.is_link(path):
            # An earlier reader may have followed a dangling link. Restoring
            # its target would still leave this strict input unusable.
            failure = _SourceFailure(seams.request_binding_support().LINK_REFUSAL, read_error=True, policy_rejected=True)
            self.refused[path] = failure
        return failure

    def read_source(self, name: str) -> tuple[dict[str, Any] | None, bytes | None, _SourceFailure | None]:
        if not isinstance(name, str) or not name:
            return seams._read_case_source(self.case, name)
        try:
            path = resolve_artifact_path(self.case, name)
        except (TypeError, ValueError):
            path = None
        if path is not None:
            failure = self.unavailable(path)
            if failure:
                _record_run_read_failure(self.case, name, failure)
                return None, None, failure
        obj, raw, failure = seams._read_case_source(self.case, name)
        if not failure and path is not None and _RUN_READ_ERRORS.get() is not None:
            self.observed[name] = path
        if failure:
            if failure.read_error and path is not None:
                failure = _remember_source_failure(self.failed, path, failure)
            else:
                self.invalid[name] = failure
        return obj, raw, failure

    def read_fixture(self, path: Path) -> bytes:
        failure = self.unavailable(path, strict=True)
        if failure:
            raise seams.request_binding_support().UnavailableFixture(path, failure.message, failure.policy_rejected)
        try:
            return _inputs.strict_read(path, seams.request_binding_support())
        except OSError as exc:
            # A descriptor or stream error need not include its filename.
            if not exc.filename:
                exc.filename = str(path)
            refused = isinstance(exc, seams.request_binding_support().FinalSymlinkError)
            failure = _SourceFailure(binding_io_reason(exc), read_error=True, policy_rejected=refused)
            if refused:
                self.refused.setdefault(path, failure)
            else:
                _remember_source_failure(self.failed, path, failure)
            raise

    def remember_submission_error(self, path: Path, exc: OSError) -> None:
        # Errors from fstat or stream.read need not carry a filename.
        if not exc.filename:
            exc.filename = str(path)
        self.submitted_io.setdefault(path, _inputs.copy_exception(exc))

    def read_submitted(self, path: Path) -> bytes:
        if path in self.submitted_io:
            raise _inputs.copy_exception(self.submitted_io[path])
        try:
            return _inputs.strict_read(path, seams.request_binding_support())
        except OSError as exc:
            self.remember_submission_error(path, exc)
            raise

    def select_reference(self) -> None:
        self.reference = True
        self.roles.update(("admission_receipt", "request_binding_manifest"))

    def problems(self) -> list[_SourceFailure]:
        """Attribute failures to the roles this purchase actually uses."""
        failures = {name: self.invalid[name] for name in self.inputs if name in self.invalid}
        for name, path in self.selected_paths().items():
            strict = name in self.roles or self.reference
            failure = self.unavailable(path, strict=strict)
            if failure:
                failures[name] = failure
        return [problem._replace(message=f"{name}: {problem.message}")
                for name, problem in sorted(failures.items())]

    def selected_paths(self) -> dict[str, Path]:
        selected = {name: self.paths[name] for name in self.roles | self.inputs if name in self.paths}
        if self.reference:
            for member in self.members:
                selected[f"request_binding_manifest member {member.name}"] = member
        return selected

    def changes(self, changed: set[str]) -> list[str]:
        if not changed:
            return []
        return sorted(name for name, path in self.selected_paths().items() if display_path(path) in changed)


# Nested fixture checks use the ordinary artifact reader. Observe their
# reads for this case only, including references under a different name.
_CASE_REVIEW: ContextVar[_CaseReview | None] = ContextVar("case_review", default=None)


@contextmanager
def _observe_case_reads(review: _CaseReview | None) -> Iterator[None]:
    token = _CASE_REVIEW.set(review)
    try:
        yield
    finally:
        _CASE_REVIEW.reset(token)


@lru_cache(maxsize=1)
def request_binding_support() -> Any:
    path = seams.ROOT / "reference/request-binding/runner_binding.py"
    spec = importlib.util.spec_from_file_location("vate_runner_request_binding", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("request-binding adapter unavailable")
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def record_read_error(
    errors: list[str] | None, label: str, exc: Exception, *, binding_read: bool = False,
) -> None:
    """A local I/O failure cannot establish a negative result for a submitter."""
    if errors is None or not isinstance(exc, OSError):
        return
    # Missing files, invalid components and an observed final-link rejection
    # are submission errors. ELOOP alone does not establish the last of these.
    if isinstance(exc, (FileNotFoundError, NotADirectoryError, IsADirectoryError)) or exc.errno in {
        errno.ENOENT, errno.ENOTDIR, errno.EISDIR, errno.ENAMETOOLONG, errno.EINVAL,
    }:
        return
    # Other readers retain their existing path-error classification and do
    # not need to load the optional binding adapter.
    if exc.errno == errno.ELOOP and (
        not binding_read or isinstance(exc, seams.request_binding_support().FinalSymlinkError)
    ):
        return
    errors.append(f"{label}: cannot read input ({type(exc).__name__}: {exc}). Check local access and retry.")


def binding_io_reason(exc: OSError) -> str:
    adapter = seams.request_binding_support()
    if isinstance(exc, adapter.UnavailableFixture):
        return exc.strerror
    if isinstance(exc, FileNotFoundError):
        return "file not found"
    if isinstance(exc, adapter.FinalSymlinkError):
        return adapter.LINK_REFUSAL
    return errno.errorcode.get(exc.errno, type(exc).__name__)


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def usable_path_text(name: Any) -> bool:
    return (isinstance(name, str) and bool(name) and "\x00" not in name
            and (name.isascii() or _SURROGATE_RE.search(name) is None))

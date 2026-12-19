"""Invocation-local source acquisition, independent of VATE verdicts.

Only the acquisition phase may inspect the filesystem. The judging phase
replays captured bytes, path observations and failures. Nothing is retained
between commands, and equal contents do not establish file identity.
"""
from __future__ import annotations

import copy
import errno
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
import stat
from typing import Any, Callable, Iterator


class UnselectedInput(RuntimeError):
    """A verdict attempted an observation absent from its input selection."""


def copy_exception(exc: Exception) -> Exception:
    """Replay a fresh error, including OS fields amended after construction."""
    result = copy.deepcopy(exc)
    if isinstance(exc, OSError):
        # OSError's reconstruction can discard a filename added after an
        # unnamed descriptor/stream failure. Its slots are not in __dict__.
        for name in ("errno", "strerror", "filename", "filename2", "winerror"):
            value = getattr(exc, name, None)
            # Setting an absent field to None changes OSError's formatting.
            if value is not None:
                setattr(result, name, copy.deepcopy(value))
    result.__traceback__ = None
    result.__cause__ = None
    result.__context__ = None
    return result


class Sources:
    def __init__(self) -> None:
        self.observations: dict[tuple[str, Path], Any] = {}
        self.contents: dict[tuple[Any, ...], bytes | Exception] = {}
        self.judging = False
        self.snapshot: Any = None
        self.incomplete = False

    def observe(self, operation: str, path: Path, acquire: Callable[[], Any]) -> Any:
        key = (operation, path)
        if key not in self.observations:
            if self.judging:
                raise UnselectedInput(f"unselected {operation}: {path}")
            try:
                self.observations[key] = acquire()
            except (OSError, ValueError, RuntimeError) as exc:
                self.observations[key] = copy_exception(exc)
        result = self.observations[key]
        if isinstance(result, Exception):
            if self.judging:
                self.incomplete = True
            raise copy_exception(result)
        return result

    def read(self, path: Path, limit: int | None = None) -> bytes:
        info = self.observe("stat", path, path.stat)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"expected a regular file: {path}")
        if limit is not None and info.st_size > limit:
            raise ValueError(f"artifact exceeds {limit} byte limit")
        key = (info.st_dev, info.st_ino)
        if key not in self.contents:
            if self.judging:
                raise UnselectedInput(f"unselected contents: {path}")
            try:
                if limit is None:
                    raw = path.read_bytes()
                else:
                    with path.open("rb") as stream:
                        raw = stream.read(limit + 1)
                self.contents[key] = raw
            except OSError as exc:
                self.contents[key] = copy_exception(exc)
        result = self.contents[key]
        if isinstance(result, Exception):
            if self.judging:
                self.incomplete = True
            raise copy_exception(result)
        if limit is not None and len(result) > limit:
            raise ValueError(f"artifact exceeds {limit} byte limit")
        return result

    def select(self, path: Path, *, contents: bool = False, limit: int | None = None) -> None:
        """Record path facts even when acquisition fails; consumers attribute it."""
        for operation, acquire in (("stat", path.stat), ("lstat", path.lstat),
                                   ("resolve", path.resolve)):
            try:
                self.observe(operation, path, acquire)
            except (OSError, ValueError, RuntimeError):
                pass
        try:
            self.observe("resolve", path.parent, path.parent.resolve)
        except (OSError, ValueError, RuntimeError):
            pass
        if contents:
            try:
                self.read(path, limit)
            except (OSError, ValueError, RuntimeError):
                pass

    @contextmanager
    def judge(self) -> Iterator[None]:
        previous = self.judging
        self.judging = True
        try:
            yield
        finally:
            self.judging = previous


ACTIVE: ContextVar[Sources | None] = ContextVar("vate_sources", default=None)


@contextmanager
def invocation() -> Iterator[Sources]:
    existing = ACTIVE.get()
    if existing is not None:
        yield existing
        return
    sources = Sources()
    token = ACTIVE.set(sources)
    try:
        yield sources
    finally:
        ACTIVE.reset(token)


def read(path: Path, limit: int | None = None) -> bytes:
    sources = ACTIVE.get()
    if sources is not None:
        return sources.read(path, limit)
    if limit is None:
        return path.read_bytes()
    with path.open("rb") as stream:
        return stream.read(limit + 1)


def observe(operation: str, path: Path) -> Any:
    acquire = getattr(path, operation)
    sources = ACTIVE.get()
    return sources.observe(operation, path, acquire) if sources is not None else acquire()


def resolve(path: Path) -> Path:
    return observe("resolve", path)


def info(path: Path, *, follow: bool = True) -> Any:
    return observe("stat" if follow else "lstat", path)


def is_dir(path: Path) -> bool:
    try:
        return stat.S_ISDIR(info(path).st_mode)
    except (OSError, ValueError):
        return False


def is_link(path: Path) -> bool:
    try:
        return stat.S_ISLNK(info(path, follow=False).st_mode)
    except (OSError, ValueError):
        return False


def same_file(left: Path, right: Path) -> bool:
    a, b = info(left), info(right)
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def strict_read(path: Path, adapter: Any) -> bytes:
    sources = ACTIVE.get()
    if sources is None:
        return adapter.read_raw(path)
    # Keep the purchase contract's final-link refusal. The command's root
    # may itself be an OS alias (for example /tmp on macOS).
    if is_link(path):
        raise adapter.FinalSymlinkError(errno.ELOOP, adapter.LINK_REFUSAL, str(path))
    observed = info(path)
    adapter.binding.need(stat.S_ISREG(observed.st_mode), "NOT_A_REGULAR_FILE")
    adapter.binding.need(observed.st_size <= adapter.binding.MAX_BYTES, "ARTIFACT_TOO_LARGE")
    key = (observed.st_dev, observed.st_ino)
    if key not in sources.contents:
        if sources.judging:
            raise UnselectedInput(f"unselected strict contents: {path}")
        try:
            sources.contents[key] = adapter.read_raw(path)
        except OSError as exc:
            sources.contents[key] = copy_exception(exc)
    raw = sources.read(path)
    adapter.binding.need(len(raw) <= adapter.binding.MAX_BYTES, "ARTIFACT_TOO_LARGE")
    return raw

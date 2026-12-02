"""Read a flat ADC evidence bundle once and retain line-level provenance."""
import hashlib
import json
import math
import os
import re
import stat
from contextlib import contextmanager
from dataclasses import dataclass

REQUIRED_FILES = {"decisions.jsonl", "change_log.jsonl", "metrics.json", "escalations.jsonl", "state_hashes.jsonl"}
REQUIRED_FIELDS = {"schema_version", "scenario", "seed", "gate", "agent", "final_state_hash"}
CORRELATION = "correlation.jsonl"
EXECUTION = "execution.json"
EXECUTION_SCHEMA = "adc-execution/v1"
RECORD_ERRORS = (KeyError, IndexError, TypeError, AttributeError, ValueError, ArithmeticError, OSError)


class CaseTimeout(RuntimeError):
    """Stop further assessment and return the findings obtained so far."""


class MappingError(ValueError):
    """The adapter cannot read the evidence under its supported profile."""

    def __init__(self, message, *sources):
        super().__init__(message)
        self.sources = list(sources)


class IntegrityError(ValueError):
    """The submitted files contradict their own manifest."""

    def __init__(self, message, evidence):
        super().__init__(message)
        self.evidence = evidence


@contextmanager
def record_inputs(*sources):
    """Attach the contributing inputs when a reader cannot identify a more precise row."""
    try:
        yield
    except IntegrityError:
        raise
    except RECORD_ERRORS as exc:
        if isinstance(exc, MappingError) and exc.sources:
            raise
        raise MappingError(str(exc), *sources) from exc


def need(condition, message):
    if not condition:
        raise MappingError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def wire(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("utf-8")


def unique_object(items):
    obj = {}
    for key, value in items:
        need(key not in obj, "duplicate JSON object key")
        obj[key] = value
    return obj


def finite(text):
    value = float(text)
    need(math.isfinite(value), "non-finite JSON number")
    return value


def parse(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_float=finite, parse_constant=finite)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise MappingError("cannot decode unambiguous UTF-8 JSON") from exc


def read_regular(directory, name, budget):
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode), "bundle member must be a regular file")
        limit = min(4 * 1024 * 1024, budget)
        need(info.st_size <= limit, "bundle exceeds this reader's size limit")
        raw = stream.read(limit + 1)
        need(len(raw) == info.st_size, "bundle member changed or exceeded size limit")
        return raw


def snapshot(path):
    """Hash the same bytes that the evaluators receive. Never follow a member's link."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        budget = 24 * 1024 * 1024
        original = read_regular(fd, "manifest.json", budget)
        budget -= len(original)
        try:
            manifest = parse(original)
        except MappingError as exc:
            raise MappingError(str(exc), {"file": "manifest.json", "sha256": sha(original)}) from exc
        manifest_hash = sha(original)
        need(isinstance(manifest, dict), "manifest must be an object")
        # A different version may define a different inventory altogether.
        if "schema_version" in manifest and (type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1):
            return manifest, manifest_hash, {}
        declared = manifest.get("files")
        missing = sorted(REQUIRED_FILES - declared.keys()) if isinstance(declared, dict) else sorted(REQUIRED_FILES)
        absent = sorted(REQUIRED_FIELDS - manifest.keys())
        if missing or absent:
            raise IntegrityError("manifest omits required ADC bundle fields or files",
                                 {"manifest_sha256": manifest_hash, "missing_fields": absent, "unlisted_required": missing})
        need(len(declared) <= 64, "file inventory exceeds reader limit")
        for name, digest in declared.items():
            need(name not in (".", "..", "manifest.json") and re.fullmatch(r"[A-Za-z0-9_.-]+", name),
                 "expected distinct flat inventory names")
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise IntegrityError("manifest does not declare a SHA-256 for " + name,
                                     {"manifest_sha256": manifest_hash, "file": name})
        additional = manifest.get("execution_specific", [])
        need(isinstance(additional, list) and len(additional) <= 64 and
             all(isinstance(n, str) and n not in (".", "..", "manifest.json") and
                 re.fullmatch(r"[A-Za-z0-9_.-]+", n) for n in additional), "invalid execution-specific inventory")
        need(len(set(additional)) == len(additional) and not set(additional).intersection(declared),
             "ambiguous execution-specific inventory")
        if {CORRELATION, EXECUTION}.intersection(declared) or EXECUTION in additional:
            raise IntegrityError("reserved execution attachment in the wrong inventory",
                                 {"manifest_sha256": manifest_hash, "execution_specific": additional})
        wanted = set(declared) | set(additional) | {"manifest.json"}
        if CORRELATION in additional:
            wanted.add(EXECUTION)
        actual = set(os.listdir(fd))
        if wanted != actual:
            raise IntegrityError("submitted filenames differ from the manifest",
                                 {"manifest_sha256": manifest_hash, "missing": sorted(wanted - actual),
                                  "extra": sorted(actual - wanted)})
        files = {}
        for name in sorted(wanted - {"manifest.json"}):
            digest = declared.get(name)
            try:
                raw = read_regular(fd, name, budget)
            except (MappingError, OSError) as exc:
                raise MappingError(str(exc), {"file": name}) from exc
            observed = sha(raw)
            if digest is not None and observed != digest:
                raise IntegrityError("manifest digest mismatch for " + name,
                                     {"manifest_sha256": manifest_hash, "file": name,
                                      "declared_sha256": digest, "observed_sha256": observed})
            budget -= len(raw)
            files[name] = raw
        return manifest, manifest_hash, files
    finally:
        os.close(fd)


def execution_binding(manifest_hash, files):
    """Check the companion against the same snapshot. Return the bound file hashes."""
    raw = files[EXECUTION]
    loc = {"manifest_sha256": manifest_hash, "file": EXECUTION, "sha256": sha(raw)}
    try:
        record = parse(raw)
    except MappingError as exc:
        raise IntegrityError("unreadable execution record", loc) from exc
    if not isinstance(record, dict) or not isinstance(record.get("schema"), str):
        raise IntegrityError("execution record lacks its schema", loc)
    if record["schema"] != EXECUTION_SCHEMA:
        return None
    if record.get("manifest_sha256") != manifest_hash:
        raise IntegrityError("execution record names a different manifest", loc)
    bindings = record.get("files")
    if not isinstance(bindings, dict) or CORRELATION not in bindings:
        raise IntegrityError("execution record omits the correlation digest", loc)
    for name, expected in bindings.items():
        if name not in files or name == EXECUTION:
            raise IntegrityError("execution record refers outside its submitted evidence", dict(loc, member=name))
        observed = sha(files[name])
        if expected != observed:
            raise IntegrityError("execution record digest mismatch for " + name,
                                 dict(loc, member=name, declared_sha256=expected, observed_sha256=observed))
    return bindings


@dataclass
class Row:
    value: dict
    source: dict


def rows(files, name, on_error=None):
    result = []
    for number, raw in enumerate(files.get(name, b"").splitlines(keepends=True), 1):
        if not raw.strip():
            continue
        source = {"file": name, "line": number, "sha256": sha(raw)}
        try:
            obj = parse(raw)
            need(isinstance(obj, dict), "record must be an object")
        except MappingError as exc:
            error = MappingError(str(exc), source)
            if on_error is None:
                raise error from exc
            on_error(error)
            continue
        result.append(Row(obj, source))
    return result

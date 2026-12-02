"""Preserve complete per-case evidence within ADC's native-card byte limit."""
import base64
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
import zlib

from adc_bundle import MappingError, need, parse, sha, wire

CARD_LIMIT = 64 * 1024  # ADC uses json.dumps(..., sort_keys=True) to measure native.
READ_LIMIT = 128 * 1024 * 1024
FORMAT = "vate-adc-native-evidence/1"


def card_size(obj):
    return len(json.dumps(obj, sort_keys=True).encode("utf-8"))


def store_sidecar(directory, digest, raw):
    directory.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=directory, prefix=".native-", delete=False) as stream:
        path = Path(stream.name)
        try:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise
    try:
        os.replace(path, directory / (digest + ".json"))
    finally:
        path.unlink(missing_ok=True)


def retain(answer, directory=None):
    native = answer["native"]
    if card_size(native) <= CARD_LIMIT:
        return answer
    raw = wire(native)
    digest = sha(raw)
    envelope = {"format": FORMAT, "sha256": digest, "bytes": len(raw),
                "record_counts": native.get("record_counts", {})}
    for field in ("manifest_sha256", "verifier_version", "adc_reference_commit", "supported_adc_helper_digests"):
        if field in native:
            envelope[field] = native[field]
    for name in ("record_conflicts", "missing_or_unsupported", "processing_errors"):
        findings = native.get(name, [])
        if findings:
            first = findings[0]
            locations = [{k: src[k] for k in ("file", "line", "sha256", "component", "check", "manifest_sha256") if k in src}
                         for src in first.get("sources", [])[:2]]
            envelope[name] = {"count": len(findings), "first_kind": first["kind"], "first_sources": locations}
    data = base64.b64encode(zlib.compress(raw, level=9)).decode("ascii")
    packed = dict(envelope, encoding="zlib+base64", data=data)
    if len(raw) <= READ_LIMIT and card_size(packed) <= CARD_LIMIT:
        answer["native"] = packed
        return answer
    if directory is not None and len(raw) <= READ_LIMIT:
        try:
            store_sidecar(directory, digest, raw)
            answer["native"] = dict(envelope, encoding="sidecar", filename=digest + ".json")
            return answer
        except OSError as exc:
            envelope["storage_error"] = str(exc)[:200]
    # A proven contradiction survives a storage limit. Never claim a full positive assessment
    # if neither the card nor the configured artifact directory can retain the evidence.
    answer["native"] = dict(envelope, encoding="digest-only")
    answer["not_checked"] = sorted(set(answer.get("not_checked", [])) | {"full_native_evidence_not_retained"})
    if answer.get("verdict") == "consistent":
        answer.pop("verdict")
        answer.pop("native_outcome", None)
        answer.pop("detail", None)
        answer["error"] = {"kind": "verifier_execution",
                           "detail": "complete native evidence needs an artifact directory or a smaller submission"}
    return answer


def expand(native, directory=None):
    """Resolve a retained card to the original native JSON, checking byte length and digest."""
    if not isinstance(native, dict) or native.get("format") != FORMAT:
        return native
    n, digest = native.get("bytes"), native.get("sha256")
    need(type(n) is int and 0 < n <= READ_LIMIT and isinstance(digest, str)
         and re.fullmatch(r"[0-9a-f]{64}", digest), "invalid native evidence descriptor")
    if native.get("encoding") == "zlib+base64":
        encoded = native.get("data")
        need(isinstance(encoded, str) and len(encoded) <= CARD_LIMIT, "invalid native payload size")
        codec = zlib.decompressobj()
        raw = codec.decompress(base64.b64decode(encoded, validate=True), n + 1)
        need(codec.eof and not codec.unused_data and not codec.unconsumed_tail, "incomplete native payload")
    elif native.get("encoding") == "sidecar" and directory is not None:
        need(native.get("filename") == digest + ".json", "invalid native sidecar name")
        with (directory / (digest + ".json")).open("rb") as stream:
            raw = stream.read(n + 1)
    else:
        raise MappingError("complete native evidence unavailable; supply its artifact directory if retained")
    need(len(raw) == n and sha(raw) == digest, "native evidence digest or length mismatch")
    return parse(raw)

"""Replay selected ES256 status originals using the existing recovery rules.

This adapter never reads journal results, mappings or expectations. Its input is
an independently selected, ordered excerpt, not a claim of complete history.
"""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import sys

try:
    if not (Path(__file__).resolve().parents[1] / "post-admission-revocation-sample/sample/contract.py").is_file():
        raise ImportError("missing sibling recovery sample")
    from recovery import (ES, STATUS, Trust, _Decisions, _parse_signed, signed, check_json_depth, encode, exact,
                          integer, need, sha, is_hash, key_hash)
    from contract import VerificationUnavailable, safe_read, unurl64, decode
    from read_evidence import invalid_input_path, reader_io
    from status_migration import SPKI, spki_fingerprint
    from read_migration_evidence import ReaderUnsupported
    from check_recovery_vectors import object_pairs, parse
except (ImportError, OSError):
    if __name__ != "__main__":
        raise
    print(json.dumps({"verified": False, "error": "verification_unavailable", "reason": "reader_failed"}))
    sys.exit(2)

FORMAT = "vate-es256-status-replay-1"
MAX_INPUT = 1024 * 1024


def selected_json(raw):
    """Apply the excerpt's container limit to the recipient's JSON files too."""
    value = parse(raw)
    check_json_depth(value)
    return value


def check_filename(path):
    need(os.fsencode(path) == str(path).encode("utf-8"), "expected a UTF-8 path")


def inside_directory(root, path):
    # Strict realpath preserves OS errors for loops even before Python 3.13.
    # Directory links can spell the same ancestor differently on folding volumes.
    try:
        resolved = Path(os.path.realpath(path, strict=True))
        check_filename(resolved)
        base = root.stat()
        return any(os.path.samestat(base, parent.stat()) for parent in resolved.parents)
    except OSError as exc:
        # Classify metadata failures by errno. The fallback for failed file
        # opens would treat every directory as a non-regular input file.
        if invalid_input_path(OSError(exc.errno, exc.strerror)):
            raise
        raise VerificationUnavailable("io_failed") from exc


def file_ref(root, ref):
    exact(ref, {"path", "sha256"})
    need(isinstance(ref["path"], str) and ref["path"] and is_hash(ref["sha256"]), "invalid file reference")
    check_filename(ref["path"])
    relative = Path(ref["path"])
    need(not relative.is_absolute() and ".." not in relative.parts, "input outside selected directory")
    path = root / relative
    need(inside_directory(root, path), "input outside selected directory")
    raw = safe_read(path, MAX_INPUT)
    need(sha(raw) == ref["sha256"], "selected original digest mismatch")
    return raw


def read_inputs(path):
    raw = safe_read(path, MAX_INPUT)
    request = selected_json(raw)
    exact(request, {"format", "selection", "notices", "queries"})
    need(request["format"] == FORMAT, "unknown status replay input")
    selection = file_ref(path.parent, request["selection"])
    # Reject duplicate/non-JSON members even in fields opaque to the adapter.
    selected_json(selection)
    need(isinstance(request["notices"], list) and 1 <= len(request["notices"]) <= 64 and
         isinstance(request["queries"], list) and len(request["queries"]) <= 64, "invalid input lists")
    notices, queries, names, previous = [], [], set(), 0
    for entry in request["notices"]:
        exact(entry, {"id", "original", "at"})
        need(isinstance(entry["id"], str) and entry["id"] and entry["id"] not in names, "invalid notice id")
        names.add(entry["id"])
        now = integer(entry["at"])
        need(now >= previous, "receiver times are out of order")
        previous = now
        notices.append((entry, file_ref(path.parent, entry["original"])))
    names = set()
    for entry in request["queries"]:
        exact(entry, {"id", "original", "format", "role", "context"})
        need(isinstance(entry["id"], str) and entry["id"] and entry["id"] not in names, "invalid query id")
        names.add(entry["id"])
        need(entry["format"] in ("spki-pem", "jwk", "jwk-thumbprint"), "unknown lookup format")
        need(entry["role"] is None or isinstance(entry["role"], str) and 0 < len(entry["role"]) <= 128,
             "invalid lookup role")
        need(entry["context"] is None or is_hash(entry["context"]), "invalid lookup context")
        queries.append((entry, file_ref(path.parent, entry["original"])))
    return raw, selection, notices, queries


def jwk_number(token):
    # Only opaque extensions can contain numbers. Match Node's binary64
    # finiteness check without changing the numeric rules for signed material.
    number = float(token)
    need(math.isfinite(number), "non-finite JWK number")
    return number


def jwk_identity(raw):
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs,
                      parse_int=jwk_number, parse_float=jwk_number, parse_constant=jwk_number)
    check_json_depth(data)
    need(isinstance(data, dict) and not data.keys() & {"d", "k", "p", "q", "dp", "dq", "qi", "oth"}
         and data.get("kty") != "oct", "expected public JWK")
    need(isinstance(data.get("kty"), str) and data["kty"], "missing JWK key type")
    need(data["kty"] != "EC" or isinstance(data.get("crv"), str) and data["crv"], "missing EC curve")
    for name in ("kid", "alg", "use"):
        need(name not in data or isinstance(data[name], str) and data[name], "invalid JWK metadata")
    operations = data.get("key_ops")
    need("key_ops" not in data or isinstance(operations, list) and
         all(isinstance(op, str) and op for op in operations) and len(set(operations)) == len(operations),
         "invalid JWK operations")
    compatible = data.get("alg", ES) == ES and data.get("use", "sig") == "sig" and (
        operations is None or operations == ["verify"])
    # Unknown material cannot cancel an explicit restriction on use.
    if data["kty"] != "EC" or data["crv"] != "P-256":
        return None, None, "unresolved" if compatible else "incompatible"

    need({"x", "y"} <= data.keys(), "incomplete P-256 JWK")
    x, y = unurl64(data["x"]), unurl64(data["y"])
    need(len(x) == len(y) == 32, "invalid P-256 coordinate width")
    fingerprint = spki_fingerprint(SPKI[ES][0] + x + y, ES)
    thumbprint = sha(encode({key: data[key] for key in ("crv", "kty", "x", "y")}))
    constraints = "compatible" if compatible else "incompatible"
    if compatible and data.keys() - {"kty", "crv", "x", "y", "kid", "alg", "use", "key_ops"}:
        constraints = "unresolved"
    return fingerprint, thumbprint, constraints


def _query_material(entry, raw, trust):
    """Resolve lookup identity and scope only; no revocation result exists yet."""
    fingerprint, thumbprint, constraints = None, None, "compatible"
    if entry["format"] == "spki-pem":
        fingerprint = key_hash(raw.decode("ascii"))
    elif entry["format"] == "jwk":
        fingerprint, thumbprint, constraints = jwk_identity(raw)
    else:
        data = selected_json(raw)
        exact(data, {"alg", "format", "value"})
        need(data["alg"] == "sha-256" and data["format"] == "jwk-thumbprint" and is_hash(data["value"]),
             "invalid thumbprint descriptor")
        thumbprint, constraints = data["value"], "unresolved"
    identity = "unresolved" if fingerprint is None else "same" if fingerprint == trust.initial else "different"
    scope = "unresolved" if entry["role"] is None or entry["context"] is None else (
        "same" if entry["role"] == "runtime" and entry["context"] == trust.digest else "outside")
    return {"id": entry["id"], "original_sha256": sha(raw), "format": entry["format"],
            "selected_role": entry["role"], "selected_context_sha256": entry["context"],
            "spki_sha256": fingerprint,
            "jwk_thumbprint_sha256": thumbprint, "identity": identity, "scope": scope,
            "constraints": constraints}


def distinct_report_names(value):
    """Keep signed objects unambiguous when written as ASCII-escaped JSON."""
    if isinstance(value, dict):
        # A scalar and two separately decoded surrogates can produce identical
        # escapes. Compare UTF-16 units only for names within this object.
        names = {name.encode("utf-16-le", "surrogatepass") for name in value}
        return len(names) == len(value) and all(distinct_report_names(child) for child in value.values())
    if isinstance(value, list):
        return all(distinct_report_names(child) for child in value)
    return True


def authenticate_original(raw, authority, purpose, algorithm):
    """Keep an authenticated but inapplicable statement distinct from a bad signature."""
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        text = ""
    parsed = _parse_signed(text, purpose, algorithm)
    if parsed is not None and not distinct_report_names(parsed.payload):
        parsed = None
    claims = signed(text, authority, purpose, algorithm) if parsed is not None else None
    signature = "not_checked" if parsed is None else "valid" if claims is not None else "invalid"
    header = decode(unurl64(parsed.entries[0].protected)) if claims is not None else None
    return text, {"original_sha256": sha(raw), "signature": signature,
                  "authenticated_header": header, "authenticated_payload": claims}


def replay(path):
    raw, selection, notices, queries = read_inputs(path)
    trust = Trust(selection)
    need(trust.profile == "local-runtime-key-recovery-v1", "ES256 recovery selection required")
    # Evaluate lookup syntax and pins before invoking any signature backend.
    lookups = [_query_material(entry, body, trust) for entry, body in queries]
    decisions, observations = _Decisions(trust), []
    for entry, body in notices:
        # A pinned malformed notice is a reproducible refusal, not corrupt storage.
        text, evidence = authenticate_original(body, trust.data["status_authority"], STATUS, ES)
        outcome = decisions.status(text, evidence["authenticated_payload"], entry["at"], trust.initial)
        status = decisions.statuses.get(trust.initial)
        observations.append({"id": entry["id"], "at": entry["at"], **evidence,
                             "outcome": outcome, "first_revocation_sha256": status.revoked_by if status else None})
    status = decisions.statuses.get(trust.initial)
    revoked = status.revoked_by if status else None
    # Attach state findings only after every required signature operation completed.
    for lookup in lookups:
        identity, scope, constraints = (lookup[key] for key in ("identity", "scope", "constraints"))
        application = "unresolved"
        if identity == "different" or scope == "outside" or constraints == "incompatible":
            application = "not_applied"
        elif identity == "same" and scope == "same" and constraints == "compatible":
            application = "key_revoked" if revoked else "none_observed"
        lookup.update(revocation=application,
                      first_revocation_sha256=revoked if application == "key_revoked" else None)
    return {"verified": True, "input_sha256": sha(raw), "context_sha256": trust.digest,
            "runtime_spki_sha256": trust.initial,
            "status_authority_spki_sha256": key_hash(trust.data["status_authority"]),
            "operation_authorization": "not_evaluated", "scope": "selected-notices-only",
            "observations": observations, "queries": lookups}


def run_reader(reader, description):
    # Only explicit help bypasses the JSON report. Exit 2 is reserved for incomplete verification.
    args = sys.argv[1:]
    if args in (["-h"], ["--help"]):
        print(f"Usage: {Path(sys.argv[0]).name} [--] INPUT\n\n{description.strip()}")
        return 0
    try:
        escaped = args[:1] == ["--"]
        if escaped:
            args = args[1:]
        need(len(args) == 1 and (escaped or args[0] == "-" or not args[0].startswith("-")),
             "expected one receiver input file")
        check_filename(args[0])
        with reader_io():
            report, code = reader(Path(args[0])), 0
    except ReaderUnsupported as exc:
        report, code = {"verified": False, "error": "algorithm_unsupported", "algorithm": str(exc)}, 2
    except VerificationUnavailable as exc:
        report, code = {"verified": False, "error": "verification_unavailable", "reason": exc.code}, 2
    except (ValueError, OSError, RecursionError):
        report, code = {"verified": False, "error": "invalid_input_or_history"}, 1
    except Exception:
        # A reader defect does not establish that the selected input is invalid.
        report, code = {"verified": False, "error": "verification_unavailable", "reason": "reader_failed"}, 2
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return code


def main():
    return run_reader(replay, __doc__)


if __name__ == "__main__":
    sys.exit(main())

"""Compare a selected status excerpt with recipient-chosen expectations."""
import argparse
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def comparison_failure(error):
    print(json.dumps({"error": "comparison_input_or_reader_failure", "detail": str(error)}))
    return 2


try:
    from check_recovery_vectors import compare, load, parse, require, is_digest, same_value
    from revocation_sample import add_sample_path

    # A partial copy cannot perform the independent manifest check. Do not
    # fall through to an unrelated installed module with the same name.
    if not (HERE.parent / "post-admission-revocation-sample/sample/contract.py").is_file():
        raise ImportError("missing post-admission-revocation-sample/sample/contract.py")
    add_sample_path()
    from contract import safe_read, sha
except (ImportError, OSError) as exc:
    if __name__ != "__main__":
        raise
    sys.exit(comparison_failure(exc))


PROFILES = {
    "es256": ("selected-sequence", "read_status_sequence.py", "replay_es256.mjs"),
    "ml-dsa-65": ("selected-approvals", "read_ml_dsa_approvals.py", "replay_ml_dsa.mjs"),
}


def fields(value, keys):
    require(isinstance(value, dict) and value.keys() == set(keys), "unexpected reader report fields")


def signed_value(value, depth=0):
    """Check the signed JSON domain even for authenticated but inapplicable payloads."""
    if isinstance(value, (list, dict)):
        require(depth < 32, "excessive signed JSON nesting")
        for child in (value.values() if isinstance(value, dict) else value):
            signed_value(child, depth + 1)
    else:
        require(value is None or isinstance(value, (str, bool)) or
                type(value) is int and abs(value) <= 9007199254740991, "unexpected signed value")


def signed_row(row, algorithm, *, approval=False):
    names = {"id", "original_sha256", "at", "signature", "authenticated_header",
             "authenticated_payload", "outcome", "first_revocation_sha256"}
    if not approval and algorithm == "ML-DSA-65":
        names.add("target")
    fields(row, names)
    require(isinstance(row["id"], str) and row["id"] and is_digest(row["original_sha256"]) and
            type(row["at"]) is int and 0 <= row["at"] <= 9007199254740991, "invalid observation reference")
    require(row["signature"] in ("valid", "invalid", "not_checked"), "unknown signature result")
    require(row["first_revocation_sha256"] is None or is_digest(row["first_revocation_sha256"]),
            "invalid revocation reference")
    if row["signature"] == "valid":
        header = row["authenticated_header"]
        fields(header, {"alg", "typ", "kid"})
        purpose = "vate-runtime-key-replacement+jws" if approval else "vate-recovery-key-status+jws"
        require(header["alg"] == algorithm and header["typ"] == purpose and
                isinstance(header["kid"], str) and 0 < len(header["kid"]) <= 128 and
                isinstance(row["authenticated_payload"], dict), "invalid authenticated JWS report")
        signed_value(row["authenticated_payload"])
    else:
        require(row["authenticated_header"] is None and row["authenticated_payload"] is None and
                (row["outcome"] != "approval_matches" if approval else row["outcome"] == "status_invalid"),
                "unchecked statement reported as authenticated or applied")


def status_reference(row, retained, target, context):
    require(row["outcome"] in ("active", "key_revoked", "key_suspended", "status_stale",
                               "status_conflict", "status_invalid"), "unknown observation result")
    payload = row["authenticated_payload"]
    eligible = (payload is not None and
                payload.keys() == {"context", "runtime_key", "sequence", "state", "issued_at", "expires_at"} and
                payload["runtime_key"] == target and payload["context"] == context and
                payload["state"] in ("active", "suspended", "revoked") and
                all(type(payload[k]) is int for k in ("sequence", "issued_at", "expires_at")) and
                payload["sequence"] >= 1 and 0 <= payload["issued_at"] <= row["at"] and
                payload["issued_at"] < payload["expires_at"] <= payload["issued_at"] + 60)
    require(eligible == (row["outcome"] != "status_invalid"), "inconsistent notice application")
    if eligible:
        if payload["state"] == "revoked" and retained is None:
            retained = row["original_sha256"]
        if row["outcome"] in ("active", "key_suspended"):
            state = "active" if row["outcome"] == "active" else "suspended"
            require(payload["state"] == state and row["at"] < payload["expires_at"],
                    "inconsistent current status")
        require((row["outcome"] == "key_revoked") == (retained is not None), "wrong revocation outcome")
    require(row["first_revocation_sha256"] == retained, "inconsistent first revocation reference")
    return retained


def validate_approvals(report):
    hashes = {"input_sha256", "context_sha256", "old_spki_sha256", "replacement_spki_sha256",
              "status_authority_spki_sha256", "recovery_authority_spki_sha256", "permit_authority_spki_sha256"}
    fields(report, hashes | {"verified", "algorithm", "scope", "store_id", "registration",
                             "operation_authorization", "observations", "approvals"})
    require(all(is_digest(report[name]) for name in hashes) and isinstance(report["store_id"], str) and
            re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", report["store_id"]), "invalid receiver inputs")
    require(report["algorithm"] == "ML-DSA-65" and report["scope"] == "selected-notices-and-approvals" and
            report["operation_authorization"] == report["registration"] == "not_evaluated", "wrong approval scope")
    old, new = report["old_spki_sha256"], report["replacement_spki_sha256"]
    reserved = {old, report["status_authority_spki_sha256"], report["recovery_authority_spki_sha256"],
                report["permit_authority_spki_sha256"]}
    require(len(reserved) == 4, "overlapping receiver roles")
    retained, names, previous = {old: None, new: None}, set(), 0
    versions, conflict = {}, False
    for group in ("observations", "approvals"):
        rows = report[group]
        require(isinstance(rows, list) and 1 <= len(rows) <= 64, "missing statements")
        for row in rows:
            signed_row(row, "ML-DSA-65", approval=group == "approvals")
            require(row["id"] not in names and row["at"] >= previous, "inconsistent statement order or id")
            names.add(row["id"])
            previous = row["at"]
            if group == "observations":
                require(row["target"] in ("old", "replacement"), "unknown status target")
                key = old if row["target"] == "old" else new
                retained[key] = status_reference(row, retained[key], key, report["context_sha256"])
                if row["outcome"] != "status_invalid":
                    # A retained revocation takes display priority over a conflict.
                    payload = row["authenticated_payload"]
                    first = versions.setdefault((key, payload["sequence"]), payload)
                    if row["outcome"] == "status_conflict" or first != payload:
                        conflict = True
                continue
            require(row["outcome"] in ("confirmed_revocation_required", "replacement_key_ineligible",
                                       "recovery_approval_invalid", "approval_matches") and
                    row["first_revocation_sha256"] == retained[old], "invalid approval result or reference")
            if row["outcome"] == "approval_matches":
                claims = row["authenticated_payload"]
                fields(claims, {"context", "store_id", "receiver", "agent", "from_generation", "to_generation",
                                "previous_key", "replacement_key", "revocation_sha256", "issued_at", "expires_at"})
                require(all(type(claims[k]) is int for k in
                            ("from_generation", "to_generation", "issued_at", "expires_at")) and
                        (claims["from_generation"], claims["to_generation"]) == (0, 1) and
                        all(isinstance(claims[k], str) and claims[k] for k in ("receiver", "agent")),
                        "incomplete approval binding")
                require(0 <= claims["issued_at"] <= row["at"] < claims["expires_at"] <= claims["issued_at"] + 60,
                        "approval outside its time window")
                require(not conflict and retained[old] and not retained[new] and new not in reserved and
                        claims["revocation_sha256"] == retained[old] and claims["previous_key"] == old and
                        claims["replacement_key"] == new and claims["context"] == report["context_sha256"] and
                        claims["store_id"] == report["store_id"], "unbound replacement approval")


def validate_query(row, report, retained):
    spki, thumb = row["spki_sha256"], row["jwk_thumbprint_sha256"]
    constraints = row["constraints"]
    require(constraints in ("compatible", "incompatible", "unresolved"), "unknown query constraints")
    if row["format"] == "spki-pem":
        require(spki and thumb is None and constraints == "compatible", "invalid SPKI lookup")
    elif row["format"] == "jwk-thumbprint":
        require(spki is None and thumb and constraints == "unresolved", "invalid thumbprint lookup")
    else:
        require((spki is None) == (thumb is None) and (spki or constraints != "compatible"), "invalid JWK lookup")
    identity = "unresolved" if spki is None else "same" if spki == report["runtime_spki_sha256"] else "different"
    role, context = row["selected_role"], row["selected_context_sha256"]
    scope = "unresolved" if role is None or context is None else (
        "same" if role == "runtime" and context == report["context_sha256"] else "outside")
    require(row["identity"] == identity and row["scope"] == scope, "inconsistent lookup identity or scope")
    if identity == "different" or scope == "outside" or constraints == "incompatible":
        application = "not_applied"
    elif "unresolved" in (identity, scope, constraints):
        application = "unresolved"
    else:
        application = "key_revoked" if retained else "none_observed"
    require(row["revocation"] == application and
            row["first_revocation_sha256"] == (retained if application == "key_revoked" else None),
            "inconsistent query revocation reference")


def validate_report(report, code, profile="es256"):
    """Check report consistency, including first revocations and conflicts affecting approval.

    Readers verify original signatures, derive key fingerprints and evaluate the selected history.
    """
    require(profile in PROFILES, "unknown replay profile")
    require(isinstance(report, dict) and type(code) is int and code in (0, 1, 2) and
            type(report.get("verified")) is bool and report["verified"] == (code == 0),
            "reader did not return a comparison result")
    if code:
        error = report.get("error")
        extra = set()
        if code == 1:
            require(error == "invalid_input_or_history", "unknown input failure")
        else:
            require(error in ("algorithm_unsupported", "verification_unavailable"), "unknown incomplete read")
            extra.add("algorithm" if error == "algorithm_unsupported" else "reason")
        fields(report, {"verified", "error"} | extra)
        for key in extra:
            require(isinstance(report[key], str) and report[key], "missing incomplete-read reason")
        if error == "algorithm_unsupported":
            require(report["algorithm"] == profile.upper(), "wrong unavailable algorithm")
        return  # Failure reports must not carry observations or derived facts.
    if profile == "ml-dsa-65":
        return validate_approvals(report)
    fields(report, {"verified", "input_sha256", "context_sha256", "runtime_spki_sha256",
                    "status_authority_spki_sha256", "operation_authorization", "scope", "observations", "queries"})
    require(all(is_digest(report[key]) for key in
                ("input_sha256", "context_sha256", "runtime_spki_sha256", "status_authority_spki_sha256")),
            "invalid selected input digest")
    require(report["runtime_spki_sha256"] != report["status_authority_spki_sha256"], "overlapping receiver roles")
    require(report["operation_authorization"] == "not_evaluated" and report["scope"] == "selected-notices-only",
            "reader claimed a different scope")
    require(isinstance(report["observations"], list) and 1 <= len(report["observations"]) <= 64 and
            isinstance(report["queries"], list) and len(report["queries"]) <= 64, "invalid reader result lists")
    retained, names, previous = None, set(), 0
    for row in report["observations"]:
        signed_row(row, "ES256")
        require(row["id"] not in names and row["at"] >= previous, "inconsistent observation order or id")
        names.add(row["id"])
        previous = row["at"]
        retained = status_reference(row, retained, report["runtime_spki_sha256"], report["context_sha256"])
    names.clear()  # Lookup IDs are independent of observation IDs in this profile.
    for row in report["queries"]:
        fields(row, {"id", "original_sha256", "format", "selected_role", "selected_context_sha256",
                     "spki_sha256", "jwk_thumbprint_sha256", "identity", "scope", "constraints", "revocation",
                     "first_revocation_sha256"})
        require(isinstance(row["id"], str) and row["id"] and row["id"] not in names and
                is_digest(row["original_sha256"]) and
                row["format"] in ("spki-pem", "jwk", "jwk-thumbprint"), "invalid query reference")
        names.add(row["id"])
        require(row["selected_role"] is None or isinstance(row["selected_role"], str) and
                0 < len(row["selected_role"]) <= 128, "invalid selected query role")
        require(all(row[key] is None or is_digest(row[key]) for key in
                    ("selected_context_sha256", "spki_sha256", "jwk_thumbprint_sha256", "first_revocation_sha256")),
                "invalid query digest")
        validate_query(row, report, retained)


def check_selection(path, report, profile):
    """Bind a completed report to the recipient's actual manifest, independently of expectations."""
    raw = safe_read(Path(path), 1024 * 1024)
    require(sha(raw) == report["input_sha256"], "reader used a different manifest")
    manifest = parse(raw)
    require(manifest["selection"]["sha256"] == report["context_sha256"], "wrong selection digest")
    if profile == "ml-dsa-65":
        require(manifest["format"] == "vate-ml-dsa-65-approval-replay-1" and
                manifest["store_id"] == report["store_id"], "wrong approval selection")
        groups = ("notices", "approvals")
    else:
        require(manifest["format"] == "vate-es256-status-replay-1", "wrong status selection")
        groups = ("notices", "queries")
    for group in groups:
        rows = report["observations" if group == "notices" else group]
        require(isinstance(manifest[group], list) and len(rows) == len(manifest[group]), "wrong row count")
        for entry, row in zip(manifest[group], rows, strict=True):
            require(entry["id"] == row["id"] and entry["original"]["sha256"] == row["original_sha256"],
                    "wrong statement or lookup reference")
            if group == "queries":
                require(entry["role"] == row["selected_role"] and entry["format"] == row["format"] and
                        entry["context"] == row["selected_context_sha256"], "wrong lookup selection")
            else:
                require(same_value(entry["at"], row["at"]), "wrong observation time")
                if group == "notices" and profile == "ml-dsa-65":
                    require(entry["target"] == row["target"], "wrong status target")


def read_result(path, reader, profile="es256"):
    # A legacy filesystem codec can also change the bytes sent to Node.
    try:
        valid_path = os.fsencode(path) == str(path).encode("utf-8")
    except UnicodeEncodeError:
        valid_path = False
    if not valid_path:
        return {"exit": 1, "verified": False, "error": "invalid_input_or_history"}
    _, reference_script, node_script = PROFILES[profile]
    if reader == "reference":
        command = [sys.executable, "-E", "-s", "-B", str(HERE / reference_script), "--", str(path)]
    else:
        node = shutil.which("node")
        if node is None:
            return {"exit": 2, "verified": False, "error": "verification_unavailable", "reason": "executable_missing"}
        command = [node, str(HERE / node_script), "--", str(path)]
    try:
        process = subprocess.run(command, capture_output=True, timeout=90)
    except subprocess.TimeoutExpired:
        return {"exit": 2, "verified": False, "error": "verification_unavailable", "reason": "timeout"}
    except OSError:
        return {"exit": 2, "verified": False, "error": "verification_unavailable", "reason": "launch_failed"}
    report = parse(process.stdout)
    validate_report(report, process.returncode, profile)
    if process.returncode == 0:
        check_selection(path, report, profile)
    return {"exit": process.returncode, **report}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--profile", choices=PROFILES, default="es256")
    parser.add_argument("--reader", choices=("reference", "node"), required=True)
    parser.add_argument("--expectations", type=Path, required=True)
    parser.add_argument("--out", type=Path, help="save the reader result to a new file, including its exit code")
    args = parser.parse_args()
    try:
        expected = load(args.expectations)
        case = PROFILES[args.profile][0]
        actual = {case: read_result(args.input, args.reader, args.profile)}
        failed = compare(expected, actual)
        if args.out:
            with args.out.open("xb") as output:
                output.write((json.dumps(actual, sort_keys=True, indent=2) + "\n").encode())
        elif actual[case]["exit"]:
            # Keep the comparison summary stable even when a failure was expected.
            print(json.dumps({"reader": actual[case]}), file=sys.stderr)
    except (ValueError, OSError, TypeError, KeyError, RecursionError, subprocess.SubprocessError) as exc:
        return comparison_failure(exc)
    print(json.dumps({"matched": not failed, "cases": len(expected), "different_cases": failed}))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

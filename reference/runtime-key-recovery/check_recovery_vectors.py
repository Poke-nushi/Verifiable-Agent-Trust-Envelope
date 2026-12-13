"""Read fixed recovery inputs or compare an implementation's results with chosen expectations."""
from __future__ import annotations

import argparse
from decimal import Decimal, InvalidOperation
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
MIGRATION_READER = HERE.parent / "post-admission-revocation-sample/sample/read_evidence.py"


def object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member: " + key)
        result[key] = value
    return result


def finite_number(text):
    # Keep the existing overflow boundary. Never compare the rounded float.
    if not math.isfinite(float(text)):
        raise ValueError("non-finite JSON number")
    try:
        return Decimal(text)
    except InvalidOperation as exc:
        raise ValueError("decimal exponent outside the supported range") from exc


def invalid_constant(text):
    raise ValueError("non-JSON number: " + text)


def parse(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs,
                      parse_float=finite_number, parse_constant=invalid_constant)


def load(path):
    return parse(path.read_bytes())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def object_value(value, label):
    require(isinstance(value, dict), label + " must be an object")
    return value


def is_digest(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def input_path(root, relative):
    require(isinstance(relative, str) and relative, "input path must be a nonempty string")
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        raise ValueError("input outside the fixed set or missing: " + relative)
    return path


def check_manifest(root):
    manifest = object_value(load(root / "manifest.json"), "manifest")
    require(manifest.get("format") == "vate-recovery-comparison-1", "unknown comparison set")
    inventory = object_value(manifest.get("files"), "manifest files")
    require(inventory, "empty fixed input inventory")
    for name, digest in inventory.items():
        require(is_digest(digest), "invalid fixed input digest")
        path = input_path(root, name)
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("fixed input digest mismatch: " + name)
        suffix = Path(name).suffix
        if suffix == ".json":
            parse(raw)
        elif suffix == ".jsonl":
            for line in raw.splitlines():
                parse(line)
    cases = manifest.get("cases")
    require(isinstance(cases, list) and cases, "manifest cases must be a nonempty array")
    names = set()
    for case in cases:
        object_value(case, "case")
        name = case.get("id")
        require(isinstance(name, str) and name and name not in names, "invalid or duplicate case id")
        names.add(name)
        inputs = object_value(case.get("inputs"), "case inputs")
        reader = case.get("reader")
        require(reader in ("journal", "migration"), "unknown reader")
        fields = {"id", "inputs", "reader"}
        if reader == "journal":
            fields.add("operation_key")
        require(case.keys() == fields, "invalid manifest case fields")
        required = {"journal", "selection", "checkpoint", "earlier"} if reader == "journal" else {
            "evidence", "selection", "policy", "anchor"}
        optional = {"migration_export"} if reader == "journal" else set()
        require(required <= inputs.keys() <= required | optional, "invalid case input roles")
        for path in inputs.values():
            require(isinstance(path, str) and path in inventory, "case input is not inventoried")
        if reader == "journal":
            require(isinstance(case.get("operation_key"), str) and case["operation_key"],
                    "journal case needs an operation key")
    require("mapping.json" in inventory, "mapping is not inventoried")
    return manifest


def check_mapping(root, manifest):
    """Check the explanatory map against raw originals, without authenticating them."""
    # Reuse the journal's byte and JWS conventions; no key verifier is called here.
    from recovery import GRANT, encode, parse_jws, sha, unb64

    mapping = object_value(load(root / "mapping.json"), "mapping")
    cases = {case["id"]: case for case in manifest["cases"]}
    require(mapping.keys() <= cases.keys(), "mapping names an unknown case")
    journals, migrations = set(), set()
    for name, row in mapping.items():
        object_value(row, "mapping entry")
        case = cases[name]
        if case["reader"] == "migration":
            migrations.add(name)
            require(row.keys() == {"modified_role", "unchanged_spki_fingerprint", "source",
                                   "source_evidence_sha256", "transformation"}, "invalid migration mapping fields")
            role = row.get("modified_role")
            require(role in ("runtime", "authority"), "invalid mapping key role")
            selection = object_value(load(input_path(root, case["inputs"]["selection"])), "selection")
            require(row.get("unchanged_spki_fingerprint") == selection[role + "_spki_sha256"],
                    "mapping historical fingerprint mismatch")
            # Source paths/digests and the transformation text describe provenance;
            # the original source directory is deliberately not a transfer input.
            require(is_digest(row.get("source_evidence_sha256")) and
                    all(isinstance(row.get(k), str) and row[k] for k in ("source", "transformation")),
                    "invalid mapping provenance")
            continue
        journal = case["inputs"]["journal"]
        require(journal not in journals, "duplicate mapping for journal")
        journals.add(journal)
        fields = {"acceptance_event", "registration_event", "registration_status_event", "retry_events",
                  "first_receipt_sha256", "operation_sha256", "revocation_sha256"}
        require(row.keys() == fields, "invalid journal mapping fields")
        events = [object_value(parse(line), "journal event")
                  for line in input_path(root, journal).read_bytes().splitlines()]
        for index, event in enumerate(events, 1):
            require(type(event.get("index")) is int and event["index"] == index, "invalid mapped event index")
            object_value(event.get("input"), "event input")
            object_value(event.get("result"), "event result")
            if event.get("kind") == "submit":
                object_value(event["input"].get("operation"), "submitted operation")

        def event_at(index, kind, outcome):
            require(type(index) is int and 1 <= index <= len(events), "mapping event out of range")
            event = events[index - 1]
            require(event.get("kind") == kind and event["result"].get("outcome") == outcome,
                    "mapping event kind or outcome mismatch")
            return event

        accepted = event_at(row["acceptance_event"], "submit", "accepted")
        registered = event_at(row["registration_event"], "recover", "replacement_registered")
        status = event_at(row["registration_status_event"], "source_status", "active")
        require(registered["input"].get("status_event") == status["index"] < registered["index"] and
                status["input"].get("key") == registered["result"].get("key"),
                "mapping registration status mismatch")
        operation = object_value(accepted["input"].get("operation"), "accepted operation")
        operation_hash = sha(encode(operation))
        receipt_hash = sha(unb64(accepted["result"]["admission_receipt"]))
        grant_text = registered["input"]["grant"]
        require(isinstance(grant_text, str), "invalid mapped recovery approval")
        grant = parse_jws(grant_text.encode("ascii"), GRANT).payload
        require(operation.get("operation_key") == case["operation_key"] and
                row["operation_sha256"] == operation_hash and
                row["first_receipt_sha256"] == receipt_hash == accepted["result"].get("receipt_sha256") and
                row["revocation_sha256"] == grant["revocation_sha256"] == registered["result"].get("revocation_sha256"),
                "mapping original digest mismatch")
        submissions = [event for event in events if event.get("kind") == "submit" and
                       event["input"].get("operation", {}).get("operation_key") == case["operation_key"]]
        require([e["index"] for e in submissions if e["result"].get("outcome") == "accepted"] ==
                [accepted["index"]], "mapping does not identify the single acceptance")
        retries = [e["index"] for e in submissions if e["result"].get("outcome") == "operation_already_accepted"]
        require(isinstance(row["retry_events"], list) and all(type(i) is int for i in row["retry_events"]) and
                row["retry_events"] == retries, "mapping retry events mismatch")
        # The history may also contain correctly refused attempts to change the
        # operation. Only the accepted submission and its retries share this map.
        require(all(sha(encode(events[i - 1]["input"]["operation"])) == operation_hash for i in retries),
                "mapping retry operation content differs")
    require(journals == {c["inputs"]["journal"] for c in cases.values() if c["reader"] == "journal"} and
            migrations == {c["id"] for c in cases.values() if c["reader"] == "migration"},
            "mapping omits fixed originals")


def read_vectors(root):
    manifest = check_manifest(root)
    check_mapping(root, manifest)
    results = {}
    for case in manifest["cases"]:
        files = {role: input_path(root, name) for role, name in case["inputs"].items()}
        if not all(name in manifest["files"] for name in case["inputs"].values()):
            raise ValueError("case input is not inventoried")
        if case["reader"] == "journal":
            args = [HERE / "read_journal.py", files["journal"], "--selection", files["selection"],
                    "--checkpoint", files["checkpoint"], "--earlier-checkpoint", files["earlier"]]
            if "migration_export" in files:
                args += ["--migration-export", files["migration_export"]]
        elif case["reader"] == "migration":
            args = [MIGRATION_READER, files["evidence"], "--selection", files["selection"],
                    "--policy", files["policy"], "--anchor", files["anchor"]]
        else:
            raise ValueError("unknown reader")
        process = subprocess.run([sys.executable, "-E", "-s", "-B", *map(str, args)],
                                 capture_output=True, timeout=120)
        report = parse(process.stdout)
        if (process.returncode not in (0, 1, 2) or not isinstance(report, dict) or
                type(report.get("verified")) is not bool or report["verified"] != (process.returncode == 0)):
            raise ValueError("reader did not return a comparison result")
        row = {"exit": process.returncode, "verified": report["verified"]}
        if process.returncode:
            # Retain actionable classifications, not platform-specific error text.
            row.update({k: report[k] for k in ("error", "reason", "algorithm") if k in report})
            if "unavailable" in report:
                row["reason"] = report["unavailable"]
        elif case["reader"] == "migration":
            row.update(outcome=report["outcome"], observed_files=report["observed_files"],
                       decision_reasons=report["decision_reasons"])
        else:
            old, replacement = report["generations"]
            op = report["operations"][case["operation_key"]]
            events = [parse(line) for line in files["journal"].read_bytes().splitlines()]
            accepted = [e for e in events if e["kind"] == "submit" and e["result"]["outcome"] == "accepted"
                        and e["input"]["operation"]["operation_key"] == case["operation_key"]]
            row.update(old_key_algorithm=old["algorithm"], old_revocation_sha256=old["revocation_sha256"],
                       replacement_algorithm=replacement["algorithm"],
                       registration_status_evidence=replacement["registration_status_evidence"],
                       operation_generation=op["generation"], operation_outcome=op["outcome"],
                       first_receipt_sha256=op["receipt_sha256"], acceptance_count=len(accepted),
                       effect_records=sum(e["kind"] == "effect" and
                                          e["input"]["operation_key"] == case["operation_key"] for e in events))
            if "cutover_revocation" in report:
                row["cutover_revocation"] = report["cutover_revocation"]
        results[case["id"]] = row
    return results


def same_value(left, right):
    """Compare parsed JSON without coercing booleans, integers or decimals."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(same_value(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(same_value(a, b) for a, b in zip(left, right))
    if isinstance(left, Decimal):
        require(left.is_finite() and right.is_finite(), "non-finite JSON number")
        return left == right and left.is_signed() == right.is_signed()
    if isinstance(left, float):  # Direct Python callers can supply binary floats.
        require(math.isfinite(left) and math.isfinite(right), "non-finite JSON number")
        return left.hex() == right.hex()
    return left == right


def compare(expected, actual):
    """Require exactly the recipient's case/field set and typed JSON values."""
    for label, results in (("expectations", expected), ("results", actual)):
        require(object_value(results, label), f"{label} must contain at least one case")
        for key, row in results.items():
            require(isinstance(key, str) and key, f"{label} must name each case")
            require(isinstance(row, dict) and row, f"{label} must give a nonempty result object for {key}")
    return sorted(key for key in expected.keys() | actual.keys()
                  if key not in expected or key not in actual or not same_value(expected[key], actual[key]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--vectors", type=Path, help="fixed input directory; runs the bundled reader")
    source.add_argument("--results", type=Path, help="results produced by another implementation")
    parser.add_argument("--expectations", type=Path, required=True, help="recipient-selected expected results")
    parser.add_argument("--out", type=Path, help="new file for the observed results")
    args = parser.parse_args()
    try:
        expected = load(args.expectations)
        # With --results retain the exact bytes we compared, including decimal literals.
        supplied = args.results.read_bytes() if args.results else None
        actual = parse(supplied) if supplied is not None else read_vectors(args.vectors)
        failed = compare(expected, actual)
        if args.out:
            if supplied is None:
                supplied = (json.dumps(actual, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
            with args.out.open("xb") as stream:
                stream.write(supplied)
    except (ValueError, KeyError, TypeError, RecursionError, OSError, subprocess.SubprocessError) as exc:
        print(json.dumps({"error": "comparison_input_or_reader_failure", "detail": str(exc)}))
        return 2
    print(json.dumps({"matched": not failed, "cases": len(expected), "different_cases": failed}))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Replay the saved A2A example or check a separate reader's result file."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
MANIFEST_SHA256 = "dffd55d768f3876ff219fd0bae23c78370e4c10cfa57ab94dcf2cda87bc1e428"
EXAMPLE = ("S1", "S2", "S3")
ISSUANCE = ("card", "send", "issued", "issued_http")
RETRIEVAL = ("completed", "completed_http")
LOCAL = ("settings", "request", "original", "effective", "admission", "choice")


def read(path):
    if not path.is_file():
        raise ValueError(f"expected an ordinary file at {path.name}")
    with path.open("rb") as source:
        raw = source.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError(f"{path.name} exceeds 2 MiB")
    return raw


def fixed_files(root=HERE):
    manifest = read(root / "SHA256SUMS")
    if hashlib.sha256(manifest).hexdigest() != MANIFEST_SHA256:
        raise ValueError("unexpected manifest for the saved admission example")
    files = {}
    for line in manifest.decode("ascii").splitlines():
        digest, name = line.split("  ", 1)
        path = root / name
        if path.resolve() != path or not path.is_file():
            raise ValueError(f"expected an ordinary file at {name}")
        raw = read(path)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f"changed input: {name}")
        files[name] = raw
    return files


def unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key in results")
        obj[key] = value
    return obj


def compare(raw, expected):
    actual = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if (not isinstance(actual, dict) or actual.keys() != expected.keys()
            or actual["vector_set"] != expected["vector_set"]):
        raise ValueError("expected vector_set and cases for " + expected["vector_set"])
    rows = actual["cases"]
    if not isinstance(rows, dict) or rows.keys() != expected["cases"].keys():
        raise ValueError("case IDs must match the selected input set exactly")
    for key, row in expected["cases"].items():
        # A JSON boolean must never compare equal to 0 or 1.
        if json.dumps(rows[key], sort_keys=True, allow_nan=False) != json.dumps(row, sort_keys=True):
            raise ValueError(f"{key}: result differs from expected.json")


def inputs(files, table, key):
    entry = table["cases"][key]
    start = {**table["common"], **table["starts"][entry["start"]]}
    delivery = table["deliveries"][entry["delivery"]]

    def load(paths):
        return {name: files["fixtures/" + path] if path is not None else None for name, path in paths.items()}

    return load(start), load(delivery)


def recording(directory, *, fixed=None):
    # Only these local names are recognized. No path ever comes from the peer.
    root = directory.resolve(strict=True)

    def get(name):
        path = root / (name.replace("_", "-") + ".json")
        if path.is_symlink():
            raise ValueError(f"unexpected link at {path.name}")
        if name == "post":
            try:
                path.stat()
            except FileNotFoundError:
                return None
        return read(path)

    start = {name: get(name) for name in ISSUANCE}
    later = {name: get(name) for name in RETRIEVAL}
    if fixed is None:
        start.update({name: get(name) for name in LOCAL})
        later["post"] = get("post")
    else:
        # A submitted exchange cannot replace the receiver's choice or any original.
        start.update({name: fixed[0][name] for name in LOCAL})
        later["post"] = fixed[1]["post"]
    return start, later


def run(args, files):
    expected = json.loads(files["expected.json"])
    table = json.loads(files["vectors.json"])
    if table["vector_set"] != expected["vector_set"] or table["cases"].keys() != expected["cases"].keys():
        raise ValueError("input and expected case sets differ")
    if args.compare:
        compare(read(args.compare), expected)
        print(f"{len(expected['cases'])} submitted results matched", file=sys.stderr)
        return
    if args.detail and args.detail not in table["cases"]:
        raise ValueError("unknown input ID")
    sys.path.insert(0, str(HERE))
    import receive

    assessor = receive.RecipientAssessor(expected_api_contract=receive.API)
    if args.recording or args.check_exchange:
        fixed = inputs(files, table, "S1") if args.check_exchange else None
        records = recording(args.recording or args.check_exchange, fixed=fixed)
        try:
            result, details = receive.assess(*records, assessor)
        except receive.AssessmentError as exc:
            raise ValueError(f"{exc.code}: {exc}") from exc
        if args.check_exchange and result != expected["cases"]["S1"]:
            raise ValueError("exchange differs from S1: " + str(result["first_stop"] or result["reported_amount"]))
        print(json.dumps({"result": result, "details": details}, indent=2))
        return
    selected = [args.detail] if args.detail else EXAMPLE if args.example else table["cases"]
    results = {"vector_set": table["vector_set"], "cases": {}}
    for key in selected:
        try:
            result, details = receive.assess(*inputs(files, table, key), assessor)
        except receive.AssessmentError as exc:
            raise ValueError(f"{key}: {exc.code}: {exc}") from exc
        results["cases"][key] = result
    expected["cases"] = {key: expected["cases"][key] for key in selected}
    output = json.dumps(results, indent=2)
    compare(output.encode(), expected)
    if args.detail:
        output = json.dumps({"id": args.detail, "result": result, "details": details}, indent=2)
    print(output)
    print(f"{len(selected)} saved admission results matched", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--example", action="store_true", help="show the three selection cases S1–S3")
    mode.add_argument("--detail", metavar="ID", help="include the checks and native evidence for one input")
    mode.add_argument("--recording", type=Path, metavar="DIR", help="read a separate local capture")
    mode.add_argument("--check-exchange", type=Path, metavar="DIR",
                      help="test a Card and two exchanges against the fixed S1 receiver and originals")
    mode.add_argument("--compare", type=Path, metavar="RESULTS.json",
                      help="compare saved results for every input using only the Python standard library")
    args = parser.parse_args()
    try:
        run(args, fixed_files())
    except (ImportError, OSError, ValueError, RecursionError) as exc:
        print(f"check failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

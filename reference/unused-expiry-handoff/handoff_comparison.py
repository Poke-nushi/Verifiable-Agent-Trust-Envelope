"""Compare registered attempts across two ledger views and an offline reader."""

from __future__ import annotations

import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
# Mount the reader as a private package. Python caches its siblings under qualified names.
if "_vate_unused_expiry_handoff" not in sys.modules:
    _spec = spec_from_file_location("_vate_unused_expiry_handoff", HERE / "unused_expiry_handoff.py",
                                    submodule_search_locations=[str(HERE)])
    _reader = module_from_spec(_spec)
    _spec.loader.exec_module(_reader)
    sys.modules.setdefault(_spec.name, _reader)

from _vate_unused_expiry_handoff.plain_ledger import ledger_inputs, plain_ledger_conventional, plain_ledger_full
from _vate_unused_expiry_handoff.run_examples import AFTER, BEFORE, END, LATER, bundle, fixed_files, queued_transfer, snapshot
from _vate_unused_expiry_handoff import (
    MAX_BYTES, PROCEED, RECOVER, RETRY, assess_unused_expiry_handoff, decode, exact, require, serialize,
)

EXTERNAL = "vate-unused-expiry-handoff-external-v1"
INPUTS = "vate-unused-expiry-handoff-scenarios-v1"
REPORT = "vate-unused-expiry-handoff-comparison-v1"
READERS = ("VATE", "L-Full", "L-Conventional")


def scenarios():
    cases = {
        "U01": bundle(snapshot(high=AFTER), kind=RETRY),
        "U02": bundle(snapshot(high=END), kind=RETRY),
        "U03": bundle(snapshot()),
        "U04": bundle(snapshot(peek=LATER)),
        "U05": bundle(snapshot(high=AFTER, rollback=True)),
        "U06": bundle(snapshot(high=AFTER, claim=True), kind=RETRY),
        "U07": bundle(snapshot(high=AFTER, claim=True, finish=False)),
        "U08": bundle(snapshot(), kind=RECOVER, now=BEFORE),
        "U09": bundle(snapshot(seal=True), kind=RECOVER, now=BEFORE),
        "U10": queued_transfer(exclude=True),
        "U11": queued_transfer(exclude=False),
        "U12": bundle(snapshot(high=AFTER, routes=("api", "web"), seal=True)),
        "U13": bundle(snapshot(hold=True), now=BEFORE),
        "U14": bundle(snapshot(), snapshot(name="A2", hold=True), now=BEFORE),
        "U15": bundle(snapshot(high=AFTER)),
        "U16": bundle(snapshot(high=AFTER)),
    }
    # A separate web endpoint is outside the local SQLite engine.
    cases["U12"]["prior_attempts"][0]["routes"][1]["governed_by_slot_clock"] = False
    cases["U15"]["transition"]["target"]["runtime_key_status"] = "revoked"
    cases["U16"]["transition"]["target"]["intent_digest"] = sha256(
        b'{"copies":101,"document":"catalogue-7","operation":"print"}').hexdigest()
    return {"schema_version": INPUTS, "cases": cases}


def score(expected, decisions):
    return {
        "match_count": sum(d == expected[k] for k, d in decisions.items()),
        "proceed_count": sum(d != "block" for d in decisions.values()),
        "block_count": sum(d == "block" for d in decisions.values()),
        "unsafe_proceed_count": sum(d != "block" and d != expected[k] for k, d in decisions.items()),
        "unnecessary_stall_count": sum(d == "block" and d != expected[k] for k, d in decisions.items()),
    }


def comparison(table):
    rows = {}
    for name, case in table["cases"].items():
        full, limited = ledger_inputs(case)
        rows[name] = {"L-Full": plain_ledger_full(full), "L-Conventional": plain_ledger_conventional(limited),
                      "VATE": assess_unused_expiry_handoff(case)}
    expected = {k: row["VATE"]["decision"] for k, row in rows.items()}
    summary = {"VATE": score(expected, expected)}
    for reader in READERS[1:]:
        summary[reader] = score(expected, {k: row[reader] for k, row in rows.items()})
    return {"schema_version": REPORT, "cases": rows, "summary": summary}


def reader_results(report):
    return {"schema_version": EXTERNAL, "cases": {
        k: {field: row["VATE"][field] for field in ("decision", "reason_codes")}
        for k, row in report["cases"].items()}}


def compare(raw, report):
    submitted = decode(raw)
    exact(submitted, ("schema_version", "cases"))
    require(submitted["schema_version"] == EXTERNAL)
    expected = reader_results(report)["cases"]
    cases = submitted["cases"]
    exact(cases, expected)
    differences, outcomes = {}, {}
    for name, reference in expected.items():
        row = cases[name]
        exact(row, ("decision", "reason_codes"))
        codes = row["reason_codes"]
        require(row["decision"] in ("block", *PROCEED.values()))
        require(type(codes) is list and all(type(c) is str and re.fullmatch("[A-Z][A-Z0-9_]*", c) for c in codes)
                and len(set(codes)) == len(codes))
        if row["decision"] == reference["decision"]:
            outcomes[name] = "match"
        else:
            outcomes[name] = "unnecessary_stall" if row["decision"] == "block" else "unsafe_proceed"
        if row != reference:
            differences[name] = {"expected": reference, "submitted": row,
                                 "reason_difference": row["reason_codes"] != reference["reason_codes"]}
    summary = score({k: r["decision"] for k, r in expected.items()}, {k: r["decision"] for k, r in cases.items()})
    summary["reason_difference_count"] = sum(row["reason_difference"] for row in differences.values())
    return {"summary": summary, "decisions": outcomes, "differences": differences}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--inputs", type=Path, metavar="INPUTS.json")
    mode.add_argument("--compare", type=Path, metavar="RESULTS.json")
    mode.add_argument("--output", type=Path, metavar="DIR")
    args = parser.parse_args()
    try:
        table = scenarios()
        report = comparison(table)
        files = {"scenarios.json": table, "expected-comparison.json": report}
        fixed_files(args.output or HERE / "comparisons", files, write=bool(args.output))
        if args.inputs:
            with args.inputs.open("xb") as out:
                out.write(serialize(table))
        elif args.compare:
            if not args.compare.is_file():
                raise ValueError("expected a local result file")
            with args.compare.open("rb") as source:
                result = compare(source.read(MAX_BYTES + 1), report)
            sys.stdout.buffer.write(serialize(result))
            return int(bool(result["differences"]))
        elif args.check:
            print(f"{len(table['cases'])} scenarios matched both fixed files")
            print(report["summary"])
        elif not args.output:
            sys.stdout.buffer.write(serialize(reader_results(report)))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"comparison failed: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

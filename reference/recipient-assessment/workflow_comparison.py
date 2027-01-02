"""Compare selected dispositions, primary reasons or complete workflow reports."""
import argparse
import json
from hashlib import sha256
from importlib import import_module
from pathlib import Path
import sys
from types import ModuleType

HERE = Path(__file__).resolve().parent
_PACKAGE = "_vate_workflow_" + sha256(str(HERE).encode()).hexdigest()[:16]
if _PACKAGE not in sys.modules:
    sys.modules[_PACKAGE] = ModuleType(_PACKAGE)
    sys.modules[_PACKAGE].__path__ = [str(HERE)]

ledgers = import_module(".workflow_plain_ledger", _PACKAGE)
fixtures = import_module(".run_workflow_examples", _PACKAGE)
reader = fixtures.reader
scenarios = fixtures.scenarios
REPORT = "vate-recipient-workflow-comparison-v2"
EXTERNAL = "vate-recipient-workflow-external-v2"
READERS = ("VATE", "L-Full", "L-Conventional")
LEVELS = {"disposition": ("review_disposition",), "reasons": ("review_disposition", "requirement_reasons"),
          "full": ("review_disposition", "requirement_reasons", "report_sha256")}


def score(expected, actual):
    satisfied = reader.SATISFIED
    return dict(match_count=sum(actual[k] == v for k, v in expected.items()),
                false_satisfaction_count=sum(actual[k] == satisfied and v != satisfied for k, v in expected.items()),
                unnecessary_hold_count=sum(actual[k] != satisfied and v == satisfied for k, v in expected.items()))


def comparison(table):
    rows = {}
    for name, case in table["cases"].items():
        full, limited = ledgers.ledger_inputs(case)
        rows[name] = {"L-Full": ledgers.plain_ledger_full(full), "L-Conventional": ledgers.plain_ledger_conventional(limited),
                      "VATE": reader.assess_workflow(case)}
    expected = {k: row["VATE"]["review_disposition"] for k, row in rows.items()}
    summary = {"VATE": score(expected, expected)}
    for label in READERS[1:]:
        summary[label] = score(expected, {k: row[label] for k, row in rows.items()})
    return dict(schema_version=REPORT, cases=rows, summary=summary)


def reader_results(report):
    cases = {}
    for key, row in report["cases"].items():
        result = row["VATE"]
        cases[key] = dict(review_disposition=result["review_disposition"], report_sha256=reader.report_sha256(result),
                          requirement_reasons={r["requirement_id"]: r["primary_reason"] for r in result["requirements"]})
    return dict(schema_version=EXTERNAL, cases=cases)


def compare(raw, report, level="full"):
    schema = json.loads((HERE / "schemas/workflow-external-results.schema.json").read_bytes())
    allowed_reasons = set(schema["$defs"]["primaryReason"]["enum"])
    submitted = reader.decode(raw)
    reader.exact(submitted, "schema_version cases")
    reader.require(submitted["schema_version"] == EXTERNAL and level in LEVELS)
    expected = reader_results(report)["cases"]
    cases = submitted["cases"]
    reader.require(type(cases) is dict and cases.keys() == expected.keys())
    differences = {}
    fields = LEVELS[level]
    for name, reference in expected.items():
        row = cases[name]
        reader.exact(row, " ".join(fields), "requirement_reasons report_sha256")
        reader.require(row["review_disposition"] in reader.DISPOSITIONS)
        if "report_sha256" in row:
            reader.digest(row["report_sha256"])
        if "requirement_reasons" in row:
            reasons = row["requirement_reasons"]
            reader.require(type(reasons) is dict and 1 <= len(reasons) <= 64)
            for key, value in reasons.items():
                reader.identifier(key)
                reader.require(type(value) is str and value in allowed_reasons)
        diff = {key: dict(expected=reference[key], submitted=row[key]) for key in fields if reference[key] != row[key]}
        if diff:
            differences[name] = diff
    return dict(level=level, match_count=len(expected) - len(differences), differences=differences)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--inputs", type=Path)
    mode.add_argument("--compare", type=Path)
    parser.add_argument("--level", choices=LEVELS, default="full")
    args = parser.parse_args()
    try:
        table = scenarios()
        if args.inputs:
            with args.inputs.open("xb") as out:
                out.write(fixtures.serialize(table))
            return 0
        report = comparison(table)
        fixtures.fixed_files(HERE / "comparisons", {"workflow-scenarios.json": table,
                             "expected-workflow-comparison.json": report}, False)
        if args.compare:
            reader.require(args.compare.is_file())
            with args.compare.open("rb") as source:
                result = compare(source.read(reader.MAX_BYTES + 1), report, args.level)
            sys.stdout.buffer.write(fixtures.serialize(result))
            return int(bool(result["differences"]))
        if args.check:
            print("16 scenarios matched both fixed files")
            print(report["summary"])
        else:
            sys.stdout.buffer.write(fixtures.serialize(reader_results(report)))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"comparison failed: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

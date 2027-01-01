"""Compare complete receiver reports and two plain-ledger dispositions."""

import argparse
from hashlib import sha256
from importlib import import_module
from pathlib import Path
import sys
from types import ModuleType

HERE = Path(__file__).resolve().parent
# Resolve siblings from this directory even with isolated imports and safe paths.
_PACKAGE = "_vate_receiver_authority_selection_" + sha256(str(HERE).encode()).hexdigest()[:16]
if _PACKAGE not in sys.modules:
    sys.modules[_PACKAGE] = ModuleType(_PACKAGE)
    sys.modules[_PACKAGE].__path__ = [str(HERE)]

ledgers = import_module(".plain_ledger", _PACKAGE)
reader = import_module(".receiver_selection", _PACKAGE)
fixtures = import_module(".run_examples", _PACKAGE)

INPUTS = "vate-receiver-authority-selection-scenarios-v1"
REPORT = "vate-receiver-authority-selection-comparison-v1"
EXTERNAL = "vate-receiver-authority-selection-external-v1"
READERS = ("VATE", "L-Full", "L-Conventional")


def scenarios():
    cases = {f"R{i:02}": fixtures.bundle() for i in range(1, 17)}
    whitespace = cases["R02"]
    event = whitespace["deliveries"][0]
    text = "  " + whitespace["objects"].pop(event["payload_sha256"]) + "\n"
    event["payload_sha256"] = reader.sha(text.encode())
    whitespace["objects"][event["payload_sha256"]] = text
    fixtures.omit(cases["R03"], 2)
    fixtures.omit(cases["R04"], 2)["current_revision"]["inventory_state"] = "partial"
    cases["R05"] = fixtures.omit(fixtures.bundle(cutoff=11), 1)
    cases["R06"] = fixtures.wrong_role()
    del cases["R07"]["current_revision"]["authority_policy"]["grants"][2]
    fixtures.replace_receipt(cases["R08"], 1, 4)
    cases["R08"]["deliveries"][1]["sender_hint"] = dict(
        claimed_issuer_id="warehouse", claimed_spki_der_base64=fixtures.KEYS[4]["spki_der_base64"],
        candidate_requirement_id="B-admission")
    fixtures.replace_receipt(cases["R09"], 1, 2, effective_request_hash=reader.sha(b"other"))
    repeat = dict(cases["R10"]["deliveries"][1], entry_id="A-again", event_id="additional-post")
    fixtures.append_delivery(cases["R10"], repeat)
    cases["R11"] = fixtures.late_arrival()
    waiver = fixtures.revise(fixtures.omit(cases["R12"], 1))["requirements"][-1]
    waiver.update(obligation="waived_by_receiver", waiver_digest=reader.sha(b"waiver for order B"))
    cases["R13"] = fixtures.rotation()
    cases["R14"] = fixtures.upgrade()
    fixtures.revise(cases["R15"])
    cases["R15"]["prior_saved_reports"][0]["selection_snapshot"]["evaluator_profile"] = reader.V2
    del fixtures.revise(fixtures.omit(cases["R16"], 2))["requirements"][2:]
    return dict(schema_version=INPUTS, cases=cases)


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
                      "VATE": reader.assess_receiver_authority_selection(case)}
    expected = {k: row["VATE"]["review_disposition"] for k, row in rows.items()}
    summary = {"VATE": score(expected, expected)}
    for label in READERS[1:]:
        summary[label] = score(expected, {k: row[label] for k, row in rows.items()})
    return dict(schema_version=REPORT, cases=rows, summary=summary)


def reader_results(report):
    return dict(schema_version=EXTERNAL, cases={
        k: dict(review_disposition=row["VATE"]["review_disposition"], report_sha256=reader.report_sha256(row["VATE"]))
        for k, row in report["cases"].items()})


def compare(raw, report):
    submitted = reader.decode(raw)
    reader.exact(submitted, "schema_version cases")
    reader.require(submitted["schema_version"] == EXTERNAL)
    expected = reader_results(report)["cases"]
    cases = submitted["cases"]
    reader.require(type(cases) is dict and cases.keys() == expected.keys())
    differences = {}
    for name, reference in expected.items():
        row = cases[name]
        reader.exact(row, "review_disposition report_sha256")
        reader.require(row["review_disposition"] in reader.DISPOSITIONS)
        reader.digest(row["report_sha256"])
        if row != reference:
            differences[name] = dict(expected=reference, submitted=row)
    return dict(match_count=len(expected) - len(differences), differences=differences)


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
        fixtures.fixed_files(args.output or HERE / "comparisons", files, bool(args.output))
        if args.inputs:
            with args.inputs.open("xb") as out:
                out.write(fixtures.serialize(table))
        elif args.compare:
            reader.require(args.compare.is_file())
            with args.compare.open("rb") as source:
                result = compare(source.read(reader.MAX_BYTES + 1), report)
            sys.stdout.buffer.write(fixtures.serialize(result))
            return int(bool(result["differences"]))
        elif args.check:
            print("16 scenarios matched both fixed files")
            print(report["summary"])
        elif not args.output:
            sys.stdout.buffer.write(fixtures.serialize(reader_results(report)))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"comparison failed: {exc}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

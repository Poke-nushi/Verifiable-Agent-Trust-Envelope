"""Exercise the ADC CLI on pinned monthly and weekly cases and inspect its saved evidence."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

from agentic_datacenter.core.profile import load_profile
from agentic_datacenter.governance.contracts import ContractLibrary
from agentic_datacenter.scenarios import verification

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from adc_native import expand
from check_record_examples import check_record_examples
from verify import adapter_identity

PACK = "verification-v1"
PACK_SHA256 = "dec7f0806c2176306c75ae500f9b9a2798c78998f7700033fcfdd276422d5214"
SEASON = "8ec10127225382bca408767094c5147146b61364"
FORMER_ADC = "6fe3a7bd11d452532ab5391ec8c2a3bee9e91cea"
WEEK_ADC = "8a22920cf442937a2eb9547395abb13d4c067e23"
WEEK = "2026-W49"
# drand round 34397812. Supplying it to the pinned CLI makes this PR check offline.
RANDOMNESS = "84769b17934ca601c77412c8ecbbbd974051d8425d5befb4954d3cf2a640ef33"
WEEK_SHA256 = "b1948f55f576ccc1165115910da02993a44ea8169b792b546f3338f49aa7f74f"


def check_source(case, source):
    raw = case.files[source["file"]].encode()
    if "line" in source:
        lines = raw.splitlines(keepends=True)
        line = source["line"]
        if type(line) is not int or not 1 <= line <= len(lines):
            raise ValueError(f"{case.id}: source line is outside {source['file']}")
        raw = lines[line - 1]
    if sha256(raw).hexdigest() != source["sha256"]:
        raise ValueError(f"{case.id}: source digest differs for {source}")
    return raw


def check_receipt(case, operation):
    """Recover the unsigned inputs and compare their exact bytes with the API's report."""
    report = operation["receipt_assessment"]
    if (report["api_contract"] != "vate-recipient-assessment-api-v1" or report["invocation"]["status"] != "returned"
            or report["requested_checks"]["requested"] != ["receipt_linkage"] or not report["native_result"]["not_checked"]):
        raise ValueError(f"{case.id}: incomplete receipt assessment for {operation['decision_ref']}")
    for name, api_name in (("admission", "admission"), ("post_execution", "post")):
        receipt = operation["derived_receipts"][name]
        raw = None if receipt is None else json.dumps(receipt, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        expected = {"supplied": raw is not None, "byte_length": len(raw) if raw is not None else None,
                    "raw_sha256": sha256(raw).hexdigest() if raw is not None else None}
        if report["inputs"][api_name] != expected:
            raise ValueError(f"{case.id}: recovered {name} differs from the API input for {operation['decision_ref']}")
    return report["native_result"]["record_linkage"]


def check_case(row, case, retained, adapter_version):
    native = expand(retained)  # Fails on a truncated, corrupt or sidecar-only report.
    manifest = case.files["manifest.json"].encode()
    if native["manifest_sha256"] != sha256(manifest).hexdigest() or native["verifier_version"] != adapter_version:
        raise ValueError(f"{case.id}: submitted manifest or verifier identity differs")
    outcome = {"consistent": "matched", "inconsistent": "contradictory", "cannot_tell": "not_assessed"}[case.expected]
    if case.change == "file_changed":
        outcome = "bundle_integrity"
    if row["native_outcome"] != outcome or row["mapping"] or not row["not_checked"]:
        raise ValueError(f"{case.id}: expected explicit bundle outcome {outcome} and its unchecked scope")
    if outcome == "bundle_integrity":
        evidence = native["evidence"]
        name = evidence["file"]
        observed = sha256(case.files[name].encode()).hexdigest()
        declared = json.loads(manifest)["files"][name]
        if (declared == observed or evidence["declared_sha256"] != declared or evidence["observed_sha256"] != observed):
            raise ValueError(f"{case.id}: integrity finding does not identify the changed bytes")
        return 0

    if native["processing_errors"]:
        raise ValueError(f"{case.id}: expected no processing errors on this known input")
    if outcome == "contradictory":
        locations = [s for f in native["record_conflicts"] for s in f["sources"] if "line" in s and "sha256" in s]
        if not locations:
            raise ValueError(f"{case.id}: contradiction has no source row")
        for source in locations:
            check_source(case, source)
    if outcome == "not_assessed" and not native["missing_or_unsupported"]:
        raise ValueError(f"{case.id}: missing evidence was not identified")

    decisions = {d["decision_ref"]: d for d in map(json.loads, case.files["decisions.jsonl"].splitlines())
                 if d.get("verdict") is not None}
    answered = {}
    for op in native["operations"]:
        sources = [op["decision"]] + ([op["outcome"]] if op.get("outcome") else [])
        for source in sources:
            if json.loads(check_source(case, source))["decision_ref"] != op["decision_ref"]:
                raise ValueError(f"{case.id}: cited row refers to a different operation")
        for source in op["change_log"]:
            check_source(case, source)
        if op["receipt_assessment"] is not None:
            answered[op["decision_ref"]] = check_receipt(case, op)
    if len(answered) != native["receipt_api_calls_returned"]:
        raise ValueError(f"{case.id}: receipt count differs from the retained API reports")
    if outcome == "matched" or case.change == "write_value_changed":
        refs = [op["decision_ref"] for op in native["operations"]]
        # One W49 operation was admitted but its command was rejected. The two receipts still match.
        admitted = {ref for ref, d in decisions.items() if d["verdict"] == "ALLOW"}
        if sorted(refs) != sorted(decisions) or set(answered) != admitted or set(answered.values()) != {"matched"}:
            raise ValueError(f"{case.id}: expected a matched receipt assessment for every admitted operation")
    return len(answered) if outcome == "matched" else 0


def check_card(out, cases, pack, revision, adapter_version, command, frozen_version=None):
    card = json.loads((out / verification.CARD_NAME).read_bytes())
    expected = {c.id: c.expected for c in cases}
    hashes = {c.id: verification.case_hash(c) for c in cases}
    if frozen_version and (expected != frozen_version["expected"] or hashes != frozen_version["case_hashes"]):
        raise ValueError("the submitted cases differ from the expected verdicts or case hashes in ADC's frozen version")
    problems = verification.recheck(card, expected, hashes)
    if problems:
        raise ValueError("\n".join(problems))
    if (card["adc_commit"] != revision or card["pack"] != pack or card["status"] != "PASS"
            or card["counts"]["correct"] != len(cases) or card["verifier_identity"]["version"] != adapter_version
            or card["verifier_identity"]["command"] != command):
        raise ValueError("card is not a full match for the pinned ADC cases and VATE command")
    by_id = {c.id: c for c in cases}
    positives = 0
    for row in card["cases"]:
        native = out / "native" / (row["id"] + ".json")
        if row["native"] != native.relative_to(out).as_posix():
            raise ValueError(f"{row['id']}: native answer is not at its published path")
        positives += check_case(row, by_id[row["id"]], json.loads(native.read_bytes()), adapter_version)
    return positives


def check_fetched_monthly(adc, monthly, command):
    """Run the pinned receiving project's actual ZIP reader and offline publication checks."""
    sys.path.insert(0, str(adc / "tools"))
    import check_results
    import fetch_results

    original = {p.relative_to(monthly).as_posix(): p for p in monthly.rglob("*") if p.is_file()}
    data = BytesIO()
    with ZipFile(data, "w", compression=ZIP_DEFLATED) as archive:
        for name, path in original.items():
            archive.write(path, "verify/" + name)
    with TemporaryDirectory() as directory:
        fetched = Path(directory)
        missing = fetch_results.unpack(data.getvalue(), fetched, verifier=True)
        result = {"card": str(fetched / verification.CARD_NAME), "agentic_datacenter": PACK}
        problems = missing or check_results.offline("vate", result, adc)
        if problems:
            raise ValueError("ADC rejected the retrieved result: " + ", ".join(problems))
        card = json.loads((fetched / verification.CARD_NAME).read_bytes())
        if any(row["native"] not in original for row in card["cases"]):
            raise ValueError("a case on the monthly card has no retained native answer")
        for name, path in original.items():
            if (fetched / name).read_bytes() != path.read_bytes():
                raise ValueError(f"ADC did not retrieve {name} intact")
        # Case 012 changed a logged value. Its five admission/result pairs remain intact.
        sample = fetched / "native/case-012.json"
        restored = json.loads(subprocess.check_output([*shlex.split(command), "--expand-native", str(sample)]))
        if (restored != expand(json.loads(sample.read_bytes())) or not restored["record_conflicts"]
                or restored["receipt_api_calls_returned"] != 5):
            raise ValueError("the fetched case 012 cannot reproduce the conflict and all five receipt assessments")
    print(f"ADC retrieved and rechecked all {len(original)} monthly files, including each native report.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adc-root", type=Path, default=Path.cwd(), help="the pinned runner checkout (default: cwd)")
    parser.add_argument("--vate-python", type=Path, help="VATE interpreter, if ADC_VERIFIER is not set")
    parser.add_argument("--out", type=Path, required=True, help="new directory for ADC's card and native reports")
    parser.add_argument("--week", choices=[WEEK], help="exercise the known weekly regression pack")
    parser.add_argument("--recorded-monthly", type=Path, help="use the W49 result reader on this monthly result directory")
    args = parser.parse_args()
    adc, out = args.adc_root.resolve(), args.out.absolute()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=adc, text=True).strip()
    if not Path(verification.__file__).resolve().is_relative_to(adc):
        parser.error("run this check with the installed environment for the selected ADC checkout")
    revisions = (WEEK_ADC,) if args.week else (SEASON, FORMER_ADC)
    if revision not in revisions:
        parser.error(f"unsupported ADC revision {revision} for the selected pack")
    if args.recorded_monthly and not args.week:
        parser.error("--recorded-monthly requires the W49 result reader")
    command = os.environ.get("ADC_VERIFIER")
    if not command and args.vate_python:
        command = shlex.join([str(args.vate_python.absolute()), "-IB", str(HERE / "verify.py")])
    if not command:
        parser.error("set ADC_VERIFIER to the VATE command or provide --vate-python")
    cli = str(adc / ".venv/bin/agentic-datacenter")
    out.mkdir(parents=True, exist_ok=False)
    frozen_version = None
    if args.week:
        index, cases = verification.week_pack(WEEK, RANDOMNESS, load_profile(adc / "profiles/generic_dc.yaml"),
                                              ContractLibrary.load(adc / "contracts"))
        pack = {"name": "week-" + WEEK, "week": WEEK, "round": 34397812, "randomness": RANDOMNESS, "hash": WEEK_SHA256}
        selection = ["--week", WEEK, "--randomness", RANDOMNESS]
        total, matched = 42, 87
    else:
        index, cases = verification.frozen_pack(PACK, adc)
        frozen_version = json.loads((adc / "docs/bench/versions" / (PACK + ".json")).read_bytes())
        pack = {"name": PACK, "hash": PACK_SHA256}
        selection = ["--pack", PACK]
        total, matched = 21, 15
    if index["hash"] != pack["hash"] or len(cases) != total:
        parser.error("the generated cases differ from the pinned regression pack")
    adapter_version = adapter_identity()
    subprocess.run([cli, "verify", "run", *selection, "--verifier", command, "--name", "VATE",
                    "--out", str(out)], cwd=adc, check=True)
    positives = check_card(out, cases, pack, revision, adapter_version, command, frozen_version)
    if positives != matched:
        raise ValueError(f"expected {matched} matched assessments in the positive controls, recovered {positives}")
    print(f"Verified all {total} case verdicts and native evidence, including {positives} positive receipt pairs.")
    check_record_examples(adc, command, current_writer=bool(args.week))
    if not args.week:
        subprocess.run([cli, "bench", "record", str(out)], cwd=adc, check=True)
    if args.recorded_monthly:
        check_fetched_monthly(adc, args.recorded_monthly.resolve(), command)


if __name__ == "__main__":
    main()

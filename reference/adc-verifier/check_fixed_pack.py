"""Run ADC's published verifier CLI on its frozen pack and recheck the saved card."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shlex
import subprocess
import sys

from agentic_datacenter.scenarios import verification

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from adc_native import expand
from adc_projection import ADC_REFERENCE_COMMIT
from check_record_examples import check_record_examples

PACK = "verification-v1"
PACK_SHA256 = "dec7f0806c2176306c75ae500f9b9a2798c78998f7700033fcfdd276422d5214"


def check_card(out, version, case_dir):
    card = json.loads((out / verification.CARD_NAME).read_bytes())
    problems = verification.recheck(card, version["expected"], version["case_hashes"])
    if problems:
        raise ValueError("\n".join(problems))
    if (card["adc_commit"] != ADC_REFERENCE_COMMIT or card["pack"] != {"name": PACK, "hash": PACK_SHA256}
            or card["status"] != "PASS" or card["counts"]["correct"] != 21 or len(card["cases"]) != 21):
        raise ValueError("expected a passing card for all 21 cases in the pinned ADC pack")

    # Each positive control in this particular pack contains executed operations.
    # A source-only verdict would earn the same score but would skip the VATE API.
    for row in card["cases"]:
        submitted = case_dir / row["id"]
        native = expand(json.loads((out / "native" / (row["id"] + ".json")).read_bytes()))
        digest = sha256((submitted / "manifest.json").read_bytes()).hexdigest()
        if native.get("manifest_sha256") != digest or native.get("verifier_version") != card["verifier_identity"]["version"]:
            raise ValueError(f"{row['id']}: submitted manifest or adapter identity differs")
        if row["expected"] == "consistent":
            decisions = [json.loads(line) for line in (submitted / "decisions.jsonl").read_bytes().splitlines() if line]
            expected_refs = sorted(d["decision_ref"] for d in decisions if d.get("verdict") is not None)
            operations = native["operations"]
            if sorted(op["decision_ref"] for op in operations) != expected_refs:
                raise ValueError(f"{row['id']}: assessed operations differ from the submitted decisions")
            reports = [op.get("receipt_assessment") for op in operations]
            if not reports or not all(report and report["invocation"]["status"] == "returned"
                                      and report["native_result"]["record_linkage"] == "matched" for report in reports):
                raise ValueError(f"{row['id']}: expected a matched VATE receipt assessment for every operation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adc-root", type=Path, required=True)
    parser.add_argument("--vate-python", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new directory for ADC's card and native reports")
    args = parser.parse_args()
    adc, out = args.adc_root.resolve(), args.out.absolute()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=adc, text=True).strip()
    if revision != ADC_REFERENCE_COMMIT:
        parser.error(f"expected ADC commit {ADC_REFERENCE_COMMIT}, found {revision}")
    version = json.loads((adc / "docs/bench/versions" / (PACK + ".json")).read_bytes())
    if version["hash"] != PACK_SHA256 or len(version["expected"]) != 21:
        parser.error("unexpected ADC pack version record")
    out.mkdir(parents=True, exist_ok=False)
    command = shlex.join([str(args.vate_python.absolute()), "-I", "-B", str(HERE / "verify.py"),
                          "--adc-root", str(adc)])
    subprocess.run([str(adc / ".venv/bin/agentic-datacenter"), "verify", "run", "--pack", PACK,
                    "--verifier", command, "--name", "VATE", "--out", str(out)], cwd=adc, check=True)
    check_card(out, version, adc / "docs/bench/verification" / PACK / "cases")
    print("Verified 21 case hashes and verdicts and the VATE receipt assessments for all positive controls.")
    check_record_examples(adc, command)
    print("Verified the separate ordinary and human-approved record examples.")


if __name__ == "__main__":
    main()

"""Run the checkout, read-only reconciliation and detached order assessments."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys


HERE = Path(__file__).resolve().parent


def sample_sources():
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(HERE.glob("*.py"))}


def comparison_summary(fields):
    states = set(fields.values())
    if len(states) == 1:
        return next(iter(states))
    return ", ".join(f"{key}={status}" for key, status in fields.items() if status != "matched")


def run(output):
    node = shutil.which("node")
    if not node:
        raise SystemExit("Node.js 22 or later is required for the checkout evidence.")
    node_version = subprocess.check_output([node, "--version"], text=True).strip()
    if int(node_version.lstrip("v").split(".", 1)[0]) < 22:
        raise SystemExit("Node.js 22 or later is required for the checkout evidence.")
    # Inbox starts isolated evaluator processes with this same interpreter.
    subprocess.run([sys.executable, "-I", "-c", "import jsonschema"], check=True)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    source_hashes = sample_sources()
    selection = "buyer/selection.json"
    stages = [
        ("run_trial.py", "run", "--output", "checkout"),
        ("run_access_trial.py", "--output", "merchant", "--selection", selection),
        ("order_review.py", "capture", "merchant", "receiver", "--selection", selection),
    ]
    for script, *args in stages:
        subprocess.run([sys.executable, "-IB", str(HERE / script), *args], cwd=output, check=True)

    summaries = {name: name + "/SUMMARY.json" for name in ("checkout", "merchant", "receiver")}
    histories = json.loads((output / summaries["receiver"]).read_bytes())
    if sample_sources() != source_hashes:
        raise RuntimeError("Mock-store Python sources changed during the run.")
    summary = {
        "scope": "Local fixture operator, synthetic sessions and authorities, two loopback listeners, unsigned result reports.",
        "python": platform.python_version(),
        "node": node_version,
        "python_executable": sys.executable,
        "sample_source_sha256": source_hashes,
        "stages": [list(stage) for stage in stages],
        "reports": summaries,
        "receiver_selection": selection,
        "replayed_histories": list(histories),
    }
    with (output / "SUMMARY.json").open("x", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
        f.write("\n")
    print("History | Admission binding | Original decision allowed execution | Receipt linkage | Report vs row | Selected terms | Store time vs arrival")
    for name, revisions in histories.items():
        final = revisions[-1]
        original_decision = {True: "yes", False: "no", None: "not_assessed"}[final["decision_allows_immediate_execution"]]
        print(" | ".join((name, final["admission_binding"], original_decision, final["receipt_linkage"],
                          comparison_summary(final["report_readback"]), comparison_summary(final["selected_terms"]),
                          final["order_timing"]["status"])))
    print(f"Checkout, reconciliation and {len(histories)} replayed order histories: {output / 'SUMMARY.json'}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new directory for this run")
    run(parser.parse_args().output.absolute())

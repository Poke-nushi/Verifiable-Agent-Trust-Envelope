"""Capture a shared-budget mock checkout, or replay its saved evidence offline."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "mock-store")]

from budget import POLICY, require
from checks import check_case, check_control
from trials import baseline, capture_case

CASES = ("parallel", "no-row")
ARTIFACTS = ("budget-policy.json", "per-request.json",
             *(f"{case}/{name}.json" for case in CASES for name in ("selection", "observations")))


def save(path, value):
    with path.open("x", encoding="utf-8") as out:
        json.dump(value, out, sort_keys=True, indent=2, allow_nan=False)
        out.write("\n")


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def manifest(folder):
    return {"format": "mock-checkout-shared-budget-v1",
            "files": {name: hashlib.sha256((folder / name).read_bytes()).hexdigest() for name in ARTIFACTS}}


def summarize(folder):
    require(read(folder / "budget-policy.json") == POLICY, "different shared budget policy")
    summary = {"currency": POLICY["currency"], "per_request": check_control(read(folder / "per-request.json"))}
    for case in CASES:
        selections = read(folder / case / "selection.json")
        summary[case] = check_case(case, selections, read(folder / case / "observations.json"))
    return summary


def capture(folder):
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    save(folder / "budget-policy.json", POLICY)
    with tempfile.TemporaryDirectory(prefix="vate-shared-budget-") as scratch:
        root = Path(scratch)
        save(folder / "per-request.json", baseline(root / "per-request"))
        for case in CASES:
            (folder / case).mkdir()
            capture_case(case, root / case, folder / case, save)
    summary = summarize(folder)
    save(folder / "summary.json", summary)
    # An incomplete capture has no final manifest and cannot pass replay.
    save(folder / "manifest.json", manifest(folder))
    return summary


def replay(folder):
    require(read(folder / "manifest.json") == manifest(folder), "saved evidence digest differs")
    summary = summarize(folder)
    require(read(folder / "summary.json") == summary, "saved summary differs from the evidence")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("capture", "replay"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    summary = capture(args.directory) if args.mode == "capture" else replay(args.directory)
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

"""Check the standalone scenarios against their frozen inputs and recomputed reports."""
import argparse
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
import sys
from types import ModuleType

HERE = Path(__file__).resolve().parent
_PACKAGE = "_vate_workflow_" + sha256(str(HERE).encode()).hexdigest()[:16]
if _PACKAGE not in sys.modules:
    sys.modules[_PACKAGE] = ModuleType(_PACKAGE)
    sys.modules[_PACKAGE].__path__ = [str(HERE)]

reader = import_module(".workflow_engine", _PACKAGE)
EXAMPLES = {"cross-era-purchase": "W01", "hold-and-reauthorize": "W02", "legacy-verifier": "W04",
            "inclusive-expiry": "W08", "unfulfilled-transition": "W10", "rotation-and-replay": "W15"}


def scenarios():
    raw = (HERE / "comparisons/workflow-scenarios.json").read_bytes()
    table = reader.decode(raw)
    reader.exact(table, "schema_version cases")
    reader.require(table["schema_version"] == "vate-recipient-workflow-scenarios-v2")
    reader.require(set(table["cases"]) == {f"W{i:02}" for i in range(1, 17)})
    return table


def examples():
    cases = scenarios()["cases"]
    return {name + ".json": cases[key] for name, key in EXAMPLES.items()}


def serialize(obj):
    return (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def fixed_files(folder, files, write):
    if write:
        folder.mkdir(parents=True, exist_ok=False)
    elif set(p.name for p in folder.glob("*.json")) != set(files):
        raise ValueError("unexpected fixture set")
    for name, obj in files.items():
        raw = serialize(obj)
        if write:
            with (folder / name).open("xb") as out:
                out.write(raw)
        elif (folder / name).read_bytes() != raw:
            raise ValueError("fixed file differs: " + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--output", type=Path)
    args = parser.parse_args()
    files = {name: dict(input=case, assessment=reader.assess_workflow(case))
             for name, case in examples().items()}
    fixed_files(args.output or HERE / "examples", files, bool(args.output))
    for name, row in files.items():
        print(name, row["assessment"]["review_disposition"])


if __name__ == "__main__":
    main()

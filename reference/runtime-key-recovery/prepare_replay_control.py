"""Prepare the documented counterexamples from copies of the two published excerpts."""
import argparse
from contextlib import suppress
import hashlib
import json
import os
from pathlib import Path


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def write_pair(outputs):
    """On I/O failure clean up only the new files we opened exclusively."""
    created = {}
    try:
        for path, data in outputs:
            with path.open("xb") as output:
                created[path] = os.fstat(output.fileno())
                output.write(data)
    except OSError:
        for path, identity in created.items():
            with suppress(OSError):
                if os.path.samestat(identity, path.lstat()):
                    path.unlink()
        raise


def prepare(root, profile):
    # Only the example inputs and baseline expectations are used. Never read a reader result.
    if profile == "es256":
        baseline, case = "expected.json", "selected-sequence"
        pin = "62b216dd7bc0186ad9d74614c6568207f1432cae41e7b269fbfbbd4720b32395"
        names = "before-issue-input.json", "before-issue-expected.json"
    else:
        baseline, case = "expected-supported.json", "selected-approvals"
        pin = "7a041d182be89df4aa7162a7dc9d7a7fd7e0dc6bdde8a053b9a3dec2b85b5cf6"
        names = "reversed.json", "expected-reversed.json"
    manifest, expectation = (root / name for name in names)
    if any(path.exists() or path.is_symlink() for path in (manifest, expectation)):
        raise ValueError("use a fresh copy of the example for each control")
    raw = (root / "input.json").read_bytes()
    # The transforms below depend on the exact published times and ordering.
    # Each pinned expectation in turn identifies the unmodified input bytes.
    raw_expected = (root / baseline).read_bytes()
    if hashlib.sha256(raw_expected).hexdigest() != pin:
        raise ValueError(f"use an unmodified copy of {baseline}")
    expected = json.loads(raw_expected)
    row = expected[case]
    if row["input_sha256"] != hashlib.sha256(raw).hexdigest():
        raise ValueError("input.json does not match the baseline expectation")

    chosen = json.loads(raw)
    notices, observations = chosen["notices"], row["observations"]
    if profile == "es256":
        notices[0]["at"] -= 1
        observations[0]["at"] = notices[0]["at"]
        observations[0]["outcome"] = "status_invalid"
    else:
        notices[:2] = reversed(notices[:2])
        first = notices[0]["original"]["sha256"]
        observations[:2] = reversed(observations[:2])
        for notice in observations:
            if notice["target"] == "old":
                notice["first_revocation_sha256"] = first
        for approval in row["approvals"]:
            approval["first_revocation_sha256"] = first
        row["approvals"][0]["outcome"] = "approval_matches"
        row["approvals"][1]["outcome"] = "recovery_approval_invalid"

    updated = encode(chosen)
    row["input_sha256"] = hashlib.sha256(updated).hexdigest()
    write_pair(((manifest, updated), (expectation, encode(expected))))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, choices=("es256", "ml-dsa-65"))
    parser.add_argument("directory", type=Path, help="directory containing the copied example inputs")
    args = parser.parse_args()
    try:
        prepare(args.directory, args.profile)
    except (OSError, ValueError, KeyError, TypeError, IndexError, RecursionError) as error:
        parser.error(str(error))

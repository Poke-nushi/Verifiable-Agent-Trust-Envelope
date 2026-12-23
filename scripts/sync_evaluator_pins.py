#!/usr/bin/env python3
"""Refresh current evaluator source identities after reviewing the source changes.

Use --check to report drift without writing. The update follows dependencies
from the receipt rules to the wrapper, signature trials and native bridge.
Run sync_runtime_handoff_sample.py separately to refresh the distribution.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import tempfile

ROOT = Path(__file__).resolve().parents[1]
RECEIPT = "reference/receipt-linkage-example/"
API = "reference/recipient-assessment/"
S3 = "reference/s3-observation-example/"
RECORDS = "reference/required-records/"
PINS = RECEIPT + "SOURCE-PINS.json"
EXAMPLES = RECEIPT + "expected-results.json"
EVALUATORS = API + "EVALUATOR-SOURCES.json"
WRAPPER = API + "vate_recipient.py"
AUTHORITY = "reference/recipient-signature-authority/recipient_trial.py"
JCS = "reference/recipient-jcs-signature-authority/jcs_recipient_trial.py"
NATIVE = RECORDS + "NATIVE-SOURCES.json"
BRIDGE = RECORDS + "native_bridge.py"

# Never derive paths to read or write from a pin file or a saved assessment.
OUTPUTS = frozenset({PINS, EXAMPLES, EVALUATORS, WRAPPER, AUTHORITY, JCS, NATIVE, BRIDGE})
RECEIPT_SOURCES = (
    "reference/vate-verifier-core/vate_verifier_core.py",
    "scripts/_vate_conformance/json_codec.py",
    "scripts/_vate_conformance/contracts.py",
    "scripts/_vate_conformance/receipt_rules.py",
    "schemas/admission-receipt.schema.json",
    "schemas/post-execution-receipt.schema.json",
    "registries/evidence-vocabulary.v0.3.json",
)
S3_EXTRA = (
    "schemas/admission-request.schema.json",
    S3 + "contract.py",
    S3 + "capture_s3.py",
    S3 + "assess_observation.py",
    S3 + "native_fixture.py",
    S3 + "sandbox_macos.py",
    S3 + "run_trial.py",
    S3 + "SEAWEEDFS-PIN.json",
)


def current_file(name: str) -> Path:
    path = ROOT / name
    if (Path(name).is_absolute() or ".." in path.parts or "historical-runtime" in path.parts
            or path.resolve(strict=True) != path or not path.is_file()):
        raise ValueError("expected regular current source without symlinks: " + name)
    return path


def encode(value) -> bytes:
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode()


def replace_digest(raw: bytes, prefix: str, digest: str) -> bytes:
    # Match one complete assignment or dictionary member. Fail on format
    # changes rather than rewriting a matching hash elsewhere in the file.
    quote = prefix[-1].encode()
    pattern = rb"(?m)^(" + re.escape(prefix.encode()) + rb")[0-9a-f]{64}(" + quote + rb",?)$"
    updated, count = re.subn(pattern, lambda m: m[1] + digest.encode() + m[2], raw)
    if count != 1:
        raise ValueError("expected one digest at " + prefix)
    return updated


def expected_files() -> dict[str, bytes]:
    selected: dict[str, bytes] = {}

    def digest(name: str) -> str:
        raw = selected[name] if name in selected else current_file(name).read_bytes()
        return hashlib.sha256(raw).hexdigest()

    pins = {name: digest(name) for name in RECEIPT_SOURCES}
    selected[PINS] = encode({"files": pins})
    examples = json.loads(current_file(EXAMPLES).read_bytes())
    for example in examples["examples"]:
        # Never regenerate a verdict from the implementation being checked.
        example["assessment"]["source_files"] = pins
    selected[EXAMPLES] = encode(examples)

    receipt = (*RECEIPT_SOURCES, PINS, RECEIPT + "recipient_example.py")
    observation = (*receipt, *S3_EXTRA)
    selected[EVALUATORS] = encode({
        "receipt_pair": {
            "id": "receipt-linkage-example",
            "source_files": {name: digest(name) for name in sorted(receipt)},
        },
        "s3_observation": {
            "id": "vate-local-s3-observation-v1",
            "source_files": {name: digest(name) for name in sorted(observation)},
        },
    })
    selected[WRAPPER] = replace_digest(
        current_file(WRAPPER).read_bytes(), '_MANIFEST_SHA256 = "', digest(EVALUATORS),
    )
    api_files = (WRAPPER, API + "_worker.py", EVALUATORS)
    authority = current_file(AUTHORITY).read_bytes()
    for name in api_files:
        authority = replace_digest(authority, f'    "{Path(name).name}": "', digest(name))
    selected[AUTHORITY] = authority
    selected[JCS] = replace_digest(current_file(JCS).read_bytes(), 'LEGACY_SHA = "', digest(AUTHORITY))
    selected[NATIVE] = encode({
        name: digest(name) for name in sorted((*observation, *api_files, AUTHORITY))
    })
    selected[BRIDGE] = replace_digest(current_file(BRIDGE).read_bytes(), "PIN_SHA = '", digest(NATIVE))
    return selected


def sync(*, check: bool) -> list[str]:
    expected = expected_files()
    if expected.keys() != OUTPUTS:
        raise ValueError("unexpected evaluator pin outputs")
    paths = {name: current_file(name) for name in expected}
    changed = [name for name, path in paths.items() if path.read_bytes() != expected[name]]
    if not check:
        for name in changed:
            path = paths[name]
            # Replace a directory entry instead of modifying a shared inode.
            with tempfile.TemporaryDirectory(dir=path.parent) as directory:
                staged = Path(directory) / path.name
                staged.write_bytes(expected[name])
                staged.chmod(stat.S_IMODE(path.stat().st_mode))
                staged.replace(path)
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="only report drift")
    args = parser.parse_args()
    changed = sync(check=args.check)
    drift = args.check and bool(changed)
    print(json.dumps({"status": "drift" if drift else "ok",
                      "mode": "check" if args.check else "sync", "changed": changed}))
    return 1 if drift else 0


if __name__ == "__main__":
    raise SystemExit(main())

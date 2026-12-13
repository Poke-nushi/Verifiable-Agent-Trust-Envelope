#!/usr/bin/env python3
"""Check the unpacked sample and existing tools without installing anything.

``--require-ml-dsa-65`` additionally fails unless the selected OpenSSL verifies the
bundled ML-DSA-65 known-answer signature and rejects it over a changed message.
The status-migration profile needs that; the original profile does not.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
from importlib.machinery import all_suffixes
import json
import platform
from pathlib import Path, PurePosixPath
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
KNOWN_ANSWER = "fixtures/ml-dsa-65/known-answer.json"
SAVED_RECORDS = {
    "fixtures/legacy-v1": (("lost-response", "partial-effect", "expired-conflict"),
                           ("evidence.json", "selection.json", "anchor.json", "expected.json")),
    "fixtures/status-migration-v1": (
        ("overlap-both-signatures", "cutover-held-then-revoked", "successor-registration-revocation",
         "partial-effect-then-revocation", "outage-before-offered-key"),
        ("evidence.json", "selection.json", "status-policy.json", "anchor.json", "expected.json")),
}
REQUIRED = {
    "sample/contract.py", "sample/provider.py", "sample/read_evidence.py", "sample/fixture.py",
    "sample/run_demo.py", "sample/test_revocation.py", "check_environment.py", "test_environment.py",
    "sample/profiles.py", "sample/status_migration.py", "sample/migration_provider.py",
    "sample/read_migration_evidence.py", "sample/migration_fixture.py", "sample/migration_demo.py",
    "sample/legacy_selection.py", "sample/test_status_migration.py", "sample/audit_notice.py", "sample/archive_time.py",
    "sample/test_archive_audit.py", "sample/archive_migration.py", "sample/test_archive_migration.py", "ARCHIVE-AUDIT.md",
    "fixtures/archive-audit/warehouse/notice.jws", "fixtures/archive-audit/warehouse/selection.json",
    "fixtures/archive-audit/warehouse/packet.json", "fixtures/archive-audit/warehouse/trust.json",
    "fixtures/archive-audit/cutover/notice.jws", "fixtures/archive-audit/cutover/resigned.jws.json",
    "fixtures/archive-audit/cutover/selection.json", "fixtures/archive-audit/cutover/packet.json",
    "fixtures/archive-audit/cutover/trust.json",
    "reference/execution-evidence-demo/admission.py", "reference/execution-evidence-demo/demo_contract.py",
    "reference/vate-verifier-core/vate_verifier_core.py", "reference/minimal-al2-demo/trust_envelope_demo.py",
    "README.md", "CONTRACT.md", "VALIDATION.md", "LICENSE", KNOWN_ANSWER,
    "fixtures/ml-dsa-65/nist-acvp-sigver-tc40.json",
    "fixtures/status-migration-v1/outage-before-offered-key/expected-unsupported.json",
} | {f"{family}/{case}/{name}" for family, (cases, names) in SAVED_RECORDS.items()
     for case in cases for name in names}


def regular_bytes(root, name):
    relative = PurePosixPath(name)
    if relative.is_absolute() or str(relative) != name or any(p in (".", "..") for p in relative.parts):
        raise ValueError("invalid manifest path")
    path = root
    for part in relative.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError("symlink in source path: " + name)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 2 * 1024 * 1024:
        raise ValueError("invalid source file: " + name)
    return path.read_bytes()


def verify_sources(root=ROOT):
    manifest = json.loads(regular_bytes(root, "SOURCE-MANIFEST.json"))
    if not isinstance(manifest, dict) or manifest.get("format") != "vate-local-sample-files-1":
        raise ValueError("invalid source manifest")
    files = manifest.get("files")
    if not isinstance(files, dict) or set(files) != REQUIRED:
        raise ValueError("source manifest inventory mismatch")
    for name, expected in files.items():
        actual = hashlib.sha256(regular_bytes(root, name)).hexdigest()
        if type(expected) is not str or actual != expected:
            raise ValueError("source digest mismatch: " + name)
    # Refuse stale modules, packages, and bytecode left by an earlier extraction.
    # Non-importable notes/OS metadata do not affect the selected source inventory.
    suffixes = tuple(all_suffixes())
    for path in root.rglob("*"):
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise ValueError("symlink in distribution: " + name)
        if path.is_file() and path.name.endswith(suffixes) and name not in REQUIRED:
            raise ValueError("unlisted importable file; extract into a fresh folder: " + name)
    return len(files)


def ml_dsa_65(executable, root=ROOT):
    """Report whether this OpenSSL verifies the bundled known-answer signature.

    ``unsupported`` describes the tool. It says nothing about any received signature.
    """
    vector = json.loads(regular_bytes(root, KNOWN_ANSWER))
    with tempfile.TemporaryDirectory(prefix="vate-known-answer-") as directory:
        work = Path(directory)
        (work / "key.pem").write_text(vector["public_key_pem"], encoding="ascii")
        (work / "signature").write_bytes(base64.b64decode(vector["signature"], validate=True))
        outcomes = []
        for name in ("message", "altered_message"):
            (work / name).write_bytes(base64.b64decode(vector[name], validate=True))
            result = subprocess.run([executable, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey",
                                     str(work / "key.pem"), "-in", str(work / name), "-sigfile",
                                     str(work / "signature")], capture_output=True, timeout=10)
            answer = (result.returncode, result.stdout.strip())
            if answer not in ((0, b"Signature Verified Successfully"), (1, b"Signature Verification Failure")):
                if name == "message" and answer == (1, b"") and any(
                        hint in result.stderr.lower() for hint in (b"unsupported", b"not supported",
                            b"error loading key", b"could not read public key", b"unknown option")):
                    return "unsupported"
                raise ValueError("OpenSSL verification process failed without a verdict")
            outcomes.append(answer)
    if outcomes == [(0, b"Signature Verified Successfully"), (1, b"Signature Verification Failure")]:
        return "known-answer check passed"
    raise ValueError("OpenSSL gave a wrong answer to the ML-DSA-65 known-answer check")


def check(require_ml_dsa_65=False):
    if not (3, 11) <= sys.version_info[:2] <= (3, 14) or sys.platform not in ("darwin", "linux"):
        raise ValueError("use CPython 3.11-3.14 on macOS or Linux; see VALIDATION.md")
    if platform.python_implementation() != "CPython":
        raise ValueError("this sample targets CPython")
    import fcntl  # Required by the provider's local worker lock.
    del fcntl
    count = verify_sources()
    executable = shutil.which("openssl")
    if not executable:
        raise ValueError("OpenSSL executable missing from PATH")
    result = subprocess.run([executable, "version"], capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise ValueError("OpenSSL version check failed")
    if not result.stdout.startswith("OpenSSL "):
        raise ValueError("The sample requires OpenSSL. Put its executable first on PATH and check 'openssl version'.")
    capability = ml_dsa_65(executable)
    if require_ml_dsa_65 and capability == "unsupported":
        raise ValueError("this OpenSSL does not provide ML-DSA-65: " + result.stdout.strip())
    return {"status": "ok", "python": platform.python_version(), "os": platform.system(),
            "machine": platform.machine(), "sqlite": sqlite3.sqlite_version,
            "openssl": result.stdout.strip(), "ml_dsa_65": capability, "source_files_verified": count,
            "scope": "local prerequisites and file hashes; execute tests to verify behavior"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-ml-dsa-65", action="store_true",
                        help="fail unless OpenSSL passes the ML-DSA-65 known-answer check")
    args = parser.parse_args()
    try:
        result = check(args.require_ml_dsa_65)
    except (ValueError, OSError, ImportError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

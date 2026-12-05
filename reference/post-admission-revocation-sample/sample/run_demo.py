#!/usr/bin/env python3
"""Run synthetic local cases, or query/export an existing case without repeating effects.

``run`` creates stores for ``local-runtime-revocation-demo-v1`` unless ``--profile``
names ``local-runtime-status-migration-demo-v1``. ``query`` and ``export`` read an
existing store with the rules of its own profile and report a mismatch instead of
reading it under another profile.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import sqlite3
import sys
import tempfile

from contract import (PROFILE, ROOT, VerificationUnavailable, decode, encode, exclusive_write, openssl, safe_read,
                      sha)
from fixture import BASE, Case, Keys
from migration_provider import ContinuationUnsupported, initialize as initialize_migration, open_provider
from profiles import MIGRATION_PROFILE, PROFILES, ProfileMismatch
from provider import EvidenceCapacity, Provider
from read_evidence import verify

SCENARIOS = ("active", "revoked-before", "revoke-after-pull", "revoke-after-accept",
             "partial-effect", "lost-response", "expired-conflict", "same-input-resigned")


def one(path, keys, scenario):
    c = Case(path, keys)
    if scenario == "revoked-before":
        c.provider.notify(c.signed_status(sequence=2, state="revoked"))
    elif scenario in ("revoke-after-pull", "revoke-after-accept"):
        observer = Provider(path, clock=c.clock)
        wanted = "after_pull" if scenario == "revoke-after-pull" else "before_effect"
        def revoke(point):
            if point == wanted:
                observer.notify(c.signed_status(sequence=2, state="revoked"))
        c.provider.hook = revoke
    elif scenario in ("partial-effect", "lost-response"):
        wanted = "after_file_1" if scenario == "partial-effect" else "after_native"
        def fault(point):
            if point == wanted:
                raise RuntimeError("controlled synthetic fault")
        c.provider.hook = fault
    elif scenario == "expired-conflict":
        c.submit(input_sha256="wrong-test-binding")
        c.clock.value = BASE + 51
        c.provider.notify(c.signed_status(next_update_at=BASE + 50))
        c.clock.value = BASE + 52
    elif scenario == "same-input-resigned":
        c.provider.notify(c.signed_status())
        c.set_status()  # New ECDSA signature, identical protected header/payload.
    result = c.submit()
    observer = Provider(path, clock=c.clock)
    query = observer.query()
    exported = observer.export(path / "evidence.json")
    checked = verify(safe_read(path / "evidence.json"), c.selection_raw, observer.anchor_raw)
    report = {"scenario": scenario, "submission": result, "query": query, "reader": checked,
              "export_sha256": exported["raw_sha256"], "scope": "synthetic local keys, single operation/provider"}
    exclusive_write(path / "RESULT.json", encode(report))
    return {"scenario": scenario, "submission": result["status"], "outcome": query["status"],
            "accepted": query["accepted"], "observed_files": len(query["files"]),
            "reader_verified": checked["verified"], "export_sha256": exported["raw_sha256"]}


def summarize(out, results, **environment):
    source_paths = [p for p in Path(__file__).resolve().parent.glob("*.py")]
    source_paths += [ROOT / path for path in (
        "reference/execution-evidence-demo/admission.py", "reference/execution-evidence-demo/demo_contract.py",
        "reference/vate-verifier-core/vate_verifier_core.py", "reference/minimal-al2-demo/trust_envelope_demo.py")]
    summary = {"results": results, "test_keys_deleted": True,
               "environment": {"python": sys.version, "sqlite": sqlite3.sqlite_version,
                               "openssl": openssl("version").stdout.decode().strip(),
                               "os": platform.system(), "machine": platform.machine(), "journal": "WAL",
                               **environment},
               "source_sha256": {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(source_paths)}}
    exclusive_write(out / "SUMMARY.json", encode(summary))
    print(json.dumps(summary, indent=2))
    return 0


def refuse(error, **detail):
    print(encode({"status": "error", "error": error, **detail}).decode())
    return 2


def run_migration(args, parser):
    """New stores for the migration profile. Needs an OpenSSL that can issue ML-DSA-65 test keys."""
    import migration_demo
    from migration_fixture import IssuanceUnavailable, PqKeys
    from status_migration import pq_capability
    if args.scenario != "all" and args.scenario not in migration_demo.SCENARIOS:
        parser.error("unknown scenario for " + MIGRATION_PROFILE + ": " + args.scenario)
    if args.continue_from is not None:
        try:
            initialize_migration(args.out, b"", b"", continues=args.continue_from)
        except ContinuationUnsupported:
            # An empty store would not hold the earlier case's revocations, acceptance, or effects.
            return refuse("store_continuation_unsupported", created=False,
                          next="keep_using_the_original_store_with_its_own_profile")
    scenarios = tuple(migration_demo.SCENARIOS) if args.scenario == "all" else (args.scenario,)
    with tempfile.TemporaryDirectory(prefix="vate-disposable-demo-keys-") as td:
        try:
            if pq_capability() != "supported":
                # Never reported as a completed run: nothing was issued and nothing was created.
                return refuse("ml_dsa_65_unsupported", created=False,
                              openssl=openssl("version").stdout.decode().strip())
            (Path(td) / "ml-dsa-65").mkdir(mode=0o700)
            pq = PqKeys(Path(td) / "ml-dsa-65")
        except (IssuanceUnavailable, VerificationUnavailable):
            return refuse("ml_dsa_65_unavailable", created=False)
        keys = Keys(Path(td))
        args.out.mkdir(mode=0o700, exist_ok=False)
        results = [migration_demo.one(args.out / scenario, keys, pq, scenario) for scenario in scenarios]
    return summarize(args.out, results, profile=MIGRATION_PROFILE, ml_dsa_65="known-answer check passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="create new synthetic cases with disposable test keys")
    run.add_argument("--out", type=Path, required=True)
    run.add_argument("--profile", choices=PROFILES, default=PROFILE,
                     help="profile of the new stores (default: " + PROFILE + ")")
    run.add_argument("--scenario", default="all", help="one scenario of the selected profile, or all")
    run.add_argument("--continue-from", type=Path, metavar="CASE",
                     help="declare the new stores a continuation of an existing case; always refused")
    query = sub.add_parser("query", help="read an existing case; never repeat effects")
    query.add_argument("case", type=Path)
    export = sub.add_parser("export", help="re-export an existing case; never repeat effects")
    export.add_argument("case", type=Path)
    export.add_argument("--out", type=Path, required=True)
    for reader in (query, export):
        reader.add_argument("--profile", choices=PROFILES,
                            help="profile the caller expects; another store profile is reported, not read")
    args = parser.parse_args()
    if args.command in ("query", "export"):
        try:
            provider = open_provider(args.case, args.profile)
            result = provider.query() if args.command == "query" else provider.export(args.out)
        except ProfileMismatch as exc:
            result = {"status": "unknown", "error": "profile_mismatch", "selected_profile": exc.selected,
                      "found_profile": exc.found, "accepted": None, "files": None, "native": None,
                      "next": "select_the_store_profile", "retry_effect": False}
        except EvidenceCapacity:
            result = {"status": "unknown", "error": "evidence_capacity_reached", "next": "query",
                      "accepted": None, "files": None, "native": None}
        except (ValueError, VerificationUnavailable, OSError, sqlite3.Error):
            result = {"status": "unknown", "error": "local_evidence_unavailable",
                      "accepted": None, "files": None, "native": None}
        if result.get("status") == "unknown":
            result.setdefault("next", "inspect_local_store")
            result.setdefault("retry_effect", False)
        print(encode(result).decode())
        return 2 if result.get("status") == "unknown" else 0
    if args.profile == MIGRATION_PROFILE:
        return run_migration(args, parser)
    if args.scenario != "all" and args.scenario not in SCENARIOS:
        parser.error("unknown scenario for " + PROFILE + ": " + args.scenario)
    if args.continue_from is not None:
        return refuse("store_continuation_unsupported", created=False,
                      next="keep_using_the_original_store_with_its_own_profile")
    args.out.mkdir(mode=0o700, exist_ok=False)
    scenarios = SCENARIOS if args.scenario == "all" else (args.scenario,)
    with tempfile.TemporaryDirectory(prefix="vate-disposable-demo-keys-") as td:
        keys = Keys(Path(td))
        results = [one(args.out / scenario, keys, scenario) for scenario in scenarios]
    return summarize(args.out, results)


if __name__ == "__main__":
    sys.exit(main())

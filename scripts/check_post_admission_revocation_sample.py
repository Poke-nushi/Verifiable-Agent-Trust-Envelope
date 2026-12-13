"""Check the standalone revocation sample in a fresh folder and pip-free venv.

Uses existing Python and OpenSSL only. No installs, network calls, operational
keys, or original repository imports are needed by the copied sample.

``--ml-dsa-65`` states what this run is allowed to conclude about the
status-migration profile:

- ``not-assessed`` (default): the original ES256 profile only. Whatever the
  local OpenSSL offers, the result makes no statement about the newer profile.
- ``required``: the newer profile is checked in full. A missing ML-DSA-65
  capability, or any skipped test, fails the run.
- ``absent``: the run asserts that OpenSSL has no ML-DSA-65 and checks that the
  sample reports that instead of a verdict. It fails if the capability exists.

``--legacy-archive`` names an extracted copy of the sample at an earlier commit.
Stores and exports are then exchanged between that code and this one.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

SAMPLE = Path(__file__).resolve().parents[1] / "reference/post-admission-revocation-sample"
LEGACY = "local-runtime-revocation-demo-v1"
MIGRATION = "local-runtime-status-migration-demo-v1"
FILE_COUNT, SOURCE_COUNT = 80, 23
EXPECTED = {
    "active": ("effect_observed", True, 2),
    "revoked-before": ("not_accepted", False, 0),
    "revoke-after-pull": ("not_accepted", False, 0),
    "revoke-after-accept": ("effect_observed", True, 2),
    "partial-effect": ("unknown", True, 1),
    "lost-response": ("effect_observed", True, 2),
    "expired-conflict": ("not_accepted", False, 0),
    "same-input-resigned": ("effect_observed", True, 2),
}
RUN, HELD, STOP = "effect_observed", "denied_before_acceptance", "denied_before_acceptance"
# Outcome, accepted, files on disk, then each step's action, returned status, and reason.
EXPECTED_MIGRATION = {
    "es256-before-overlap": ("effect_observed", True, 2, [("submit", RUN, None)]),
    "overlap-both-signatures": ("effect_observed", True, 2, [("submit", RUN, None)]),
    "overlap-both-missing-one": ("not_accepted", False, 0, [("submit", HELD, "status_signature_missing")]),
    "overlap-either-one-signature": ("effect_observed", True, 2, [("submit", RUN, None)]),
    "legacy-receiver-compact": ("effect_observed", True, 2, [("submit", HELD, "status_unavailable"),
                                                            ("submit", RUN, None)]),
    "cutover-during-verification": ("not_accepted", False, 0, [("notify", "stored", None),
                                                               ("submit", HELD, "status_signature_missing")]),
    "cutover-held-then-revoked": ("not_accepted", False, 0, [("submit", HELD, "status_signature_missing"),
                                                            ("submit", STOP, "revoked")]),
    "revocation-survives-cutover": ("not_accepted", False, 0, [("submit", STOP, "revoked"),
                                                              ("submit", STOP, "revoked")]),
    "resigned-same-payload": ("effect_observed", True, 2, [("notify", "stored", None), ("submit", RUN, None)]),
    "conflicting-payload": ("not_accepted", False, 0, [("notify", "stored", None),
                                                      ("submit", STOP, "authority_conflict")]),
    "adopted-but-not-permitting": ("not_accepted", False, 0, [("submit", HELD, "status_stale"),
                                                             ("submit", HELD, "status_not_active")]),
    "revoked-between-pull-and-acceptance": ("not_accepted", False, 0, [("notify", "stored", None),
                                                                      ("submit", STOP, "revoked")]),
    "revoked-after-acceptance": ("effect_observed", True, 2, [("notify", "stored", None), ("submit", RUN, None)]),
    "accepted-before-revocation": ("effect_observed", True, 2, [("submit", RUN, None),
                                                               ("submit", HELD, "already_accepted")]),
    "partial-effect-then-revocation": ("unknown", True, 1, [("submit", "unknown", None),
                                                           ("submit", HELD, "already_accepted")]),
    "lost-response-then-retry": ("effect_observed", True, 2, [("submit", "unknown", None),
                                                             ("submit", HELD, "already_accepted")]),
    "successor-registration-revocation": ("not_accepted", False, 0, [
        ("submit", HELD, "status_key_not_authorized"), ("register", "declined", "registration_purpose_mismatch"),
        ("submit", HELD, "status_key_not_authorized"), ("register", "registered", None),
        ("submit", STOP, "revoked")]),
    "successor-registration-active": ("effect_observed", True, 2, [
        ("notify", "not_stored", "status_key_not_authorized"), ("submit", HELD, "status_key_not_authorized"),
        ("register", "registered", None), ("register", "already_registered", None), ("submit", RUN, None)]),
    "registration-period-boundaries": ("not_accepted", False, 0, [
        ("register", "registered", None), ("submit", HELD, "status_issued_outside_key_grant"),
        ("submit", HELD, "status_key_grant_not_current")]),
}
# Decision reasons the separate reader must recompute, in recorded order.
REREAD = {
    "overlap-both-signatures": ["accepted"],
    "successor-registration-revocation": ["status_key_not_authorized", "status_key_not_authorized", "revoked"],
    "successor-registration-active": ["status_key_not_authorized", "accepted"],
    "partial-effect-then-revocation": ["accepted", "already_accepted"],
    "cutover-held-then-revoked": ["status_signature_missing", "revoked"],
    "legacy-receiver-compact": None,  # A store of the original profile inside the same run.
}
SAVED = {"fixtures/legacy-v1": ("lost-response", "partial-effect", "expired-conflict"),
         "fixtures/status-migration-v1": ("overlap-both-signatures", "cutover-held-then-revoked",
                                          "successor-registration-revocation", "partial-effect-then-revocation",
                                          "outage-before-offered-key")}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def snapshot(root):
    files = {}
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), f"unexpected symlink: {path}")
        if path.is_dir():
            continue
        require(path.is_file(), f"unexpected non-file: {path}")
        files[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return files


def unittest_counts(stderr, path):
    """Ran/skipped counts of one successful unittest run. A failed run is an error."""
    ran = re.search(r"^Ran (\d+) tests? in ", stderr, re.MULTILINE)
    final = stderr.rstrip().splitlines()[-1] if stderr.strip() else ""
    require(ran is not None and re.fullmatch(r"OK( \(skipped=\d+\))?", final) is not None,
            f"missing successful unittest summary: {path}\n{stderr}")
    skipped = re.search(r"skipped=(\d+)", final)
    return int(ran.group(1)), int(skipped.group(1)) if skipped else 0


def migration_test_counts(stderr, path, *, minimum, without_ml_dsa, capable):
    """Both suites include tests that must run even without ML-DSA-65."""
    ran, skipped = unittest_counts(stderr, path)
    require(ran >= minimum and ran - skipped >= without_ml_dsa, f"incomplete migration test inventory: {path}")
    require(skipped == 0 if capable else skipped > 0, f"test skips disagree with ML-DSA-65 capability: {path}")
    return {"executed": ran - skipped, "skipped": skipped}


def check(source, ml_dsa_65="not-assessed", legacy_archive=None):
    before = snapshot(source)
    manifest = json.loads((source / "SOURCE-MANIFEST.json").read_bytes())
    require(len(before) == FILE_COUNT, f"expected the complete {FILE_COUNT}-file distribution")
    require({k: v for k, v in before.items() if k != "SOURCE-MANIFEST.json"} == manifest["files"],
            "source inventory or hashes differ from the distribution manifest")
    with tempfile.TemporaryDirectory(prefix="vate revocation check ") as directory:
        work = Path(directory).resolve()
        copied = work / "separate source folder"
        for name in before:
            destination = copied / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / name, destination)

        def call(arguments, expected=0, env=None):
            result = subprocess.run(arguments, cwd=work, capture_output=True, text=True, timeout=900, env=env)
            require(result.returncode == expected,
                    f"command failed: {arguments}\n{result.stdout}\n{result.stderr}")
            return result

        call([sys.executable, "-E", "-s", "-B", "-m", "venv", "--without-pip", str(work / "venv")])
        prefix = [str(work / "venv/bin/python"), "-E", "-s", "-B"]
        run_demo, reader = str(copied / "sample/run_demo.py"), str(copied / "sample/read_evidence.py")
        environment = json.loads(call(prefix + [str(copied / "check_environment.py")]).stdout)
        require(environment["status"] == "ok" and environment["source_files_verified"] == FILE_COUNT - 1,
                "environment or source verification failed")
        capable = environment["ml_dsa_65"] == "known-answer check passed"
        if ml_dsa_65 == "required":
            # The known signature and its changed-message refusal come before any new-profile result.
            confirmed = json.loads(call(prefix + [str(copied / "check_environment.py"),
                                                  "--require-ml-dsa-65"]).stdout)
            require(capable and confirmed["ml_dsa_65"] == "known-answer check passed",
                    "this run requires ML-DSA-65, which the selected OpenSSL does not provide")
        elif ml_dsa_65 == "absent":
            require(environment["ml_dsa_65"] == "unsupported",
                    "this run asserts an OpenSSL without ML-DSA-65, but the capability is present")
            call(prefix + [str(copied / "check_environment.py"), "--require-ml-dsa-65"], expected=2)

        test_counts = {}
        for name, path, minimum in (("behavior_tests", "sample/test_revocation.py", 72),
                                    ("distribution_tests", "test_environment.py", 10),
                                    ("archive_audit_tests", "sample/test_archive_audit.py", 64)):
            ran, skipped = unittest_counts(call(prefix + [str(copied / path)]).stderr, path)
            require(ran >= minimum and skipped == 0, f"test inventory fell below {minimum}: {path}")
            test_counts[name] = ran

        test_env = {**os.environ}
        test_env.pop("VATE_SAMPLE_ML_DSA_65", None)
        if ml_dsa_65 != "not-assessed":
            test_env["VATE_SAMPLE_ML_DSA_65"] = ml_dsa_65
        # Exercise both archives throughout the platform matrix. The default
        # run still makes no claim about the status-migration profile.
        for name, path, minimum, without_ml_dsa in (
                ("migrated_archive_audit_tests", "sample/test_archive_migration.py", 31, 19),
                ("status_migration_tests", "sample/test_status_migration.py", 85, 41)):
            result = call(prefix + [str(copied / path)], env=test_env)
            test_counts[name] = migration_test_counts(result.stderr, path, minimum=minimum,
                                                      without_ml_dsa=without_ml_dsa, capable=capable)
            if name == "status_migration_tests":
                unsupported_ran = len(re.findall(r"^test_\w+ \(__main__\.Unsupported\.\w+\) \.\.\. ok$",
                                                 result.stderr, re.MULTILINE))
                require(unsupported_ran >= 7, "the no-ML-DSA receiver tests did not all run")

        run = work / "new run"
        call(prefix + [run_demo, "run", "--out", str(run)])
        summary = json.loads((run / "SUMMARY.json").read_bytes())
        require(len(summary["results"]) == 8 and summary["test_keys_deleted"] is True,
                "demo did not complete all scenarios and remove test keys")
        require({row["scenario"] for row in summary["results"]} == set(EXPECTED),
                "scenario inventory differs")
        for row in summary["results"]:
            require((row["outcome"], row["accepted"], row["observed_files"]) == EXPECTED[row["scenario"]]
                    and row["reader_verified"] is True, f"unexpected scenario result: {row}")
        require(len(summary["source_sha256"]) == SOURCE_COUNT and
                all(manifest["files"][k] == v for k, v in summary["source_sha256"].items()),
                "demo source correspondence failed")

        def recheck(case, name, expected, policy=False, tag=""):
            """Query, export, and a portable reader in fresh processes; acceptance and effects must not move."""
            def state():
                # Read/export housekeeping may change; acceptance and effects must not.
                with sqlite3.connect((case / "provider.sqlite3").as_uri() + "?mode=ro", uri=True) as db:
                    rows = {t: db.execute("SELECT COUNT(*) FROM " + t).fetchone()[0]
                            for t in ("accepted", "native")}
                return {"files": snapshot(case / "sandbox"), "rows": rows}

            initial = state()
            query = json.loads(call(prefix + [run_demo, "query", str(case)],
                                    expected=2 if expected[0] == "unknown" else 0).stdout)
            require(query["status"] == expected[0] and query["accepted"] is expected[1]
                    and len(query["files"]) == expected[2], f"unexpected recovery query: {name}")
            if expected[0] == "unknown":
                require(query["retry_effect"] is False, "unknown must never request effect replay")
            exported = work / (tag + name + "-reexport.json")
            call(prefix + [run_demo, "export", str(case), "--out", str(exported)])
            require(exported.stat().st_size <= 2 * 1024 * 1024, f"export exceeds the read bound: {name}")
            portable = work / ("portable evidence " + tag + name)
            portable.mkdir()
            names = ["selection.json", "anchor.json"] + (["status-policy.json"] if policy else [])
            for original in [exported] + [case / item for item in names]:
                shutil.copyfile(original, portable / original.name)
            arguments = [reader, str(portable / exported.name), "--selection", str(portable / "selection.json"),
                         "--anchor", str(portable / "anchor.json")]
            if policy:
                arguments += ["--policy", str(portable / "status-policy.json")]
            read = json.loads(call(prefix + arguments).stdout)
            require(read["verified"] is True and read["outcome"] == expected[0],
                    f"unexpected portable reader result: {name}")
            require(initial == state(), f"recovery changed acceptance or effects: {name}")
            return read

        recovery = {}
        for name in ("lost-response", "partial-effect", "revoked-before"):
            read = recheck(run / name, name, EXPECTED[name])
            recovery[name] = {"outcome": read["outcome"], "effects_unchanged": True}

        def saved(family, policy, names=None, expected_file="expected.json"):
            """Fixed public originals: the reader's whole answer must equal the stored bytes."""
            names = SAVED[family] if names is None else names
            for name in names:
                case = copied / family / name
                arguments = [reader, str(case / "evidence.json"), "--selection", str(case / "selection.json"),
                             "--anchor", str(case / "anchor.json")]
                if policy:
                    arguments += ["--policy", str(case / "status-policy.json")]
                require(call(prefix + arguments).stdout.rstrip("\n").encode() ==
                        (case / expected_file).read_bytes(), f"saved record reads differently: {family}/{name}")
            return len(names)

        report = {"saved_legacy_records": saved("fixtures/legacy-v1", False)}

        if legacy_archive is not None:
            report["legacy_archive"] = exchange(call, prefix, work, legacy_archive, copied, run, summary)

        migration_run = work / "migration run"
        migrate = [run_demo, "run", "--profile", MIGRATION, "--out", str(migration_run)]
        if ml_dsa_65 == "absent":
            refused = json.loads(call(prefix + migrate, expected=2).stdout)
            require(refused["error"] == "ml_dsa_65_unsupported" and not migration_run.exists(),
                    "a run without ML-DSA-65 must report that and create nothing")
            case = copied / "fixtures/status-migration-v1/overlap-both-signatures"
            unread = json.loads(call(prefix + [reader, str(case / "evidence.json"), "--selection",
                                               str(case / "selection.json"), "--anchor", str(case / "anchor.json"),
                                               "--policy", str(case / "status-policy.json")], expected=2).stdout)
            require(unread == {"verified": False, "error": "reader_algorithm_unsupported",
                               "algorithm": "ML-DSA-65"}, "replaying a recorded ML-DSA-65 match requires ML-DSA-65")
            confirmed = saved("fixtures/status-migration-v1", True, ("outage-before-offered-key",),
                              "expected-unsupported.json")
            report["status_migration"] = {"assessed": "capability absent", "new_stores_created": False,
                                          "saved_records_confirmed": confirmed}
        elif ml_dsa_65 == "required":
            report["status_migration"] = migration(call, prefix, work, copied, migration_run, manifest, recheck,
                                                   saved, legacy_archive)
        else:
            report["status_migration"] = {"assessed": "not assessed in this run"}

        require(before == snapshot(copied) == snapshot(source), "source files changed during verification")
        return {"status": "pass", "ml_dsa_65": ml_dsa_65, "environment": environment, **test_counts,
                "cli_scenarios": len(summary["results"]), "recovery": recovery, **report,
                "source_sha256": before, "source_unchanged": True,
                "fresh_venv_without_pip": True, "source_folder_contains_spaces": True,
                "scope": "synthetic single-provider sample; no external operator or general PKI verification"}


def migration(call, prefix, work, copied, run, manifest, recheck, saved, legacy_archive):
    """The status-migration profile from issuance to files, then fresh-process re-reads."""
    run_demo, reader = str(copied / "sample/run_demo.py"), str(copied / "sample/read_evidence.py")
    call(prefix + [run_demo, "run", "--profile", MIGRATION, "--out", str(run)])
    summary = json.loads((run / "SUMMARY.json").read_bytes())
    require(summary["test_keys_deleted"] is True and summary["environment"]["profile"] == MIGRATION and
            {row["scenario"] for row in summary["results"]} == set(EXPECTED_MIGRATION),
            "status-migration scenario inventory differs")
    require(all(manifest["files"][k] == v for k, v in summary["source_sha256"].items()),
            "status-migration source correspondence failed")
    for row in summary["results"]:
        outcome, accepted, files, steps = EXPECTED_MIGRATION[row["scenario"]]
        require((row["outcome"], row["accepted"], row["observed_files"]) == (outcome, accepted, files)
                and [tuple(step) for step in row["steps"]] == steps and row["reader_verified"] is True,
                f"unexpected status-migration result: {row}")
        case = run / row["scenario"]
        result = json.loads((case / "RESULT.json").read_bytes())
        require(result.get("steps_order") == "call_return_order" and
                [(step["action"], step["status"], step["reason"]) for step in result["steps"]] == steps,
                f"unexpected call return order in {row['scenario']}/RESULT.json")
        require(not list(case.rglob("*private*")) and b"PRIVATE KEY" not in (case / "evidence.json").read_bytes(),
                "private key material left in a case folder")
        wanted = {"first.txt": b"first synthetic effect\n", "second.txt": b"second synthetic effect\n"}
        observed = {p.name: p.read_bytes() for p in (case / "sandbox").iterdir()}
        require(len(observed) == files and all(wanted[k] == v for k, v in observed.items()),
                f"file contents differ from the selected operation: {row['scenario']}")
    reread = {}
    for name, reasons in REREAD.items():
        read = recheck(run / name, name, EXPECTED_MIGRATION[name][:3], policy=reasons is not None,
                       tag="migration ")
        require(reasons is None or (read["profile"] == MIGRATION and read["decision_reasons"] == reasons),
                f"reader recomputed other reasons: {name}")
        reread[name] = {"outcome": read["outcome"], "effects_unchanged": True}
    # A store or record of one profile is reported, never read, under the other profile.
    case = run / "overlap-both-signatures"
    mismatch = json.loads(call(prefix + [run_demo, "query", str(case), "--profile", LEGACY], expected=2).stdout)
    require(mismatch["error"] == "profile_mismatch" and mismatch["found_profile"] == MIGRATION,
            "store profile mismatch was not reported")
    unread = json.loads(call(prefix + [reader, str(case / "evidence.json"), "--selection",
                                       str(case / "selection.json"), "--anchor", str(case / "anchor.json")],
                             expected=2).stdout)
    require(unread["error"] == "profile_mismatch" and unread["evidence_profile"] == MIGRATION,
            "evidence profile mismatch was not reported")
    continued = work / "continued run"
    refused = json.loads(call(prefix + [run_demo, "run", "--profile", MIGRATION, "--out", str(continued),
                                        "--continue-from", str(case)], expected=2).stdout)
    require(refused["error"] == "store_continuation_unsupported" and not continued.exists(),
            "a continuation must be refused before a store is created")
    if legacy_archive is not None:
        # The earlier code must not mistake a store or record of the newer profile for its own.
        old = [str(legacy_archive / "sample/run_demo.py"), str(legacy_archive / "sample/read_evidence.py")]
        old_query = json.loads(call(prefix + [old[0], "query", str(case)], expected=2).stdout)
        require(old_query["error"] == "local_evidence_unavailable" and old_query["retry_effect"] is False,
                "the earlier code read a store of the newer profile")
        call(prefix + [old[1], str(case / "evidence.json"), "--selection", str(case / "selection.json"),
                       "--anchor", str(case / "anchor.json")], expected=1)
    return {"assessed": "ML-DSA-65 required", "cli_scenarios": len(summary["results"]), "recovery": reread,
            "saved_records_confirmed": saved("fixtures/status-migration-v1", True)}


def exchange(call, prefix, work, old, copied, new_run, new_summary):
    """Stores and exports of the original profile, exchanged with the sample at an earlier commit."""
    old = old.resolve()
    old_manifest = json.loads((old / "SOURCE-MANIFEST.json").read_bytes())
    require({k: v for k, v in snapshot(old).items() if k != "SOURCE-MANIFEST.json"} == old_manifest["files"],
            "the earlier distribution differs from its own manifest")
    # Another sample bundles this module at a pinned digest; it must stay byte-identical.
    require((old / "sample/contract.py").read_bytes() == (copied / "sample/contract.py").read_bytes(),
            "sample/contract.py differs from the earlier distribution")
    old_demo, old_reader = str(old / "sample/run_demo.py"), str(old / "sample/read_evidence.py")
    new_demo, new_reader = str(copied / "sample/run_demo.py"), str(copied / "sample/read_evidence.py")
    old_run = work / "earlier run"
    call(prefix + [old_demo, "run", "--out", str(old_run)])
    old_summary = json.loads((old_run / "SUMMARY.json").read_bytes())
    require({row["scenario"]: (row["outcome"], row["accepted"], row["observed_files"])
             for row in old_summary["results"]} == EXPECTED, "the earlier code gives other scenario results")

    def reasons(evidence):
        return [e["body"]["reason"] for e in json.loads(evidence.read_bytes())["events"] if e["kind"] == "decision"]

    for name, expected in EXPECTED.items():
        case, fresh = old_run / name, new_run / name
        arguments = ["--selection", str(case / "selection.json"), "--anchor", str(case / "anchor.json")]
        # The earlier store and export, read by this code under the earlier rules.
        query = json.loads(call(prefix + [new_demo, "query", str(case)],
                                expected=2 if expected[0] == "unknown" else 0).stdout)
        require((query["status"], query["accepted"], len(query["files"])) == expected,
                f"this code queries the earlier store differently: {name}")
        saved_result = json.loads((case / "RESULT.json").read_bytes())
        read = json.loads(call(prefix + [new_reader, str(case / "evidence.json")] + arguments).stdout)
        require(read == saved_result["reader"], f"this reader reads the earlier export differently: {name}")
        exported = work / ("earlier " + name + " reexport.json")
        call(prefix + [new_demo, "export", str(case), "--out", str(exported)])
        require(json.loads(exported.read_bytes()) == json.loads((case / "evidence.json").read_bytes()),
                f"this code exports the earlier store differently: {name}")
        # This code's store and export of the same profile, read by the earlier code.
        arguments = ["--selection", str(fresh / "selection.json"), "--anchor", str(fresh / "anchor.json")]
        old_read = json.loads(call(prefix + [old_reader, str(fresh / "evidence.json")] + arguments).stdout)
        require(old_read == json.loads((fresh / "RESULT.json").read_bytes())["reader"],
                f"the earlier reader reads this code's export differently: {name}")
        old_query = json.loads(call(prefix + [old_demo, "query", str(fresh)],
                                    expected=2 if expected[0] == "unknown" else 0).stdout)
        require((old_query["status"], old_query["accepted"], len(old_query["files"])) == expected,
                f"the earlier code queries this code's store differently: {name}")
        # Same refusal reasons, in the same order, from both versions.
        require(reasons(case / "evidence.json") == reasons(fresh / "evidence.json"),
                f"decision reasons differ between versions: {name}")
    saved_cases = SAVED["fixtures/legacy-v1"]
    for name in saved_cases:
        case = copied / "fixtures/legacy-v1" / name
        result = call(prefix + [old_reader, str(case / "evidence.json"), "--selection",
                                str(case / "selection.json"), "--anchor", str(case / "anchor.json")])
        require(result.stdout.rstrip("\n").encode() == (case / "expected.json").read_bytes(),
                f"earlier reader differs on the saved record: {name}")
    return {"scenarios_exchanged": len(EXPECTED), "saved_legacy_records_read_by_earlier_code": len(saved_cases),
            "contract_module_unchanged": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sample-root", type=Path, default=SAMPLE,
                        help="complete sample folder, including one extracted from a source archive")
    parser.add_argument("--ml-dsa-65", choices=("not-assessed", "required", "absent"), default="not-assessed",
                        help="what this run may conclude about the status-migration profile")
    parser.add_argument("--legacy-archive", type=Path,
                        help="extracted sample folder from an earlier commit, for exchange checks")
    args = parser.parse_args()
    print(json.dumps(check(args.sample_root.resolve(), args.ml_dsa_65,
                           args.legacy_archive.resolve() if args.legacy_archive else None), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

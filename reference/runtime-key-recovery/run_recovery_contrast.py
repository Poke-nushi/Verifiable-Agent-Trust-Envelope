"""Compare two ML-DSA-65 recoveries with the same operation and zero prior files."""
from __future__ import annotations

import argparse
from pathlib import Path
import tempfile

from run_pq_recovery import PqExample, inventory, permitted_files
from recovery import Trust, read_journal
from contract import VerificationUnavailable, decode, encode, exclusive_write, need, sha, unb64
from migration_fixture import IssuanceUnavailable
from read_migration_evidence import ReaderUnsupported
from status_migration import PQ, pq_capability


class WriteProbe:
    """Local test observations, separate from the portable receiver journal."""
    def __init__(self, receiver, fail=False):
        self.calls = self.completed = 0
        write = receiver._write_files

        def observed(operation):
            self.calls += 1
            if fail:
                raise OSError("synthetic interruption before the first file write")
            files = write(operation)
            self.completed += 1
            return files

        receiver._write_files = observed

    def result(self):
        return {"writer_calls": self.calls, "completed_writes": self.completed}


def one(output, case):
    need(case in ("refused", "accepted-unknown"), "unknown contrast case")
    output.mkdir(mode=0o700, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="vate-contrast-keys-") as key_dir:
        e = PqExample(output, Path(key_dir), "post-cutover")
        operation, steps = e.operation, {}

        def expect(name, result, outcome):
            need(result["outcome"] == outcome, f"{name}: expected {outcome}")
            steps[name] = result
            return result

        first = e.publish_status("runtime", "revoked" if case == "refused" else "active", 1)
        first_probe = WriteProbe(e.receiver, fail=True)
        initial = expect("initial", e.submit("runtime", operation),
                         "key_revoked" if case == "refused" else "accepted_effect_unknown")
        revoked = e.publish_status("runtime", "revoked", 2)
        expect("revocation", e.receiver.notify(revoked), "key_revoked")
        before, before_pin = e.export("before-recovery")
        previous = read_journal(before, e.trust, before_pin)
        revocation = previous["generations"][0]["revocation_sha256"]
        need(revocation == sha((first if case == "refused" else revoked).encode("ascii")),
             "first adopted revocation changed")
        sandbox = e.receiver.root / "sandbox"
        need(inventory(sandbox) == {}, "unexpected old-key files")
        need(first_probe.calls == (0 if case == "refused" else 1) and first_probe.completed == 0,
             "unexpected interruption boundary")
        e.restart()
        e.clock.value += 1
        e.publish_status("runtime", "active", 3)
        expect("later_active", e.submit("runtime", operation), "key_revoked")
        e.publish_status("replacement", "active", 1)
        expect("unregistered", e.submit("replacement", operation), "runtime_key_not_enrolled")
        old_permit = e.action_permit(e.receiver.challenge("operation"), "runtime", operation)
        if case == "refused":
            expect("later_revocation_approval", e.enroll(e.approve_replacement(sha(revoked.encode("ascii")))),
                   "recovery_approval_invalid")
        expect("register", e.enroll(e.approve_replacement(revocation)), "replacement_registered")
        need(inventory(sandbox) == {}, "registration wrote files")
        e.restart()
        probe = WriteProbe(e.receiver)
        expect("old_key", e.submit("runtime", operation), "key_revoked")
        expect("no_permit", e.submit("replacement", operation, permit=""), "action_permit_invalid")
        expect("old_permit", e.submit("replacement", operation, permit=old_permit), "action_permit_binding_mismatch")
        fresh = expect("fresh_permit", e.submit("replacement", operation),
                       "effect_observed" if case == "refused" else "operation_already_accepted")
        after_first = probe.result()
        e.restart()
        retry_probe = WriteProbe(e.receiver)
        e.clock.value += 1
        retry = expect("retry", e.submit("replacement", operation), "operation_already_accepted")
        journal, final_pin = e.export("journal")
        report = read_journal(journal, e.trust, final_pin, earlier=before_pin)
        op = report["operations"][operation["operation_key"]]
        receipt = fresh["receipt_sha256"] if case == "refused" else initial["receipt_sha256"]
        need(op["receipt_sha256"] == receipt and
             op["generation"] == (1 if case == "refused" else 0) and
             op["outcome"] == ("effect_observed" if case == "refused" else "accepted_effect_unknown"),
             "initial acceptance changed")
        # The retry response contains its own fresh admission receipt. Its digest
        # is deliberately distinct from the original acceptance's receipt.
        need(retry["receipt_sha256"] == sha(unb64(retry["admission_receipt"])) and
             retry["first_receipt_sha256"] == receipt and
             retry["receipt_sha256"] != receipt, "retry receipt confused with first acceptance")
        need(report["generations"][0] == previous["generations"][0], "old key changed")
        if case == "accepted-unknown":
            need(op == previous["operations"][operation["operation_key"]] and
                 fresh["first_receipt_sha256"] == receipt, "unknown result or first receipt changed")
        expected = permitted_files(operation) if case == "refused" else {}
        need(inventory(sandbox) == expected and after_first["completed_writes"] == (1 if expected else 0)
             and retry_probe.calls == 0, "duplicate or unexpected write")
        result = {"case": case, "operation": operation, "operation_sha256": sha(encode(operation)),
                  "steps": steps, "before": {**first_probe.result(), "files": 0},
                  "registration_files": 0, "after": {**after_first, "files": len(expected)},
                  "retry_writes": retry_probe.result(), "first_receipt_sha256": receipt,
                  "retry_receipt_sha256": retry["receipt_sha256"], "replay": report}
        exclusive_write(output / "RESULT.json", encode(result))
    return result


def run(output):
    if pq_capability() != "supported":
        raise ReaderUnsupported(PQ)
    output.mkdir(mode=0o700, exist_ok=False)
    results = {case: one(output / case, case) for case in ("refused", "accepted-unknown")}
    need(results["refused"]["operation"] == results["accepted-unknown"]["operation"], "operation differs")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = run(args.out)
    except ReaderUnsupported as exc:
        print(encode({"error": "algorithm_unsupported", "algorithm": str(exc)}).decode())
        return 2
    except (IssuanceUnavailable, VerificationUnavailable) as exc:
        print(encode({"error": "local_crypto_unavailable", "detail": str(exc)}).decode())
        return 2
    print(encode(result).decode())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

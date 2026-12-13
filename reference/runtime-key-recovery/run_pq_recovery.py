"""Recover a local file-writing agent across or after the ML-DSA-65 cutover."""
from __future__ import annotations

import argparse
from copy import deepcopy
from pathlib import Path
import tempfile
import uuid

from run_example import HISTORICAL, RESOURCE, RESUMED, Example, FixtureKeys
from recovery import AGENT, PQ_PROFILE, check_es256_scalars, key_hash, read_journal
from admission import make_policy
from contract import (VerificationUnavailable, b64, decode, encode, exclusive_write, need, openssl,
                      raw_to_der, safe_read, sha, unb64, url64)
from demo_contract import RUNTIME
from fixture import BASE, Clock, test_crypto
from migration_demo import one as run_status_scenario
from migration_fixture import IssuanceUnavailable, PqKeys
from predecessor import predecessor_pins
from read_migration_evidence import ReaderUnsupported
from status_migration import ES, PQ, pq_capability, public_key


class CutoverKeys(FixtureKeys):
    """Use the timeout-bound OpenSSL runner for both phases of ES256 fixture issuance."""

    def __init__(self, directory):
        try:
            super().__init__(directory / "es256", roles=("runtime", "authority", "untrusted"))
            for role, item in self.items.items():
                pem = item["public_key"].read_bytes()
                item["spki_sha256"] = "sha256:" + public_key(pem, ES)["value"]
                if role == "runtime":
                    # Keep the generated key separately from its archived representation.
                    self.runtime_pem = pem.decode("ascii")
        except (OSError, ValueError, VerificationUnavailable) as exc:
            raise IssuanceUnavailable("ES256 key generation is unavailable") from exc

    def sign(self, payload, role, typ, *, header=None, payload_raw=None):
        protected = header or {"alg": ES, "typ": typ, "kid": "test-key-label"}
        body = encode(payload) if payload_raw is None else payload_raw
        signing_input = (url64(encode(protected)) + "." + url64(body)).encode("ascii")
        private = self.items[role]["private_key"]
        try:
            with tempfile.TemporaryDirectory(prefix="vate-es256-sign-") as tmp:
                source = Path(tmp) / "input"
                source.write_bytes(signing_input)
                der = openssl("dgst", "-sha256", "-sign", private, source).stdout
            # The historical converter accepts some truncated or non-minimal integers.
            need(8 <= len(der) <= 72, "invalid ES256 DER size")
            signature = test_crypto.der_to_raw_ecdsa(der)
            check_es256_scalars(signature)
            need(raw_to_der(signature) == der, "invalid DER from ES256 signer")
        except (OSError, ValueError, IndexError, VerificationUnavailable) as exc:
            raise IssuanceUnavailable("ES256 signing is unavailable") from exc
        return signing_input + b"." + url64(signature).encode("ascii")


def _generate_predecessor(path, es, pq):
    """Only a locally generated run can report its own verifier outage here."""
    try:
        source = run_status_scenario(path, es, pq, "revocation-survives-cutover")
    except ValueError as exc:
        # The archived selection code reports a nonzero pkey exit this way.
        # Here both keys were just generated and checked by CutoverKeys.
        if exc.args != ("OpenSSL operation failed",):
            raise
        raise VerificationUnavailable("process_failed") from exc
    raw = safe_read(path / "evidence.json")
    need(sha(raw) == source["export_sha256"], "generated migration export changed")
    # A provider can successfully export a history in which it could not
    # verify a signature. That attempt did not establish a refusal.
    for event in decode(raw)["events"]:
        if event["kind"] == "verification_unavailable":
            raise VerificationUnavailable(next(iter(event["body"]["unavailable_checks"].values())))
    return raw, source["export_sha256"]


class PqExample(Example):
    """Local issuers; the receiver independently authenticates what they submit."""
    def __init__(self, output, key_dir, scenario):
        self.output, self.clock = output, Clock()
        roles = ["successor", "recovery", "permit", "replacement"]
        self.es = None
        if scenario == "cutover":
            self.es = CutoverKeys(key_dir)
        else:
            need(scenario == "post-cutover", "unknown recovery scenario")
            roles.append("runtime")
        self.pq = PqKeys(key_dir, roles)
        pins = originals = None
        if self.es is not None:
            # Run the original scenario and retain the provider's actual export checkpoint.
            # Both the old execution key and the new status issuer continue from that run.
            path = output / "status-migration"
            evidence, export_digest = _generate_predecessor(path, self.es, self.pq)
            selection, policy_raw, anchor = (safe_read(path / name) for name in
                                             ("selection.json", "status-policy.json", "anchor.json"))
            pins = predecessor_pins(selection, policy_raw, anchor, export_digest)
            originals = {"evidence": b64(evidence), "anchor": b64(anchor)}
            selected = decode(selection)
            scope = {k: selected[k] for k in ("receiver", "provider", "resource", "policy")}
            self.operation = decode(unb64(selected["authorization"]["effective"]))
            self.clock.value = BASE + 22
        else:
            policy = make_policy()
            policy["allowed_output_names"] = ["first.txt", "previous.txt", "second.txt"]
            scope = {"receiver": "example-receiver", "provider": "local-files", "resource": RESOURCE, "policy": policy}
            self.operation = RESUMED
        self.start({"profile": PQ_PROFILE, "lineage": str(uuid.uuid4()), "agent": AGENT, "runtime": RUNTIME,
                    **scope, "initial_key": self.pem("runtime"), "predecessor": pins,
                    "status_authority": self.pem("authority"), "permit_authority": self.pem("permit"),
                    "recovery_authority": self.pem("recovery")}, originals)

    def pem(self, role):
        if self.es is not None and role == "runtime":
            return self.es.runtime_pem
        return self.pq.items["successor" if role == "authority" else role]["public_pem"].decode("ascii")

    def key(self, role):
        return key_hash(self.pem(role), ES if self.es is not None and role == "runtime" else PQ)

    def sign(self, claims, role, purpose, *, kid="fixture-label"):
        if self.es is not None and role == "runtime":
            return self.es.sign(claims, role, purpose, header={"alg": ES, "typ": purpose, "kid": kid}).decode("ascii")
        role = "successor" if role == "authority" else role
        return self.pq.jws(encode(claims), role, purpose, kid=kid).decode("ascii")


def inventory(sandbox):
    return {str(p.relative_to(sandbox)): safe_read(p) for p in sandbox.glob("*/*")}


def permitted_files(operation):
    return {operation["operation_key"] + "/" + f["name"]: f["text"].encode("utf-8")
            for f in operation["target"]["files"]}


def run(output, scenario):
    if pq_capability() != "supported":
        raise ReaderUnsupported(PQ)
    output.mkdir(mode=0o700, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="vate-pq-recovery-keys-") as key_dir:
        example = PqExample(output, Path(key_dir), scenario)
        operation, steps = example.operation, {}

        def expect(name, result, outcome):
            need(result["outcome"] == outcome, f"{name}: expected {outcome}, observed {result['outcome']}")
            steps[name] = outcome

        if scenario == "post-cutover":
            example.publish_status("runtime", "active", 1)
            expect("historical_operation", example.submit("runtime", HISTORICAL), "effect_observed")
            revoked = example.publish_status("runtime", "revoked", 2)
            expect("record_revocation", example.receiver.notify(revoked), "key_revoked")
        before, first_pin = example.export("before-recovery")
        previous = read_journal(before, example.trust, first_pin)
        revocation = previous["generations"][0]["revocation_sha256"]
        old_files = inventory(example.receiver.root / "sandbox")
        need(old_files == (permitted_files(HISTORICAL) if scenario == "post-cutover" else {}),
             "unexpected files before recovery")
        example.restart()
        example.clock.value += 1
        example.publish_status("runtime", "active", 4)
        expect("old_key_after_restart", example.submit("runtime", operation), "key_revoked")
        grant = example.approve_replacement(revocation)
        expect("missing_replacement_status", example.enroll(grant), "status_unavailable")
        example.publish_status("replacement", "active", 1)
        expect("new_key_before_registration", example.submit("replacement", operation), "runtime_key_not_enrolled")
        expect("missing_approval", example.enroll(""), "recovery_approval_invalid")
        expect("wrong_possession", example.enroll(grant, signer="runtime"), "replacement_possession_invalid")
        old_permit = example.action_permit(example.receiver.challenge("operation"), "runtime", operation)
        expect("register_successor", example.enroll(grant), "replacement_registered")
        example.restart()
        expect("old_key_after_registration", example.submit("runtime", operation), "key_revoked")
        expect("no_operation_permit", example.submit("replacement", operation, permit=""), "action_permit_invalid")
        expect("old_operation_permit", example.submit("replacement", operation, permit=old_permit),
               "action_permit_binding_mismatch")
        if scenario == "cutover":
            revised = deepcopy(operation)
            revised["target"]["files"][0]["text"] += "Updated after recovery.\n"
            expect("changed_file_same_id", example.submit("replacement", revised), "predecessor_operation_mismatch")
        sandbox = example.receiver.root / "sandbox"
        need(inventory(sandbox) == old_files and not (sandbox / operation["operation_key"]).exists(),
             "refused request wrote output")
        expect("fresh_operation_permit", example.submit("replacement", operation), "effect_observed")
        example.restart()
        expect("retry", example.submit("replacement", operation), "operation_already_accepted")
        journal, final_pin = example.export("journal")
        replay = read_journal(journal, example.trust, final_pin, earlier=first_pin)
        expected = permitted_files(operation)
        need(inventory(sandbox) == {**old_files, **expected}, "files on disk differ from permitted operation")
        need(replay["generations"][0] == previous["generations"][0] and
             all(replay["operations"].get(key) == entry for key, entry in previous["operations"].items()) and
             replay["operations"][operation["operation_key"]]["generation"] == 1, "history changed across recovery")
        result = {"profile": PQ_PROFILE, "scenario": scenario, "steps": steps, "refused_requests_wrote_files": False,
                  "files_written_by_replacement": sorted(expected), "earlier_prefix_verified": True, "replay": replay}
        exclusive_write(output / "RESULT.json", encode(result))
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=("cutover", "post-cutover"))
    parser.add_argument("--out", type=Path, required=True, help="new output directory")
    args = parser.parse_args()
    try:
        result = run(args.out, args.scenario)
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

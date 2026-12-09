"""Run one local key recovery with disposable keys, a fixed clock, and actual file effects."""
from __future__ import annotations

import argparse
from pathlib import Path
import tempfile
import uuid

from receiver import Receiver
from recovery import (ACTION_PROOF, AGENT, ENROLL_PROOF, GRANT, PERMIT, PROFILE, STATUS, Trust,
                      approval_claims, encode, is_hash, key_hash, need, possession, read_journal, sha, timestamp)
from admission import make_permit, make_policy
from contract import exclusive_write, openssl
from demo_contract import ACTION, CONTRACT, RUNTIME
from fixture import Clock, Keys

RESOURCE = "urn:vate:demo:recovery-files"


def operation(operation_key, names):
    return {"contract": CONTRACT, "operation_key": operation_key, "action": ACTION,
            "target": {"resource": RESOURCE, "files": [{"name": name, "text": "Local result for " + name + "\n"}
                                                       for name in names]}}


HISTORICAL = operation("historical-work", ["previous.txt"])
RESUMED = operation("resumed-work", ["first.txt", "second.txt"])


class FixtureKeys(Keys):
    """Use the existing fixture signer with named-curve P-256 keys on both OpenSSL and LibreSSL."""
    def __init__(self, directory):
        directory.mkdir(mode=0o700)
        self.items = {}
        for role in ("runtime", "authority", "untrusted", "replacement", "recovery", "permit"):
            private = directory / (role + "-private.pem")
            public = directory / (role + "-public.pem")
            openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-pkeyopt", "ec_param_enc:named_curve", "-out", private)
            private.chmod(0o600)
            openssl("pkey", "-in", private, "-pubout", "-out", public)
            self.items[role] = {"private_key": private, "public_key": public}


class Example:
    """Fixture issuer and caller. Only the receiver can enroll keys or accept work."""
    def __init__(self, output, key_dir):
        self.output, self.clock = output, Clock()
        self.keys = FixtureKeys(key_dir)
        policy = make_policy()
        policy["allowed_output_names"] = ["first.txt", "previous.txt", "second.txt"]
        self.trust = Trust(encode({"profile": PROFILE, "lineage": str(uuid.uuid4()), "agent": AGENT,
                                   "runtime": RUNTIME, "receiver": "example-receiver", "provider": "local-files",
                                   "resource": RESOURCE, "policy": policy, "initial_key": self.pem("runtime"),
                                   "status_authority": self.pem("authority"), "permit_authority": self.pem("permit"),
                                   "recovery_authority": self.pem("recovery")}))
        self.receiver = Receiver.create(output / "receiver", self.trust, clock=self.clock)
        exclusive_write(output / "selection.json", self.trust.raw)
        exclusive_write(output / "store-anchor.json", encode(self.receiver.anchor))

    def pem(self, role):
        return self.keys.items[role]["public_key"].read_text("ascii")

    def key(self, role):
        return key_hash(self.pem(role))

    def sign(self, claims, role, purpose, *, kid="fixture-label"):
        return self.keys.sign(claims, role, purpose,
                              header={"alg": "ES256", "typ": purpose, "kid": kid}).decode("ascii")

    def restart(self):
        self.receiver = Receiver(self.receiver.root, self.trust, self.receiver.anchor, clock=self.clock)

    def notice(self, role, state, sequence, *, issuer="authority", **changes):
        claims = {"context": self.trust.digest, "runtime_key": self.key(role), "state": state,
                  "sequence": sequence, "issued_at": self.clock(), "expires_at": self.clock() + 60, **changes}
        return self.sign(claims, issuer, STATUS)

    def publish_status(self, role, state, sequence):
        raw = self.notice(role, state, sequence)
        (self.receiver.root / "status" / (self.key(role) + ".jws")).write_text(raw, encoding="ascii")
        return raw

    def approve_replacement(self, recorded_digest, nominee="replacement", *, issuer="recovery", **changes):
        need(is_hash(recorded_digest), "expected the receiver's revocation digest")
        claims = approval_claims(self.trust, self.receiver.anchor["store_id"], self.key("runtime"),
                                 self.key(nominee), recorded_digest, self.clock(), self.clock() + 60)
        return self.sign({**claims, **changes}, issuer, GRANT)

    def grant(self, revocation, nominee="replacement", *, issuer="recovery", **changes):
        """Issue a fixture approval for a supplied signed revocation."""
        return self.approve_replacement(sha(revocation.encode()), nominee, issuer=issuer, **changes)

    def enrollment_input(self, ticket, grant, nominee="replacement", *, signer=None):
        proof = self.sign(possession(ticket, self.key(nominee), grant_sha256=sha(grant.encode())),
                          signer or nominee, ENROLL_PROOF)
        return ticket["nonce"], grant, self.pem(nominee), proof

    def enroll(self, grant, nominee="replacement", *, signer=None):
        ticket = self.receiver.challenge("recovery")
        return self.receiver.recover(*self.enrollment_input(ticket, grant, nominee, signer=signer))

    def action_permit(self, ticket, role, op, *, issuer="permit", **changes):
        permit = make_permit(op, "permit-" + op["operation_key"], issued_at=timestamp(self.clock()))
        return self.sign({"context": self.trust.digest, "store_id": ticket["store_id"], "runtime_key": self.key(role),
                          "generation": ticket["generation"], "enrollment": ticket["enrollment"],
                          "permit": permit, **changes}, issuer, PERMIT)

    def submit_input(self, ticket, role, op, permit, *, signer=None):
        proof = self.sign(possession(ticket, self.key(role), operation_sha256=sha(encode(op)),
                                     permit_sha256=sha(permit.encode())), signer or role, ACTION_PROOF)
        return ticket["nonce"], op, permit, self.pem(role), proof

    def submit(self, role, op=RESUMED, *, permit=None, signer=None):
        ticket = self.receiver.challenge("operation")
        permit = self.action_permit(ticket, role, op) if permit is None else permit
        return self.receiver.submit(*self.submit_input(ticket, role, op, permit, signer=signer))

    def export(self, stem):
        path = self.output / (stem + ".jsonl")
        pin = self.receiver.export(path)
        exclusive_write(self.output / (stem + ".checkpoint.json"), encode(pin))
        return path, pin


def run(output):
    output.mkdir(mode=0o700, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="vate-recovery-fixture-") as key_dir:
        example = Example(output, Path(key_dir) / "keys")
        steps = {}

        def expect(name, result, outcome):
            need(result["outcome"] == outcome, f"{name}: expected {outcome}, observed {result['outcome']}")
            steps[name] = outcome

        example.publish_status("runtime", "active", 1)
        expect("historical_action", example.submit("runtime", HISTORICAL), "effect_observed")
        pending = example.receiver.challenge("operation")
        old_request = example.submit_input(pending, "runtime", RESUMED, example.action_permit(pending, "runtime", RESUMED))
        example.clock.value += 60
        revocation = example.publish_status("runtime", "revoked", 2)
        expect("first_revocation_on_expired_challenge", example.receiver.submit(*old_request), "challenge_unavailable")
        before, old_pin = example.export("before-recovery")
        old_report = read_journal(before, example.trust, old_pin)
        revocation_sha256 = old_report["generations"][0]["revocation_sha256"]
        need(revocation_sha256 == sha(revocation.encode("ascii")),
             "revocation missing from the pre-recovery checkpoint")

        example.restart()
        example.clock.value += 1
        example.publish_status("runtime", "active", 3)
        expect("old_key_with_new_active_notice", example.submit("runtime"), "key_revoked")
        expect("record_revocation", example.receiver.notify(revocation), "key_revoked")
        example.publish_status("replacement", "active", 1)
        expect("new_key_before_approval", example.submit("replacement"), "runtime_key_not_enrolled")
        ticket = example.receiver.challenge("operation")
        old_permit = example.action_permit(ticket, "runtime", RESUMED)
        grant = example.approve_replacement(revocation_sha256)
        example.publish_status("untrusted", "revoked", 1)
        candidate_grant = example.approve_replacement(revocation_sha256, "untrusted")
        expect("already_revoked_candidate", example.enroll(candidate_grant, "untrusted"),
               "replacement_key_ineligible")
        expect("approval_without_new_key_possession", example.enroll(grant, signer="runtime"),
               "replacement_possession_invalid")
        example.restart()
        expect("approve_and_prove_replacement", example.enroll(grant), "replacement_registered")
        example.restart()
        expect("old_key_after_recovery", example.submit("runtime"), "key_revoked")
        expect("registered_key_without_permit", example.submit("replacement", permit=""), "action_permit_invalid")
        expect("pre_recovery_permit", example.submit("replacement", permit=old_permit), "action_permit_binding_mismatch")
        sandbox = example.receiver.root / "sandbox"
        need(not (sandbox / RESUMED["operation_key"]).exists(), "refused request produced output")
        expect("replacement_with_fresh_permit", example.submit("replacement"), "effect_observed")
        expect("already_executed_before_recovery", example.submit("replacement", HISTORICAL),
               "operation_already_accepted")
        example.restart()
        expect("repeat_after_restart", example.submit("replacement"), "operation_already_accepted")
        journal, pin = example.export("journal")
        report = read_journal(journal, example.trust, pin, earlier=old_pin)
        history = HISTORICAL["operation_key"]
        need(report["operations"][history] == old_report["operations"][history], "historical receipt changed")
        observed = {folder.name: sorted(p.name for p in folder.iterdir()) for folder in sorted(sandbox.iterdir())}
        for op in (HISTORICAL, RESUMED):
            need(observed[op["operation_key"]] == [f["name"] for f in op["target"]["files"]],
                 "unexpected on-disk inventory")
        result = {"profile": PROFILE, "agent": AGENT, "steps": steps, "files_on_disk": observed,
                  "earlier_prefix_verified": True, "replay": report}
        exclusive_write(output / "RESULT.json", encode(result))
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new output directory")
    args = parser.parse_args()
    print(encode(run(args.out)).decode())

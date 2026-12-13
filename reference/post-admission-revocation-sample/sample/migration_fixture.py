"""Synthetic issuance for the migration profile. Temporary test keys only.

Plays the status authority (ES256 predecessor and ML-DSA-65 successor) and the
registrar against one receiver store. Requires an OpenSSL that can create
ML-DSA-65 keys; nothing here is used by the receiver's own checks.
"""
from __future__ import annotations

import os
from pathlib import Path
import tempfile

import contract
from contract import STATUS_TYP, b64, encode, sha, url64
from fixture import BASE, Case
from migration_provider import OFFERED_KEY_FILE, MigrationProvider, initialize
from profiles import MIGRATION_PROFILE
from provider import EvidenceCapacity
from status_migration import (ES, KEY_FORMAT, PQ, PQ_SIGNATURE_BYTES, REGISTRATION_OBJECT, REGISTRATION_PURPOSE,
                              REGISTRATION_TYP, STATUS_PURPOSE, key_label, pq_capability, public_key)

OVERLAP_FROM, PQ_REQUIRED_FROM = BASE + 10, BASE + 20


def ml_dsa_test_capability() -> str:
    """Check the selected OpenSSL against the mode requested for a migration test suite."""
    mode = os.environ.get("VATE_SAMPLE_ML_DSA_65", "")
    if mode not in ("", "required", "absent"):
        raise SystemExit("VATE_SAMPLE_ML_DSA_65 must be 'required' or 'absent' when set")
    try:
        actual = pq_capability()
    except contract.VerificationUnavailable as exc:
        raise SystemExit("Cannot determine ML-DSA-65 capability: " + exc.code) from exc
    if mode == "required" and actual != "supported":
        raise SystemExit("ML-DSA-65 is required for this run. The selected OpenSSL reports " + actual)
    if mode == "absent" and actual != "unsupported":
        raise SystemExit("This run requires an OpenSSL without ML-DSA-65. The selected OpenSSL reports " + actual)
    return actual


class IssuanceUnavailable(RuntimeError):
    """The local OpenSSL cannot create test keys or signatures."""


class PqKeys:
    def __init__(self, temporary_dir: Path, roles=("successor", "registrar", "other")):
        self.directory, self.items = temporary_dir, {}
        try:
            for role in roles:
                private = temporary_dir / ("test-" + role + "-ml-dsa-65-private.pem")
                contract.openssl("genpkey", "-algorithm", PQ, "-out", private)
                private.chmod(0o600)
                pem = contract.openssl("pkey", "-in", private, "-pubout").stdout
                self.items[role] = {"private_key": private, "public_pem": pem, "key": public_key(pem, PQ)}
        except (OSError, ValueError, contract.VerificationUnavailable) as exc:
            raise IssuanceUnavailable("ML-DSA-65 key generation is unavailable") from exc

    def sign(self, signing_input: bytes, role: str) -> bytes:
        """Pure ML-DSA-65 over the given bytes, empty context string (the OpenSSL default)."""
        try:
            with tempfile.TemporaryDirectory(prefix="to-sign-", dir=self.directory) as directory:
                target = Path(directory) / "input"
                target.write_bytes(signing_input)
                result = contract.openssl("pkeyutl", "-sign", "-rawin", "-inkey", self.items[role]["private_key"],
                                          "-in", target, check=False)
        except (OSError, contract.VerificationUnavailable) as exc:
            raise IssuanceUnavailable("ML-DSA-65 signing is unavailable") from exc
        if result.returncode != 0 or len(result.stdout) != PQ_SIGNATURE_BYTES:
            raise IssuanceUnavailable("ML-DSA-65 signing is unavailable")
        return result.stdout

    def jws(self, payload_raw: bytes, role: str, typ: str, *, kid=None) -> bytes:
        header = {"alg": PQ, "typ": typ, "kid": kid or key_label(self.items[role]["key"])}
        signing_input = (url64(encode(header)) + "." + url64(payload_raw)).encode("ascii")
        return signing_input + b"." + url64(self.sign(signing_input, role)).encode("ascii")


def general(*compacts: bytes) -> bytes:
    """Carry compact signatures over one identical payload as a general JWS JSON."""
    parts = [raw.decode("ascii").split(".") for raw in compacts]
    assert len({payload for _, payload, _ in parts}) == 1, "signatures must share one payload"
    return encode({"payload": parts[0][1],
                   "signatures": [{"protected": h, "signature": s} for h, _, s in parts]})


def signed_notice(case: Case, pq, algs=(ES,), *, es_role="authority", pq_role="successor", **overrides) -> bytes:
    """One status payload signed with each named algorithm; two signatures share the payload."""
    payload_raw = encode(case.status_payload(**overrides))
    compacts = [case.keys.sign(None, es_role, STATUS_TYP, payload_raw=payload_raw) if alg == ES
                else pq.jws(payload_raw, pq_role, STATUS_TYP) for alg in algs]
    return compacts[0] if len(compacts) == 1 else general(*compacts)


class MigrationCase(Case):
    """One receiver store of the migration profile and the roles that issue to it."""
    def __init__(self, path: Path, keys, pq: PqKeys, *, successor="preselected", overlap_rule="both",
                 overlap_from=OVERLAP_FROM, pq_required_from=PQ_REQUIRED_FROM,
                 predecessor_period=(BASE - 60, BASE + 3600), successor_period=(BASE - 60, BASE + 3600),
                 **kwargs):
        self.pq = pq
        self._policy_choice = (successor, overlap_rule, overlap_from, pq_required_from,
                               predecessor_period, successor_period)
        super().__init__(path, keys, **kwargs)

    def create(self, journal, hook):
        successor, rule, overlap_from, pq_required_from, old_period, new_period = self._policy_choice
        c = self.selection
        policy = {"profile": MIGRATION_PROFILE, "selection_sha256": sha(self.selection_raw),
                  "purpose": STATUS_PURPOSE,
                  "predecessor": {"key": {"alg": ES, "format": KEY_FORMAT,
                                          "value": c["authority_spki_sha256"].removeprefix("sha256:")},
                                  "not_before": old_period[0], "expires_at": old_period[1]},
                  "schedule": {"overlap_from": overlap_from, "pq_required_from": pq_required_from,
                               "overlap_rule": rule}}
        if successor == "preselected":
            item = self.pq.items["successor"]
            policy["successor"] = {"mode": "preselected", "key": item["key"], "public_pem": b64(item["public_pem"]),
                                   "not_before": new_period[0], "expires_at": new_period[1]}
        else:
            item = self.pq.items["registrar"]
            policy["successor"] = {"mode": "registrar", "registrar": {
                "key": item["key"], "public_pem": b64(item["public_pem"]), "purpose": REGISTRATION_PURPOSE}}
        self.policy = policy
        self.policy_raw = encode(policy)
        initialize(self.path, self.selection_raw, self.policy_raw, journal=journal)
        self.provider = MigrationProvider(self.path, clock=self.clock, hook=hook)

    def submit(self, **overrides):
        try:
            return super().submit(**overrides)
        except EvidenceCapacity as exc:  # The challenge itself could not be issued.
            return {"status": "unknown", "reason": str(exc), "next": "query",
                    "operation_key": self.provider.selection.operation["operation_key"]}

    def restart(self, **kwargs):
        """A new provider instance on the same store, as after a process restart."""
        self.provider = MigrationProvider(self.path, clock=self.clock, **kwargs)
        return self.provider

    def notice(self, algs=(ES,), **overrides) -> bytes:
        return signed_notice(self, self.pq, algs, **overrides)

    def deliver(self, raw: bytes, offered=None):
        """Place a notice, and optionally the signer's public key, at the local status source."""
        (self.path / "authority-status.jws").write_bytes(raw)
        key_file = self.path / OFFERED_KEY_FILE
        key_file.unlink(missing_ok=True)
        if offered is not None:
            key_file.write_bytes(offered)
        return raw

    def registration_claims(self, *, successor_role="successor", **overrides) -> dict:
        c = self.selection
        value = {"profile": MIGRATION_PROFILE, "object_type": REGISTRATION_OBJECT, "receiver": c["receiver"],
                 "provider": c["provider"], "issuer": c["authority"], "purpose": STATUS_PURPOSE,
                 "runtime": c["runtime"], "runtime_spki_sha256": c["runtime_spki_sha256"], "epoch": c["epoch"],
                 "predecessor": self.policy["predecessor"]["key"],
                 "successor": self.pq.items[successor_role]["key"],
                 "not_before": BASE, "expires_at": BASE + 3600}
        value.update(overrides)
        return value

    def registration(self, *, signer="registrar", **overrides) -> bytes:
        """A registration statement signed by ``signer`` (the registrar unless a test says otherwise)."""
        return self.pq.jws(encode(self.registration_claims(**overrides)), signer, REGISTRATION_TYP)

    def register(self, statement=None, *, offered_role="successor", **overrides):
        statement = statement or self.registration(**overrides)
        return self.provider.register(statement, self.pq.items[offered_role]["public_pem"])

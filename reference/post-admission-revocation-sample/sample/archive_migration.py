"""Authenticate the auditor's selected status signer and recover its historical grant."""
from archive_time import Missing, second
from contract import VerificationUnavailable, exact, need
from status_migration import (ES, PQ, Declined, check_registration, check_signatures, key_id,
                              key_label, parse_notice, public_key, registration_grant)


class MigrationIssuer:
    def __init__(self, settings):
        exact(settings, ("policy", "issuer_key", "registration"))
        self.policy_ref = settings["policy"]
        self.key = key_id(settings["issuer_key"])
        need(self.key["alg"] in (ES, PQ), "unknown archive issuer algorithm")
        self.spki = "sha256:" + self.key["value"]
        self.registration = settings["registration"]
        if self.registration is not None:
            exact(self.registration, ("statement", "public_key"))

    def signer_pem(self, policy, reference):
        if self.key["alg"] == ES or policy.mode == "preselected":
            signer = policy.predecessor if self.key["alg"] == ES else policy.successor
            need(self.key == signer["key"] and self.registration is None,
                 "signer differs from policy selection")
            return signer["pem"]
        if self.registration is None:
            raise Missing("successor_key_unselected")
        pem = reference(self.registration["public_key"])
        need(public_key(pem, PQ) == self.key and key_label(self.key) not in policy.reserved,
             "successor identity or role mismatch")
        return pem

    def authenticate(self, raw, policy, reference):
        notice = parse_notice(raw)
        pem = self.signer_pem(policy, reference)
        checks = check_signatures(notice, policy, [(self.key, pem)] if self.key["alg"] == PQ else [])
        row = next((check for check in checks if check["alg"] == self.key["alg"]), None)
        if row is None:
            raise Missing("selected_signature_missing")
        if row["result"] == "unsupported":
            raise Missing("signature_algorithm_unsupported")
        if row["result"] == "unavailable":
            raise VerificationUnavailable(row["unavailable"])
        need(row["result"] == "valid" and row["key"] == self.key, "selected signature did not verify")
        return notice, {"signature_key": self.key, "serialization": notice.serialization,
                        "signing_input_sha256": row["signing_input_sha256"], "status_policy_sha256": policy.sha256}

    def signing_authority(self, policy, reference, earliest, latest, generated_at):
        """The selected policy and any registrar approval must be available by the witness interval's start."""
        if second(self.policy_ref["known_at"]) > earliest:
            raise Missing("policy_not_established_at_signing")
        registered = None
        if self.registration is not None:
            statement_ref = self.registration["statement"]
            statement = reference(statement_ref)
            if second(statement_ref["known_at"]) > earliest:
                raise Missing("registration_not_established_at_signing")
            pem = self.signer_pem(policy, reference)
            try:
                claims = check_registration(policy, statement, pem)
            except Declined as exc:
                raise Missing(exc.reason) from exc
            registered = registration_grant(claims, statement, pem)
        grant = policy.grant_for(self.key, registered)
        need(grant is not None and grant["not_before"] <= generated_at < grant["expires_at"]
             and grant["not_before"] <= earliest <= latest < grant["expires_at"],
             "notice or signing interval outside issuer grant")
        result = {"source": grant["source"], "not_before": grant["not_before"], "expires_at": grant["expires_at"],
                  "status_policy_sha256": policy.sha256}
        if registered is not None:
            result["registration_sha256"] = self.registration["statement"]["sha256"]
        return result

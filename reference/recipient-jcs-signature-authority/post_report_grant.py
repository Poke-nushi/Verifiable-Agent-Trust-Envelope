"""Evaluate a receiver-selected exact grant for a signed post-execution report."""
import jcs_recipient_trial as jcs


def valid_binding(legacy, binding):
    if not legacy.exact(binding, ("type", "canonicalization", "preimage_profile", "digest")):
        return False
    digest = binding["digest"]
    return (binding["type"] == "profile_defined_digest"
            and legacy.text(binding["canonicalization"]) and legacy.text(binding["preimage_profile"])
            and legacy.exact(digest, ("alg", "value")) and digest["alg"] == "sha-256"
            and isinstance(digest["value"], str) and jcs.HEX.fullmatch(digest["value"]) is not None)


def validate_post_grants(legacy, grants, registered_keys):
    fields = {"issuer_id", "issuer_role", "receipt_kind", "key_sha256", "transaction_id", "runtime",
              "action_binding", "valid_from", "valid_until"}
    if not isinstance(grants, list) or len(grants) > 64:
        raise ValueError("grants must be an array of at most 64 entries")
    for index, grant in enumerate(grants):
        if not legacy.exact(grant, fields) or not all(legacy.text(grant[k]) for k in fields - {"action_binding"}):
            raise ValueError(f"grants[{index}] has invalid fields")
        if grant["receipt_kind"] != "post_execution" or grant["key_sha256"] not in registered_keys:
            raise ValueError(f"grants[{index}] needs a post_execution kind and a registered key_sha256")
        if not valid_binding(legacy, grant["action_binding"]):
            raise ValueError(f"grants[{index}].action_binding is invalid")
        try:
            start, end = (legacy.timestamp(grant[k]) for k in ("valid_from", "valid_until"))
        except ValueError as exc:
            raise ValueError(f"grants[{index}] needs UTC valid_from and valid_until") from exc
        if start >= end:
            raise ValueError(f"grants[{index}].valid_until must follow valid_from")


def assess_post_grant(trial, admission, post, proof, *, key_policy, grants, expected_binding):
    """Check record issuance. The caller separately checks linkage, claim and effect."""
    if not valid_binding(trial.legacy, expected_binding):
        raise ValueError("Expected the receiver's profile-defined action binding with a SHA-256 digest")
    try:
        _, keys, _ = trial.legacy.policy_from(key_policy)
    except trial.legacy.TrialError as exc:
        raise jcs.TrialError(exc.code, exc.detail) from exc
    validate_post_grants(trial.legacy, grants, keys)
    assessment = trial.assess(admission, post, admission_proof=None, post_proof=proof,
                              receiver_policy=key_policy)
    signature = assessment["signatures"]["post_execution"]
    if signature["status"] != "verified":
        return assessment, "signature_not_verified"
    try:
        receipt = trial.authority_record("post_execution", post)
        execution = receipt["execution"]
        binding = execution["action_binding"]
        if binding != expected_binding or execution["effective_request_hash"] != "sha-256:" + expected_binding["digest"]["value"]:
            return assessment, "action_binding_mismatch"
        context = {"issuer_id": receipt["issuer"]["id"], "issuer_role": receipt["issuer"]["role"],
                   "receipt_kind": receipt["receipt_type"], "key_sha256": signature["key_sha256"],
                   "transaction_id": execution["transaction_id"], "runtime": execution["runtime"],
                   "action_binding": binding}
        issued = trial.legacy.timestamp(receipt["issued_at"])
        if not all(trial.legacy.text(context[k]) for k in ("issuer_id", "issuer_role", "transaction_id", "runtime")):
            return assessment, "unsupported_post_context"
    except (trial.legacy.TrialError, KeyError, ValueError, TypeError):
        return assessment, "unsupported_post_context"
    evaluated = trial.legacy.timestamp(assessment["receiver_evaluation_time"])
    candidates = [grant for grant in grants if all(grant[key] == value for key, value in context.items())]
    if not candidates:
        return assessment, "no_matching_grant"
    for grant in candidates:
        start, end = (trial.legacy.timestamp(grant[name]) for name in ("valid_from", "valid_until"))
        if start <= issued <= evaluated < end:
            return assessment, "granted"
    return assessment, "outside_grant_time"

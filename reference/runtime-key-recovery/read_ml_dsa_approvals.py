"""Compare ML-DSA-65 replacement approvals against selected status originals.

Stop at the approval check. No challenge, registration or operation is consumed.
"""
import json
import sys

try:
    from read_status_sequence import MAX_INPUT, authenticate_original, file_ref, run_reader, selected_json
    from recovery import (GRANT, PQ, PQ_PROFILE, STATUS, Trust, _Decisions, exact,
                          integer, key_hash, need, safe_read, sha, token)
except (ImportError, OSError):
    if __name__ != "__main__":
        raise
    print(json.dumps({"verified": False, "error": "verification_unavailable", "reason": "reader_failed"}))
    sys.exit(2)


def selected_inputs(path):
    raw = safe_read(path, MAX_INPUT)
    request = selected_json(raw)
    exact(request, {"format", "selection", "store_id", "replacement", "notices", "approvals"})
    need(request["format"] == "vate-ml-dsa-65-approval-replay-1", "unexpected replay format")
    store_id = token(request["store_id"])
    selection = file_ref(path.parent, request["selection"])
    selected_json(selection)
    trust = Trust(selection)
    need(trust.profile == PQ_PROFILE and not trust.has_predecessor, "expected ML-DSA-65 only")
    new = key_hash(file_ref(path.parent, request["replacement"]).decode("ascii"), PQ)
    # Check even the last pin before invoking a verifier that may be unavailable.
    names, previous, entries = set(), 0, []
    for group in ("notices", "approvals"):
        items = request[group]
        need(isinstance(items, list) and 1 <= len(items) <= 64, "invalid replay list")
        for item in items:
            exact(item, {"id", "at", "original"} | ({"target"} if group == "notices" else set()))
            if group == "notices":
                need(item["target"] in ("old", "replacement"), "invalid status target")
            name = item["id"]
            need(isinstance(name, str) and name and name not in names, "invalid statement id")
            names.add(name)
            now = integer(item["at"])
            need(previous <= now, "unordered observations")
            previous = now
            entries.append((item, file_ref(path.parent, item["original"])))
    return sha(raw), trust, store_id, new, entries


def approval_outcome(decisions, old, new, claims, now):
    # Use the receiver's predicates in their original order, without granting a slot.
    revocations = decisions._revocations(old)
    if not revocations:
        return "confirmed_revocation_required"
    if new == old or new in decisions.trust.authorities or decisions._blocked(new, include_conflict=True):
        return "replacement_key_ineligible"
    if not decisions._approval_matches(old, new, revocations, claims, now):
        return "recovery_approval_invalid"
    return "approval_matches"


def replay(path):
    manifest, trust, store_id, new, entries = selected_inputs(path)
    data, old = trust.data, trust.initial
    decisions = _Decisions(trust)
    decisions.store_id = store_id
    observations, approvals = [], []
    for item, raw in entries:
        notice = "target" in item
        role = "status_authority" if notice else "recovery_authority"
        text, evidence = authenticate_original(raw, data[role], STATUS if notice else GRANT, PQ)
        row = {"id": item["id"], "at": item["at"], **evidence}
        claims = evidence["authenticated_payload"]
        if notice:
            row["target"] = item["target"]
            key = old if item["target"] == "old" else new
            row["outcome"] = decisions.status(text, claims, item["at"], key)
            observations.append(row)
        else:
            key = old
            row["outcome"] = approval_outcome(decisions, old, new, claims, item["at"])
            approvals.append(row)
        status = decisions.statuses.get(key)
        row["first_revocation_sha256"] = status.revoked_by if status else None
    return {"verified": True, "algorithm": PQ, "input_sha256": manifest,
            "scope": "selected-notices-and-approvals", "context_sha256": trust.digest,
            "store_id": store_id, "old_spki_sha256": old, "replacement_spki_sha256": new,
            "status_authority_spki_sha256": key_hash(data["status_authority"], PQ),
            "recovery_authority_spki_sha256": key_hash(data["recovery_authority"], PQ),
            "permit_authority_spki_sha256": key_hash(data["permit_authority"], PQ),
            "observations": observations, "approvals": approvals,
            "registration": "not_evaluated", "operation_authorization": "not_evaluated"}


if __name__ == "__main__":
    sys.exit(run_reader(replay, __doc__))

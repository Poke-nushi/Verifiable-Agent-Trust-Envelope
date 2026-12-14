"""Read the status-migration checkpoint that seeds a recovery journal."""
from revocation_sample import add_sample_path

add_sample_path()
from contract import decode, encode, exact, integer, need, sha, unb64
from read_migration_evidence import check_configuration, check_inputs, verify
from status_migration import ES, PQ, public_key

PREDECESSOR_PINS = {"evidence_sha256", "selection_sha256", "status_policy_sha256", "anchor_sha256"}
CUTOVER_EVENTS = frozenset({"initialized", "clock", "challenge", "consumed", "status", "decision"})
STRUCTURE_ONLY = "structure_only"
VERIFIED_REPLAY = "verified_replay"


def predecessor_pins(selection_raw, policy_raw, anchor_raw, export_sha256):
    """Use the receiver's own selection, policy, store anchor and retained export digest."""
    return {"evidence_sha256": export_sha256, "selection_sha256": sha(selection_raw),
            "status_policy_sha256": sha(policy_raw), "anchor_sha256": sha(anchor_raw)}


def cutover_inputs(bundle, opened_at):
    """Reject incompatible recorded history before using a signature verifier."""
    expected = "expected a conflict-free revoked predecessor with two refusals and no effects"
    need(bundle["registration"] is None, "cutover requires a preselected signer without registration")
    need(bundle["acceptance"] is None and bundle["native"] is None and bundle["file_bytes"] == {} and
         encode(bundle["observation"]) == encode({"status": "not_accepted", "accepted": False,
                                                  "files": [], "native": None}), expected)
    statuses, consumed, decisions = [], [], []
    last_checked = 0
    for event in bundle["events"]:
        exact(event, {"id", "kind", "body"})
        kind, body = event["kind"], event["body"]
        need(isinstance(kind, str) and isinstance(body, dict), "invalid predecessor event")
        need(kind in CUTOVER_EVENTS, "event outside the cutover scenario")
        if kind in ("challenge", "consumed", "decision"):
            need(isinstance(body.get("attempt_id"), str), "invalid predecessor attempt identifier")
        last_checked = max(last_checked, integer(body.get("checked_at", body.get("created", 0))))
        if kind == "status":
            statuses.append(body)
        elif kind == "consumed":
            consumed.append(body["attempt_id"])
        elif kind == "decision":
            need(body.get("reason") == "revoked", expected)
            decisions.append(body["attempt_id"])
        elif kind == "clock":
            need(body.get("clock_bad") is False, expected)
    # A challenge alone is not a submission. Every consumed attempt must
    # have its own completed refusal, even when the export has no effects.
    need(len(consumed) == len(decisions) == len(set(decisions)) == 2 and set(consumed) == set(decisions), expected)
    need([s.get("source") for s in statuses] == ["pull:" + attempt for attempt in decisions],
         "expected the two adopted status pulls")
    revoked, active = (s.get("assessment") for s in statuses)
    for assessment in (revoked, active):
        need(isinstance(assessment, dict) and isinstance(assessment.get("notice"), dict),
             "invalid predecessor status assessment")
        need(isinstance(assessment.get("signatures"), list), "invalid predecessor signature list")
    old_notice, new_notice = revoked["notice"], active["notice"]
    need(revoked.get("adopted") is True and revoked.get("satisfied") == [ES] and old_notice.get("state") == "revoked"
         and active.get("adopted") is True and active.get("phase") == "pq_required" and active.get("satisfied") == [PQ]
         and new_notice.get("state") == "active" and new_notice.get("fresh") is True
         and integer(new_notice.get("sequence")) > integer(old_notice.get("sequence")),
         "expected an ES256 revocation followed by a higher ML-DSA-65 active notice after cutover")
    need(encode(bundle["status_state"]) == encode({"sequence": new_notice["sequence"], "revoked": True,
                                                  "conflict": False}),
         "status summary differs from event originals")
    if opened_at is not None:
        need(opened_at >= last_checked, "recovery starts before predecessor checkpoint")
    return statuses, last_checked


def _predecessor_inputs(recovery_selection, originals, opened_at):
    """Check the selected bytes and narrow cutover scope before any signature work."""
    exact(originals, {"evidence", "anchor"})
    raw, anchor = unb64(originals["evidence"]), unb64(originals["anchor"])
    pins = recovery_selection["predecessor"]
    need(sha(raw) == pins["evidence_sha256"] and sha(anchor) == pins["anchor_sha256"],
         "different predecessor export or store anchor")
    bundle = decode(raw)
    need(isinstance(bundle, dict) and "selection" in bundle and "status_policy" in bundle,
         "invalid predecessor export")
    selection, policy = unb64(bundle["selection"]), unb64(bundle["status_policy"])
    need(sha(selection) == pins["selection_sha256"] and sha(policy) == pins["status_policy_sha256"],
         "different predecessor selection or status policy")
    # Reject mismatched receiver inputs before invoking a possibly unavailable
    # verifier. Only the full replay below can establish the predecessor.
    bundle, inputs = check_configuration(raw, selection, policy, anchor)
    selected = inputs.data
    auth, successor = selected["authorization"], decode(policy)["successor"]
    request = decode(unb64(auth.get("request")))
    scope = ("receiver", "provider", "runtime", "resource", "policy")
    initial = public_key(recovery_selection["initial_key"].encode("ascii"), ES)
    need(all(k in selected and encode(selected[k]) == encode(recovery_selection[k]) for k in scope)
         and isinstance(request, dict) and request.get("actor") == recovery_selection["agent"]
         and selected.get("runtime_spki_sha256") == "sha256:" + initial["value"],
         "predecessor belongs to another key, agent or receiver scope")
    need(successor.get("mode") == "preselected"
         and unb64(successor.get("public_pem")) == recovery_selection["status_authority"].encode("ascii"),
         "expected the selected post-cutover status authority")
    statuses, last_checked = cutover_inputs(bundle, opened_at)
    need(not any(row["result"] in ("unsupported", "unavailable")
                 for status in statuses for row in status["assessment"]["signatures"]
                 if isinstance(row, dict) and "result" in row), "unexpected predecessor tool observation")
    return (raw, selection, policy, anchor), statuses, last_checked


def _facts(raw, statuses, last_checked, *, verification):
    bundle = decode(raw)
    selected = decode(unb64(bundle["selection"]))
    auth = selected["authorization"]
    effective = unb64(auth["effective"])
    return {"verification": verification, "profile": bundle["profile"], "store_id": bundle["store_id"],
            "evidence_sha256": sha(raw),
            "runtime_key": selected["runtime_spki_sha256"].removeprefix("sha256:"),
            "revocation_sha256": statuses[0]["raw_sha256"], "later_active_sha256": statuses[1]["raw_sha256"],
            "admission_sha256": sha(unb64(auth["receipt"])),
            "operation_key": decode(effective)["operation_key"], "operation_sha256": sha(effective),
            "decision_reasons": [e["body"]["reason"] for e in bundle["events"] if e["kind"] == "decision"],
            "observed_files": len(bundle["file_bytes"]),
            "last_checked_at": last_checked}


def check_predecessor(recovery_selection, originals, *, opened_at=None):
    """Conditional facts for checking links only. No inherited authority."""
    args, statuses, last_checked = _predecessor_inputs(recovery_selection, originals, opened_at)
    check_inputs(*args)
    return _facts(args[0], statuses, last_checked, verification=STRUCTURE_ONLY)


def verify_predecessor(recovery_selection, originals, *, opened_at=None):
    """Only an authenticated replay may supply the receiver's inherited revocation."""
    args, statuses, last_checked = _predecessor_inputs(recovery_selection, originals, opened_at)
    report = verify(*args)
    need(report.get("verified") is True and report.get("raw_sha256") == sha(args[0]),
         "expected verified replay of the selected predecessor")
    registration = report.get("registration")
    need(isinstance(registration, dict) and registration.get("registered") is False
         and registration.get("outcomes") == [], "unexpected predecessor registration history")
    need(report["outcome"] == "not_accepted" and report["status"]["revoked"] and not report["status"]["conflict"]
         and report["decision_reasons"] == ["revoked", "revoked"] and not report["verification_unavailable"]
         and not report["provider_tool_observations"] and "clock" not in report and "history_closed" not in report,
         "expected a conflict-free revoked predecessor with two refusals and no effects")
    return _facts(args[0], statuses, last_checked, verification=VERIFIED_REPLAY)

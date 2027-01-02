"""Offline receiver review of VATE v0.3 receipts and the selected delivery prefix."""

from copy import deepcopy
from datetime import datetime, timedelta
from decimal import Decimal, localcontext
import importlib.util
import json
from pathlib import Path
import re
from typing import NamedTuple


def _proof_module():
    # Load the exact pinned .py, even with -I or a conflicting import path.
    path = Path(__file__).resolve().with_name("jcs_agile_stdlib.py")
    spec = importlib.util.spec_from_file_location("_vate_agile", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


jcs = _proof_module()
sha = jcs.sha
CONTRACT = "vate-recipient-workflow-v2"
ASSESSMENT = "vate-recipient-workflow-assessment-v2"
V1, V2 = "vate-recipient-workflow-eval-v1", "vate-recipient-workflow-eval-v2"
KINDS = ("admission", "post_execution")
HISTORY = "historical_integrity_failed"
HANDOFF = "handoff_or_lineage_unsatisfied"
LINKAGE = "receipt_or_effect_mismatch"
AUTHORITY = "signature_or_authority_unsatisfied"
MISSING = "missing_or_ambiguous_records"
WAIT = "awaiting_records"
SATISFIED = "all_selected_checks_satisfied"
DISPOSITIONS = (HISTORY, HANDOFF, LINKAGE, AUTHORITY, MISSING, WAIT, SATISFIED)
TRANSFER_ERRORS = ("PREDECESSOR_ALREADY_ACCEPTED", "UNSAFE_PREDECESSOR_HANDOFF",
                   "INVALID_REAUTHORIZATION_LINEAGE")
MAX_BYTES = 2 << 20
TIMESTAMP = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([01][0-9]|2[0-3]):([0-5][0-9]):([0-5][0-9])"
    r"(?:\.([0-9]{1,6}))?([Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)


def require(valid):
    if not valid:
        raise ValueError("SCHEMA_INVALID")


def exact(obj, fields, optional=""):
    names = set(fields.split())
    require(type(obj) is dict and names <= obj.keys() <= names.union(optional.split()))


def identifier(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", value))


def digest(value):
    require(type(value) is str and jcs.HEX.fullmatch(value))


def profile_hash(value):
    require(type(value) is str and re.fullmatch(r"sha-256:[a-f0-9]{64}", value))


def instant(value):
    m = TIMESTAMP.fullmatch(value) if type(value) is str else None
    require(m)
    local = datetime(*map(int, m.groups()[:6]), int((m[7] or "").ljust(6, "0")))
    zone = m[8]
    minutes = 0 if len(zone) == 1 else (int(zone[1:3]) * 60 + int(zone[4:])) * (-1 if zone[0] == "-" else 1)
    return local - datetime(1970, 1, 1) - timedelta(minutes=minutes)


def canonical_json_bytes(value):
    """VATE fixture basis. Only detached proofs use UTF-16 key order."""
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def report_sha256(value):
    return sha(canonical_json_bytes(value))


def decode(raw):
    require(type(raw) is bytes and len(raw) <= MAX_BYTES)
    try:
        return jcs.parse(raw)
    except ValueError as exc:
        raise ValueError("SCHEMA_INVALID") from exc


def expected_type(kind):
    return "urn:vate:jcs-detached-v2:" + kind


def check_context(ctx):
    exact(ctx, "transaction_id runtime action original_request_hash",
          "caller_accepted_effective_request_hash expected_admission_outcome reauthorization_lineage "
          "handoff_predecessor expected_effect_rules")
    for field in ("transaction_id", "runtime", "action"):
        identifier(ctx[field])
    profile_hash(ctx["original_request_hash"])
    if ctx.get("caller_accepted_effective_request_hash") is not None:
        profile_hash(ctx["caller_accepted_effective_request_hash"])
    if "expected_admission_outcome" in ctx:
        require(ctx["expected_admission_outcome"] in ("executable", "hold_for_new_permit"))
    if "reauthorization_lineage" in ctx:
        lineage = ctx["reauthorization_lineage"]
        exact(lineage, "held_operation_id fresh_permit_digest")
        identifier(lineage["held_operation_id"])
        digest(lineage["fresh_permit_digest"])
    if "handoff_predecessor" in ctx:
        fence = ctx["handoff_predecessor"]
        flags = ("clock_write_committed", "explicit_generation_excluded",
                 "all_intake_routes_closed_or_governed", "unmanaged_external_route_possible")
        exact(fence, "operator_id effective_expires_at slot_state persisted_clock_high " + " ".join(flags))
        identifier(fence["operator_id"])
        require(fence["slot_state"] in ("unclaimed", "claimed_in_progress", "completed_executed", "outcome_unknown"))
        instant(fence["effective_expires_at"])
        if fence["persisted_clock_high"] is not None:
            instant(fence["persisted_clock_high"])
        require(all(type(fence[key]) is bool for key in flags))
    if "expected_effect_rules" in ctx:
        rules = ctx["expected_effect_rules"]
        exact(rules, "required_state_transitions")
        transitions = rules["required_state_transitions"]
        require(type(transitions) is list and 1 <= len(transitions) <= 64)
        for item in transitions:
            exact(item, "target before after")
            require(all(type(v) is str and v for v in item.values()) and item["before"] != item["after"])


def check_policy(policy):
    exact(policy, "policy_id verification_keys grants algorithm_cutover")
    identifier(policy["policy_id"])
    keys = jcs.validate_keys(policy["verification_keys"])
    cutoff = policy["algorithm_cutover"]
    exact(cutoff, "admission_pq_required_from post_execution_pq_required_from")
    for at in cutoff.values():
        if at is not None:
            instant(at)
    grants = policy["grants"]
    require(type(grants) is list and len(grants) <= 64)
    for grant in grants:
        exact(grant, "grant_id issuer_id role record_kind key_sha256 allowed_algorithms "
              "operation_ids valid_from valid_until")
        for field in ("grant_id", "issuer_id", "role"):
            identifier(grant[field])
        kid = grant["key_sha256"]
        digest(kid)
        require(grant["record_kind"] in KINDS and kid in keys and grant["allowed_algorithms"] == [keys[kid][0]])
        ops = grant["operation_ids"]
        require(type(ops) is list and 1 <= len(ops) <= 64)
        for operation in ops:
            identifier(operation)
        require(len(set(ops)) == len(ops) and instant(grant["valid_from"]) < instant(grant["valid_until"]))
    require(len({g["grant_id"] for g in grants}) == len(grants))


def check_plan(plan, delivery_count):
    exact(plan, "revision review_set_id namespace evaluator_profile assessment_cutoff evaluation_time "
          "included_delivery_count inventory_state verifier_capabilities previous_report_sha256 requirements authority_policy",
          "revision_basis_digest")
    require(type(plan["revision"]) is int and plan["revision"] >= 1)
    count = plan["included_delivery_count"]
    require(type(count) is int and 0 <= count <= delivery_count)
    identifier(plan["review_set_id"])
    identifier(plan["namespace"])
    require(plan["evaluator_profile"] in (V1, V2))
    require(instant(plan["assessment_cutoff"]) <= instant(plan["evaluation_time"]))
    require(plan["inventory_state"] in ("closed", "partial", "unavailable"))
    for field in ("previous_report_sha256", "revision_basis_digest"):
        if plan.get(field) is not None:
            digest(plan[field])
    if plan["revision"] == 1:
        require("revision_basis_digest" in plan and plan["revision_basis_digest"] is None)

    requirements = plan["requirements"]
    require(type(requirements) is list and 1 <= len(requirements) <= 64)
    ids, pairs, subjects = set(), set(), set()
    for req in requirements:
        exact(req, "requirement_id operation_id record_kind expected_context obligation", "due_at waiver_digest")
        identifier(req["requirement_id"])
        identifier(req["operation_id"])
        kind = req["record_kind"]
        require(kind in KINDS)
        ctx = req["expected_context"]
        check_context(ctx)
        ids.add(req["requirement_id"])
        pairs.add((req["operation_id"], kind))
        subjects.add((kind, ctx["transaction_id"], ctx["runtime"]))
        obligation = req["obligation"]
        require(obligation in ("required", "waived_by_receiver", "undetermined"))
        require(obligation != "required" or "due_at" in req)
        if "due_at" in req:
            instant(req["due_at"])
        require(("waiver_digest" in req) == (obligation == "waived_by_receiver"))
        if "waiver_digest" in req:
            digest(req["waiver_digest"])
    require(len(ids) == len(pairs) == len(subjects) == len(requirements))

    caps = plan["verifier_capabilities"]
    exact(caps, "enabled_algorithms")
    enabled = caps["enabled_algorithms"]
    require(type(enabled) is list and all(a in jcs.ALGORITHMS for a in enabled) and len(set(enabled)) == len(enabled))
    check_policy(plan["authority_policy"])


# Kept local so the pinned two-file evaluator also works in isolation.
EVIDENCE_HINTS = {
    "admission_receipt": (),
    "admission_request": (),
    "agent_card": (),
    "attenuation_candidate": (),
    "delegated_payment_token": ("stripe_spt",),
    "did_document": (),
    "http_message_signature": (),
    "local_policy": (),
    "mission_permit": (),
    "oap_decision": ("oap_aport",),
    "oauth_access_token": ("mcp-oauth",),
    "oauth_transaction_token": ("mcp-oauth",),
    "oid4vp_presentation": (),
    "openid_subject": ("openid-connect",),
    "payment_authority": ("x402",),
    "payment_mandate": ("ap2", "ap2_human_not_present"),
    "payment_required_state": ("x402",),
    "policy_snapshot": (),
    "post_execution_receipt": (),
    "runtime_attestation": ("spiffe",),
    "runtime_disclosure": (),
    "signed_agent_card": (),
    "status_bundle": (),
    "ucp_checkout_session": ("ucp",),
    "vc_status": (),
    "verifiable_credential": ("oap_aport",),
    "web_bot_auth_signature": (),
}


def amount(value):
    require((type(value) is int and 0 <= value <= jcs.SAFE) or
            (type(value) is str and re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\Z", value)))
    return Decimal(value)


def check_limits(limits, *, effective=False):
    require(type(limits) is dict and (limits or not effective) and not {"max_amount_usd", "resource"}.intersection(limits))
    if "max_amount" in limits:
        cap = limits["max_amount"]
        strings(cap, "currency")
        require(re.fullmatch(r"[A-Z]{3}\Z", cap["currency"]))
        amount(cap["value"])
    if "tool_allowlist" in limits:
        tools = limits["tool_allowlist"]
        require(type(tools) is list and all(type(t) is str and t for t in tools))
    optional_strings(limits, "target_resource")
    if "approval" in limits:
        strings(limits["approval"], "mode")
        optional_strings(limits["approval"], "policy_ref")
    if "expires_at" in limits:
        instant(limits["expires_at"])


def descriptor(obj):
    require(type(obj) is dict and obj["alg"] == "sha-256")
    digest(obj["value"])


def strings(obj, fields):
    require(type(obj) is dict and all(type(obj[k]) is str and obj[k] for k in fields.split()))


def optional_strings(obj, fields):
    require(type(obj) is dict and all(type(obj[k]) is str and obj[k] for k in fields.split() if k in obj))


def check_action(obj):
    optional_strings(obj, "a2a_context_id a2a_task_id")
    if "action_binding" in obj:
        binding = obj["action_binding"]
        optional_strings(binding, "canonicalization preimage_profile uri")
        required = {"canonical_request_digest": "canonicalization", "profile_defined_digest": "preimage_profile",
                    "external_reference": "uri"}
        require(binding["type"] in required and required[binding["type"]] in binding)
        descriptor(binding["digest"])


def check_reason(obj):
    optional_strings(obj, "human_readable_summary source_status_ref source_evidence_ref")
    if "reason_visibility" in obj:
        require(obj["reason_visibility"] in ("disclosed", "opaque", "withheld"))
    if "reason_withheld" in obj:
        require(type(obj["reason_withheld"]) is bool)
        require(not obj["reason_withheld"] or obj.get("reason_visibility") in ("opaque", "withheld"))


def check_attenuation_path(path):
    require(path.startswith("/"))
    root, *segments = path[1:].split("/")
    require(root in {"approval", "constraints", "runtime", "target", "tools"})
    require(not re.search(r"[\x00-\x1f\x7f\u2028\u2029]|~(?![01])", path))
    # Neither JSON Pointer escape can decode to a character in these names.
    require(all(s not in {"", ".", "..", "__proto__", "prototype", "constructor"} for s in segments))


def check_receipt(r):
    require(type(r) is dict and r["version"] == "vate-0.3" and r["profile"] == "VATE-AL2-Verifier-Admission-v0.3")
    require(r["receipt_type"] in KINDS)
    strings(r, "receipt_id")
    if "proof" in r:
        proof = r["proof"]
        optional_strings(proof, "alg kid signature_ref")
        if "format" in proof:
            require(proof["format"] in ("detached_jws", "jwt", "vc_proof", "external", "none"))
    issued = instant(r["issued_at"])
    if r["receipt_type"] == "post_execution":
        strings(r["issuer"], "id role")
        optional_strings(r["issuer"], "key_id")
        require(r["issuer"]["role"] in ("runtime", "agent", "verifier", "broker"))
        link, execution, result = r["admission"], r["execution"], r["result"]
        strings(link, "receipt_id uri")
        require(link["decision"] in ("allow", "attenuate"))
        descriptor(link["digest"])
        strings(execution, "transaction_id runtime")
        check_action(execution)
        profile_hash(execution["effective_request_hash"])
        require(instant(execution["started_at"]) <= instant(execution["finished_at"]) <= issued)
        require(result["outcome"] in ("success", "partial_success", "failed", "cancelled"))
        profile_hash(result["output_hash"])
        effects, violations = result["side_effects"], result["policy_violations"]
        require(type(effects) is list and ("error" not in result or type(result["error"]) is dict))
        for effect in effects:
            optional_strings(effect, "tool tool_id name")
        require(type(violations) is list and all(type(v) is str and re.fullmatch(r"[a-z][a-z0-9_]*\Z", v)
                                                 for v in violations))
        return
    require(issued <= instant(r["expires_at"]))
    strings(r["verifier"], "id")
    optional_strings(r["verifier"], "key_id")
    strings(r["subject"], "principal actor runtime")
    strings(r["request"], "request_id transaction_id action")
    check_action(r["request"])
    profile_hash(r["request"]["input_hash"])
    check_limits(r["request"].get("constraints", {}))
    strings(r["policy"], "policy_id policy_version policy_ref")
    if "policy_snapshot" in r["policy"]:
        snapshot = r["policy"]["policy_snapshot"]
        strings(snapshot, "uri media_type")
        descriptor(snapshot["digest"])
    require(type(r["evidence"]) is list)
    for item in r["evidence"]:
        strings(item, "type uri")
        require(item["type"] in EVIDENCE_HINTS)
        if "protocol_hint" in item:
            require(item["protocol_hint"] in EVIDENCE_HINTS[item["type"]])
        descriptor(item["digest"])
        check = item["verification"]
        strings(check, "method")
        optional_strings(check, "status_result failure_reason")
        require(check["result"] in ("verified", "failed", "unknown", "stale", "unavailable"))
        instant(check["checked_at"])
    decision = r["decision"]
    require(decision["outcome"] in ("allow", "deny", "attenuate"))
    check_reason(decision)
    codes = decision["reason_codes"]
    require(type(codes) is list and all(type(v) is str and v for v in codes))
    require(("attenuation" in r) == (decision["outcome"] == "attenuate"))
    if "attenuation" in r:
        att = r["attenuation"]
        require(att["mode"] in ("narrow", "deny_if_not_accepted", "require_new_permit"))
        require(type(att["require_new_permit"]) is bool and
                (att["mode"] != "require_new_permit" or att["require_new_permit"]))
        profile_hash(att["original_request_hash"])
        profile_hash(att["effective_request_hash"])
        require(att["effective_request_hash"] != att["original_request_hash"])
        check_limits(att["effective_constraints"], effective=True)
        require(type(att["changes"]) is list and att["changes"])
        for change in att["changes"]:
            strings(change, "reason_code path")
            check_reason(change)
            require(change["reason_code"] in codes)
            # The strict JSON parser covers the unrestricted from/to values.
            require(change["op"] in ("add", "replace", "remove"))
            check_attenuation_path(change["path"])


def validate(bundle):
    try:
        if type(bundle) is bytes:
            archive = decode(bundle)
        else:
            jcs.domain(bundle)
            archive = deepcopy(bundle)
        return _validate_archive(archive)
    except (TypeError, KeyError, ValueError, RecursionError, OverflowError) as exc:
        raise ValueError("SCHEMA_INVALID") from exc


def _validate_archive(archive):
    exact(archive, "schema_version receiver_id objects deliveries prior_saved_reports current_revision")
    require(archive["schema_version"] == CONTRACT)
    identifier(archive["receiver_id"])
    objects, deliveries = archive["objects"], archive["deliveries"]
    require(type(objects) is dict and type(deliveries) is list and len(deliveries) <= 256)
    require(type(archive["prior_saved_reports"]) is list and len(archive["prior_saved_reports"]) <= 63)
    for saved in archive["prior_saved_reports"]:
        check_plan(saved["selection_snapshot"], len(deliveries))
    check_plan(archive["current_revision"], len(deliveries))
    for key, text in objects.items():
        digest(key)
        require(type(text) is str and sha(text.encode()) == key)
    receipts, events, slots = {}, set(), {}
    for event in deliveries:
        exact(event, "event_id entry_id received_at operation_id record_kind payload_sha256 proof_sha256")
        for field in ("event_id", "entry_id", "operation_id"):
            identifier(event[field])
        require(event["event_id"] not in events)
        events.add(event["event_id"])
        key, proof = event["payload_sha256"], event["proof_sha256"]
        require(key in objects and (proof is None or proof in objects))
        if key not in receipts:
            raw = objects[key].encode()
            require(len(raw) <= jcs.SOURCE_LIMIT)
            receipts[key] = jcs.parse(raw)
            check_receipt(receipts[key])
        receipt = receipts[key]
        require(event["record_kind"] == receipt["receipt_type"])
        if event["received_at"] is not None:
            require(instant(receipt["issued_at"]) <= instant(event["received_at"]))
        slot = event["entry_id"], event["record_kind"]
        identity = event["operation_id"], key, proof
        require(slots.setdefault(slot, identity) == identity)
    return archive, receipts


def authority(signature, receipt, operation, plan):
    if signature["status"] != "verified":
        return dict(status="not_assessed", reason="SIGNATURE_NOT_VERIFIED")
    issued, now = instant(receipt["issued_at"]), instant(plan["evaluation_time"])
    policy = plan["authority_policy"]
    kind, alg = receipt["receipt_type"], signature["claimed_alg"]
    cutover = policy["algorithm_cutover"][kind + "_pq_required_from"]
    if alg == "ES256" and cutover is not None and issued >= instant(cutover):
        return dict(status="denied", reason="ALG_NOT_ALLOWED")
    issuer, role = ((receipt["verifier"]["id"], "verifier") if kind == "admission"
                    else (receipt["issuer"]["id"], receipt["issuer"]["role"]))
    for g in policy["grants"]:
        if (g["issuer_id"] == issuer and g["role"] == role and g["record_kind"] == kind
                and g["key_sha256"] == signature["key_sha256"] and alg in g["allowed_algorithms"]
                and operation in g["operation_ids"] and instant(g["valid_from"]) <= issued <= now < instant(g["valid_until"])):
            return dict(status="authorized_under_policy", reason="AUTHORIZED_GRANT", grant_id=g["grant_id"])
    return dict(status="denied", reason="NO_MATCHING_GRANT")


def inventory(deliveries, plan):
    cutoff = instant(plan["assessment_cutoff"])
    included, undated, visible = {}, set(), []
    prefix = deliveries[:plan["included_delivery_count"]]
    for event in prefix:
        when = event["received_at"]
        if when is not None and instant(when) > cutoff:
            continue
        visible.append(event)
        key = event["operation_id"], event["record_kind"]
        if when is None:
            undated.add((key, event["entry_id"]))
            continue
        entries = included.setdefault(key, {})
        first = entries.get(event["entry_id"])
        if first is None or instant(when) < instant(first["received_at"]):
            entries[event["entry_id"]] = event
    unknown = {key for key, entry in undated if entry not in included.get(key, {})}
    return included, unknown, report_sha256(prefix), visible


def coverage(req, plan, candidates, unknown):
    if req["obligation"] == "waived_by_receiver":
        return "waived_by_receiver", "not_applicable", "RECEIVER_WAIVER"
    if req["obligation"] == "undetermined":
        return "unresolved", "not_assessed", "OBLIGATION_UNDETERMINED"
    if len(candidates) > 1:
        return "unresolved", "not_assessed", "AMBIGUOUS_CANDIDATES"
    if unknown:
        return "unresolved", "not_assessed", "UNKNOWN_ARRIVAL_TIME"
    due = instant(req["due_at"])
    timing = "not_assessed"
    if candidates:
        timing = "on_time" if instant(candidates[0]["received_at"]) <= due else "late"
    if plan["inventory_state"] != "closed":
        return "unresolved", timing, "INVENTORY_NOT_CLOSED"
    if candidates:
        return "present", timing, "RECORD_PRESENT"
    if instant(plan["assessment_cutoff"]) <= due:
        return "pending", "pending", "DUE_TIME_NOT_PASSED"
    return "missing", "missing", "REQUIRED_RECORD_MISSING"


class Record(NamedTuple):
    event_id: str | None
    receipt: dict | None
    signature: dict
    issuer_authority: dict

    @property
    def trusted(self):
        return (self.signature["status"] == "verified" and
                self.issuer_authority["status"] == "authorized_under_policy")


def check_record(req, plan, objects, receipts, event=None):
    source = proof = receipt = None
    if event:
        key = event["payload_sha256"]
        source, receipt = objects[key].encode(), receipts[key]
        if event["proof_sha256"] is not None:
            proof = objects[event["proof_sha256"]].encode()
    signature = jcs.verify_jcs_agile(source, proof, expected_type(req["record_kind"]),
                                     plan["authority_policy"]["verification_keys"],
                                     plan["verifier_capabilities"]["enabled_algorithms"])
    return Record(event and event["event_id"], receipt, signature,
                  authority(signature, receipt, req["operation_id"], plan))


def handoff(fence):
    if not fence:
        return None
    if fence["slot_state"] != "unclaimed":
        return "PREDECESSOR_ALREADY_ACCEPTED"
    expired = (fence["clock_write_committed"] and fence["persisted_clock_high"] is not None
               and instant(fence["persisted_clock_high"]) > instant(fence["effective_expires_at"]))
    if (fence["unmanaged_external_route_possible"] or not fence["all_intake_routes_closed_or_governed"]
            or not (expired or fence["explicit_generation_excluded"])):
        return "UNSAFE_PREDECESSOR_HANDOFF"
    return None


class Lineage:
    """Index all declared edges and visible posts, including waived rows."""

    def __init__(self, plan, visible, parents):
        self.parents = parents
        self.posted = {e["operation_id"] for e in visible if e["record_kind"] == "post_execution"}
        self.admissions = {}
        edges = {}
        for req in plan["requirements"]:
            op = req["operation_id"]
            if req["record_kind"] == "admission":
                self.admissions[op] = req
            line = req["expected_context"].get("reauthorization_lineage")
            if line:
                edges.setdefault(op, set()).add(line["held_operation_id"])

        # Both kinds can declare edges. Mark every path that reaches a cycle.
        active, cyclic = set(), {}

        def reaches_cycle(op):
            if op in active:
                return True
            if op not in cyclic:
                active.add(op)
                cyclic[op] = any(reaches_cycle(prev) for prev in edges.get(op, ()))
                active.remove(op)
            return cyclic[op]

        self.cyclic = {op for op in edges if reaches_cycle(op)}

    def valid(self, operation, admission, line):
        previous = line["held_operation_id"]
        held = self.parents.get(previous)
        if (previous == operation or operation in self.cyclic or previous in self.posted
                or previous not in self.admissions or not held or not held.trusted):
            return False
        prior = held.receipt
        context = self.admissions[previous]["expected_context"]
        fresh = line["fresh_permit_digest"]
        if (admission_reason(prior, context) != "ADMISSION_HELD_FOR_NEW_PERMIT"
                or instant(prior["issued_at"]) > instant(admission["issued_at"])
                or any(e["type"] == "mission_permit" and e["digest"]["value"] == fresh for e in prior["evidence"])):
            return False
        return any(e["type"] == "mission_permit" and e["digest"]["value"] == fresh
                   and e["verification"]["result"] == "verified"
                   and instant(e["verification"]["checked_at"]) <= instant(admission["issued_at"])
                   for e in admission["evidence"])


def admission_reason(a, ctx, post=False):
    request, att = a["request"], a.get("attenuation", {})
    if request["transaction_id"] != ctx["transaction_id"]:
        return "TRANSACTION_ID_MISMATCH"
    if a["subject"]["runtime"] != ctx["runtime"]:
        return "RUNTIME_MISMATCH"
    if request["action"] != ctx["action"]:
        return "ACTION_MISMATCH"
    original = ctx["original_request_hash"]
    if request["input_hash"] != original or (att and att["original_request_hash"] != original):
        return "ORIGINAL_REQUEST_HASH_MISMATCH"
    if a["decision"]["outcome"] == "deny":
        return "POST_EXEC_ADMISSION_DENIED" if post else "ADMISSION_DENIED"
    if att.get("require_new_permit"):
        return "POST_EXEC_ADMISSION_DENIED" if post else "ADMISSION_HELD_FOR_NEW_PERMIT"
    if ctx.get("expected_admission_outcome") == "hold_for_new_permit":
        return "ADMISSION_OUTCOME_MISMATCH"
    if (att.get("mode") == "deny_if_not_accepted"
            and ctx.get("caller_accepted_effective_request_hash") != att["effective_request_hash"]):
        return "CALLER_ACCEPTANCE_MISSING"
    return None


def within_limits(limits, effects):
    cap, tools = limits.get("max_amount"), limits.get("tool_allowlist")
    payments = []
    for effect in effects:
        if cap and "amount" in effect:
            paid = effect["amount"]
            if type(paid) is not dict or paid.get("currency") != cap["currency"]:
                return False
            try:
                payments.append(amount(paid.get("value")))
            except ValueError:
                return False
        if tools is not None:
            names = [effect[k] for k in ("tool", "tool_id", "name") if k in effect]
            if any(name not in tools for name in names):
                return False
    if not cap:
        return True
    # Each operand fits in one source. Allow both extremes of scale and carry.
    with localcontext() as context:
        context.prec = context.Emax = 2 * jcs.SOURCE_LIMIT + 8
        context.Emin = -context.prec
        return sum(payments) <= amount(cap["value"])


def effects_satisfied(rules, effects):
    if not rules:
        return True
    observed = set()
    for effect in effects:
        transitions = effect.get("state_transitions", [])
        if type(transitions) is not list:
            return False
        for t in transitions:
            if type(t) is not dict or not all(type(t.get(k)) is str for k in ("target", "before", "after")):
                return False
            observed.add((t["target"], t["before"], t["after"]))
    return all((r["target"], r["before"], r["after"]) in observed for r in rules["required_state_transitions"])


def post_reason(a, post, *rule_sets):
    link, execution, result = post["admission"], post["execution"], post["result"]
    if link["receipt_id"] != a["receipt_id"]:
        return "POST_EXEC_ADMISSION_ID_MISMATCH"
    if link["digest"]["value"] != report_sha256(a):
        return "POST_EXEC_ADMISSION_DIGEST_MISMATCH"
    if link["decision"] != a["decision"]["outcome"]:
        return "POST_EXEC_ADMISSION_DECISION_MISMATCH"
    if execution["transaction_id"] != a["request"]["transaction_id"]:
        return "POST_EXEC_TRANSACTION_MISMATCH"
    if execution["runtime"] != a["subject"]["runtime"]:
        return "POST_EXEC_RUNTIME_MISMATCH"
    att = a.get("attenuation", {})
    if execution["effective_request_hash"] != att.get("effective_request_hash", a["request"]["input_hash"]):
        return "POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH"
    limits = att.get("effective_constraints", a["request"].get("constraints", {}))
    expires = min(instant(a["expires_at"]), instant(limits.get("expires_at", a["expires_at"])))
    if instant(execution["started_at"]) < instant(a["issued_at"]):
        return "POST_EXEC_OUTSIDE_ADMISSION_WINDOW"
    if instant(execution["finished_at"]) > expires:
        return "POST_EXEC_ADMISSION_EXPIRED"
    if result["policy_violations"]:
        return "POST_EXEC_POLICY_VIOLATIONS"
    if not within_limits(limits, result["side_effects"]):
        return "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED"
    if not all(effects_satisfied(rules, result["side_effects"]) for rules in rule_sets):
        return "POST_EXEC_DERIVED_EFFECT_UNSATISFIED"
    return None


def linkage(req, record, lineage):
    operation, ctx = req["operation_id"], req["expected_context"]
    if req["obligation"] != "waived_by_receiver":
        fence = handoff(ctx.get("handoff_predecessor"))
        if fence:
            return "mismatch", fence
    if not record.receipt:
        return "not_assessed", "NO_SELECTED_RECORD"

    post = req["record_kind"] == "post_execution"
    parent = lineage.parents.get(operation) if post else record
    if not parent:
        return "not_assessed", "MISSING_ADMISSION_FOR_LINKAGE"
    a = parent.receipt
    parent_req = lineage.admissions[operation]
    base = parent_req["expected_context"]
    if post and parent_req["obligation"] != "waived_by_receiver":
        fence = handoff(base.get("handoff_predecessor"))
        if fence:
            return "mismatch", fence
    for context in (ctx, base) if post else (ctx,):
        line = context.get("reauthorization_lineage")
        if line and not lineage.valid(operation, a, line):
            return "mismatch", "INVALID_REAUTHORIZATION_LINEAGE"

    if not post:
        reason = admission_reason(a, ctx)
        if reason == "ADMISSION_HELD_FOR_NEW_PERMIT":
            if ctx.get("expected_admission_outcome") == "hold_for_new_permit":
                return "matched", reason
            return "mismatch", "ADMISSION_OUTCOME_MISMATCH"
    else:
        if not parent.trusted:
            return "not_assessed", "UNVERIFIED_ADMISSION_FOR_LINKAGE"
        reason = (admission_reason(a, base, True)
                  or admission_reason(a, {**base, **ctx}, True)
                  or post_reason(a, record.receipt, base.get("expected_effect_rules"), ctx.get("expected_effect_rules")))
    return ("mismatch", reason) if reason else ("matched", "LINKAGE_MATCHED")


def primary(row):
    if row["receipt_linkage"] == "mismatch" or row["linkage_reason"] == "UNVERIFIED_ADMISSION_FOR_LINKAGE":
        return row["linkage_reason"]
    if row["event_id"] is not None:
        if row["signature"]["status"] != "verified":
            return row["signature"]["reason"]
        if row["issuer_authority"]["status"] != "authorized_under_policy":
            return row["issuer_authority"]["reason"]
    if row["linkage_reason"] == "MISSING_ADMISSION_FOR_LINKAGE":
        return row["linkage_reason"]
    if row["timeliness"] == "late":
        return "RECORD_LATE"
    return row["coverage_reason"] if row["record_coverage"] != "present" else row["linkage_reason"]


def disposition(rows):
    if any(r["linkage_reason"] in TRANSFER_ERRORS for r in rows):
        return HANDOFF
    if any(r["receipt_linkage"] == "mismatch" for r in rows):
        return LINKAGE
    if any(r["linkage_reason"] == "UNVERIFIED_ADMISSION_FOR_LINKAGE"
           or (r["event_id"] is not None and (r["signature"]["status"] != "verified"
               or r["issuer_authority"]["status"] != "authorized_under_policy")) for r in rows):
        return AUTHORITY
    if any(r["record_coverage"] in ("missing", "unresolved") or r["timeliness"] == "late"
           or r["linkage_reason"] == "MISSING_ADMISSION_FOR_LINKAGE" for r in rows):
        return MISSING
    return WAIT if any(r["record_coverage"] == "pending" for r in rows) else SATISFIED


def revision_fault(plan, previous, index):
    if plan["revision"] != index or plan["previous_report_sha256"] != (report_sha256(previous) if previous else None):
        return "PREVIOUS_REPORT_CHAIN_BROKEN"
    if previous is None:
        return None
    old = previous["selection_snapshot"]
    if any(plan[k] != old[k] for k in ("review_set_id", "namespace")):
        return "PREVIOUS_REPORT_CHAIN_BROKEN"
    if not plan.get("revision_basis_digest"):
        return "REVISION_BASIS_REQUIRED"
    if instant(plan["assessment_cutoff"]) < instant(old["assessment_cutoff"]):
        return "REVISION_CUTOFF_REGRESSED"
    if instant(plan["evaluation_time"]) < instant(old["evaluation_time"]):
        return "REVISION_EVALUATION_TIME_REGRESSED"
    if plan["included_delivery_count"] < old["included_delivery_count"]:
        return "REVISION_DELIVERY_COUNT_REGRESSED"
    current = {r["requirement_id"]: r for r in plan["requirements"]}
    for prior in old["requirements"]:
        new = current.get(prior["requirement_id"])
        if not new or any(new[k] != prior[k] for k in ("operation_id", "record_kind", "expected_context")):
            return "REQUIREMENT_REMOVED"
    return None


def report(receiver_id, plan, prefix_hash, inventory_hash, rows, previous, count, fault, decision):
    old = previous["selection_snapshot"] if previous else {}
    return dict(schema_version=ASSESSMENT, receiver_id=receiver_id, selection_snapshot=plan,
                selection_sha256=sha(canonical_json_bytes(plan)), delivery_prefix_sha256=prefix_hash,
                inventory_sha256=inventory_hash,
                archive_integrity=dict(ok=fault is None, reason=fault or "VERIFIED"),
                history_summary=dict(
                    preserved_report_count=count,
                    evaluator_changed_from_previous=bool(old and old["evaluator_profile"] != plan["evaluator_profile"]),
                    policy_changed_from_previous=bool(old and old["authority_policy"] != plan["authority_policy"]),
                    previous_disposition=previous["review_disposition"] if previous else None),
                requirements=rows, review_disposition=HISTORY if fault else decision)


def evaluate(archive, receipts, plan, previous, count, fault):
    included, unknown, prefix_hash, visible = inventory(archive["deliveries"], plan)
    parents, selected, rows = {}, [], []
    for req in plan["requirements"]:
        op, kind = req["operation_id"], req["record_kind"]
        key = op, kind
        candidates = list(included.get(key, {}).values())
        event = candidates[0] if len(candidates) == 1 and key not in unknown else None
        record = check_record(req, plan, archive["objects"], receipts, event)
        if kind == "admission" and event:
            parents[op] = record
        if req["obligation"] == "waived_by_receiver":
            record = check_record(req, plan, archive["objects"], receipts)
        selected.append((req, record, coverage(req, plan, candidates, key in unknown)))
    lineage = Lineage(plan, visible, parents)
    for req, record, (state, timing, reason) in selected:
        link, why = linkage(req, record, lineage)
        row = dict(requirement_id=req["requirement_id"], event_id=record.event_id, signature=record.signature,
                   issuer_authority=record.issuer_authority, receipt_linkage=link, linkage_reason=why,
                   record_coverage=state, timeliness=timing, coverage_reason=reason)
        rows.append(dict(row, primary_reason=primary(row)))
    return report(archive["receiver_id"], plan, prefix_hash, report_sha256(visible), rows, previous, count, fault,
                  disposition(rows))


def assess_workflow(bundle):
    """Replay each frozen selection in order, then evaluate the current revision."""
    archive, receipts = validate(bundle)
    previous, count, fault = None, 0, None
    for saved in archive["prior_saved_reports"]:
        plan = saved["selection_snapshot"]
        fault = revision_fault(plan, previous, count + 1)
        if fault:
            break
        replay = evaluate(archive, receipts, plan, previous, count, None)
        if canonical_json_bytes(saved) != canonical_json_bytes(replay):
            fault = "HISTORICAL_REPORT_TAMPERED"
            break
        previous, count = saved, count + 1
    current = archive["current_revision"]
    fault = fault or revision_fault(current, previous, count + 1)
    return evaluate(archive, receipts, current, previous, count, fault)

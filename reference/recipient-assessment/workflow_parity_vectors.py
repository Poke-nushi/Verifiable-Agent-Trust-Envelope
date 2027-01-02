"""Generate live boundary cases for a second reader, using public test keys only."""
import base64
from copy import deepcopy
from functools import lru_cache
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
import secrets
import sys
from types import ModuleType

HERE = Path(__file__).resolve().parent
_PACKAGE = "_vate_workflow_" + sha256(str(HERE).encode()).hexdigest()[:16]
if _PACKAGE not in sys.modules:
    sys.modules[_PACKAGE] = ModuleType(_PACKAGE)
    sys.modules[_PACKAGE].__path__ = [str(HERE)]

fixtures = import_module(".run_workflow_examples", _PACKAGE)
reader = fixtures.reader
jcs = reader.jcs


def change_receipt(case, index, change):
    event = case["deliveries"][index]
    obj = json.loads(case["objects"][event["payload_sha256"]])
    change(obj)
    text = json.dumps(obj, ensure_ascii=False)
    event["payload_sha256"] = reader.sha(text.encode())
    case["objects"][event["payload_sha256"]] = text


# The scalars 1 and 2 are public synthetic test material. No real signing
# keys are read, generated for distribution, or accepted by this helper.
def fixture_key(kind):
    scalar = 1 if kind == "admission" else 2
    point = jcs.multiply(scalar)
    der = jcs.SPKI_PREFIX + b"".join(n.to_bytes(32, "big") for n in point)
    return scalar, dict(alg="ES256", key_sha256=jcs.sha(der), spki_der_base64=base64.b64encode(der).decode())


@lru_cache(maxsize=256)
def fixture_proof(kind, raw):
    scalar, key = fixture_key(kind)
    head = jcs.b64url(reader.canonical_json_bytes(dict(alg="ES256", kid=key["key_sha256"],
                                                     typ=reader.expected_type(kind))))
    data = head + b"." + jcs.b64url(jcs.canonicalize_jcs_json(raw))
    digest = int.from_bytes(sha256(data).digest(), "big")
    while True:
        nonce = secrets.randbelow(jcs.N - 1) + 1
        r = jcs.multiply(nonce)[0] % jcs.N
        s = (digest + r * scalar) * pow(nonce, -1, jcs.N) % jcs.N
        if r and s:
            return head + b".." + jcs.b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def resign(case):
    """Use the same two test grants and no cutover in every semantic control."""
    policy = case["current_revision"]["authority_policy"]
    policy["verification_keys"] = [fixture_key(kind)[1] for kind in reader.KINDS]
    policy["algorithm_cutover"] = dict.fromkeys(policy["algorithm_cutover"])
    policy["grants"] = [dict(g, operation_ids=["A", "B"], key_sha256=k["key_sha256"])
                        for g, k in zip(policy["grants"][:2], policy["verification_keys"])]
    originals, case["objects"] = case["objects"], {}
    parents = {}
    for event in case["deliveries"]:
        op, kind = event["operation_id"], event["record_kind"]
        receipt = json.loads(originals[event["payload_sha256"]])
        if kind == "admission":
            parents[op] = reader.report_sha256(receipt)
        elif op in parents:
            receipt["admission"]["digest"]["value"] = parents[op]
        raw = reader.canonical_json_bytes(receipt)
        proof = fixture_proof(kind, raw)
        for field, data in (("payload_sha256", raw), ("proof_sha256", proof)):
            event[field] = jcs.sha(data)
            case["objects"][event[field]] = data.decode()


def signed_cases(table):
    rows = []

    def add(name, key="W01", reason="LINKAGE_MATCHED", target="A-post_execution", *, invalid=False):
        case = deepcopy(table[key])
        rows.append(dict(name=name, input=case, signed=True, invalid=invalid, target=target, reason=reason))
        return case

    def successor(name):
        return add(name, "W02", "INVALID_REAUTHORIZATION_LINEAGE", "B-admission")

    def waive(req):
        req.update(obligation="waived_by_receiver", waiver_digest="f"*64)

    add("signed-control")
    add("signed-successor", "W02", target="B-admission")
    for field, value in [("transaction_id", "another"), ("action", "another"), ("runtime", "another"),
                         ("original_request_hash", "sha-256:" + "0"*64)]:
        req = successor("waived-held-" + field)["current_revision"]["requirements"][0]
        waive(req)
        req["expected_context"][field] = value
    waive(add("waived-held-control", "W02", target="B-admission")["current_revision"]["requirements"][0])
    successor("held-not-declared")["current_revision"]["requirements"].pop(0)
    for name, when in (("dated", "2027-01-01T10:27:00Z"), ("undated", None), ("future", "2027-01-01T10:46:00Z")):
        case = (add("held-post-future", "W02", target="B-admission") if name == "future" else successor("held-post-" + name))
        source = table["W01"]
        post = dict(source["deliveries"][1], received_at=when, entry_id="held-post", event_id="held-post")
        case["objects"][post["payload_sha256"]] = source["objects"][post["payload_sha256"]]
        case["deliveries"].append(post)
        case["current_revision"]["included_delivery_count"] += 1

    # With A waived the reverse edge is the only change to the valid control.
    case = successor("two-operation-cycle")
    first = case["current_revision"]["requirements"][0]
    waive(first)
    first["expected_context"]["reauthorization_lineage"] = dict(held_operation_id="B", fresh_permit_digest="a"*64)
    successor("signed-self")["current_revision"]["requirements"][2]["expected_context"]["reauthorization_lineage"]["held_operation_id"] = "B"
    for field, value in (("result", "unknown"), ("checked_at", "2027-01-01T10:21:00.000001Z")):
        change_receipt(successor("permit-" + field), 1, lambda r: r["evidence"][0]["verification"].update({field: value}))
    case = successor("held-reused-permit")
    line = case["current_revision"]["requirements"][2]["expected_context"]["reauthorization_lineage"]
    change_receipt(case, 0, lambda r: r["evidence"][0]["digest"].update(value=line["fresh_permit_digest"]))
    # Keep both arrivals, expiry and the permit check valid across the issuance boundary.
    def early_successor(receipt):
        receipt["issued_at"] = "2027-01-01T10:05:00Z"
        receipt["evidence"][0]["verification"]["checked_at"] = receipt["issued_at"]

    change_receipt(add("held-issued-equal", "W02", target="B-admission"), 1, early_successor)
    case = successor("held-issued-later")
    change_receipt(case, 1, early_successor)
    change_receipt(case, 0, lambda r: r.update(issued_at="2027-01-01T10:05:00.000001Z"))
    case = add("post-lineage-before-parent-action", "W02", "INVALID_REAUTHORIZATION_LINEAGE", "B-post_execution")
    reqs = case["current_revision"]["requirements"]
    reqs[2]["expected_context"]["action"] = "other"
    reqs[3]["expected_context"]["reauthorization_lineage"] = dict(held_operation_id="A", fresh_permit_digest="0"*64)

    fence = table["W02"]["current_revision"]["requirements"][2]["expected_context"]["handoff_predecessor"]
    for state, reason in (("completed_executed", "PREDECESSOR_ALREADY_ACCEPTED"), ("unclaimed", "UNSAFE_PREDECESSOR_HANDOFF")):
        for defect in ("missing", "parent-action"):
            case = add("post-fence-" + state + "-" + defect, reason=reason)
            plan = case["current_revision"]
            plan["requirements"][1]["expected_context"]["handoff_predecessor"] = dict(
                fence, slot_state=state, clock_write_committed=state != "unclaimed")
            if defect == "missing":
                plan["included_delivery_count"] = 1
            else:
                plan["requirements"][0]["expected_context"]["action"] = "other"
    case = add("waived-fence")
    req = case["current_revision"]["requirements"][0]
    waive(req)
    req["expected_context"]["handoff_predecessor"] = dict(fence, slot_state="claimed_in_progress")

    for field in ("tool", "tool_id", "name"):
        case = add("signed-" + field, reason="POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED")
        change_receipt(case, 1, lambda p: p["result"]["side_effects"][0].update({field: "wire"}))
    case = add("signed-id", reason="POST_EXEC_ADMISSION_ID_MISMATCH")
    change_receipt(case, 1, lambda p: p["admission"].update(receipt_id="other"))
    for time, expected in (("10:24:59.999999", "POST_EXEC_ADMISSION_EXPIRED"), ("10:25:00", "LINKAGE_MATCHED")):
        case = add("constraint-expiry-" + time, reason=expected)
        change_receipt(case, 0, lambda r: r["attenuation"]["effective_constraints"].update(expires_at="2027-01-01T"+time+"Z"))
    for cap, expected in ((25, "LINKAGE_MATCHED"), ("24.499999999", "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED"),
                          ("123456789012345678901.123456789", "LINKAGE_MATCHED")):
        case = add("cap-" + str(cap), reason=expected)
        change_receipt(case, 0, lambda r: r["attenuation"]["effective_constraints"]["max_amount"].update(value=cap))
    for last, expected in (("0", "LINKAGE_MATCHED"), ("1", "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED")):
        def split_payment(post):
            effects = post["result"]["side_effects"]
            effects[0]["amount"]["value"] = "24.123456789012345678901234567890"
            effects.append(dict(amount=dict(currency="USD", value="0.87654321098765432109876543211" + last)))
        change_receipt(add("sum-25-plus-" + last + "e-30", reason=expected), 1, split_payment)
    case = add("malformed-extra-transition", reason="POST_EXEC_DERIVED_EFFECT_UNSATISFIED")
    change_receipt(case, 1, lambda p: p["result"]["side_effects"][0]["state_transitions"].append(
        dict(target="order-A", before="pending")))
    case = add("unexpected-hold", "W02", "ADMISSION_OUTCOME_MISMATCH", "A-admission")
    case["current_revision"]["requirements"][0]["expected_context"]["expected_admission_outcome"] = "executable"

    digest = dict(alg="sha-256", value="a"*64)
    binding = dict(type="external_reference", uri="urn:action", digest=digest)
    case = add("optional-fields")
    def optional(r):
        r["request"]["action_binding"] = binding
        r["decision"].update(reason_visibility="opaque", reason_withheld=True)
        r["policy"]["policy_snapshot"] = dict(uri="urn:p", media_type="application/json", digest=digest)
        r["evidence"][0].update(type="payment_mandate", protocol_hint="ap2")
        r["attenuation"]["effective_constraints"].update(target_resource="order", approval=dict(mode="local"))
    change_receipt(case, 0, optional)
    change_receipt(case, 1, lambda r: r["execution"].update(action_binding=binding))
    for path in ("/approval", "/tools/a~0b/~1/~01"):
        change_receipt(add("pointer-" + path), 0, lambda r: r["attenuation"]["changes"][0].update(path=path))
    # One malformed defined member per scenario, with an otherwise valid
    # signature and a refreshed admission reference even on rejected inputs.
    limits, change = "attenuation.effective_constraints.", "attenuation.changes.0."
    for field, value in [
        ("attenuation.effective_request_hash", table["W01"]["current_revision"]["requirements"][0]["expected_context"]["original_request_hash"]),
        (change+"reason_code", "unlisted"), (change+"path", "/constraints\n"), (change+"path", "/tools/a\n"),
        *((change+"path", path) for path in (
            "/constraints/", "/constraints//limit", "/tools/bad~2", "/tools/bad~", "/approval/..", "/target/.",
            "/target/\tname", "/runtime/\u0000x", "/runtime/a\u2028b", "/runtime/a\u2029b", "/tools/\x7f",
            "/target/__proto__", "/target/prototype", "/target/constructor", "/toolshed/name",
        )),
        (change+"reason_visibility", "secret"), (change+"reason_withheld", True), (change+"source_status_ref", ""),
        (change+"source_evidence_ref", 42), ("decision.outcome", "allow"), ("decision.reason_withheld", True),
        ("decision.reason_withheld", 1), ("decision.human_readable_summary", ""),
        ("decision.reason_visibility", "other"), ("verifier.key_id", None),
        ("request.a2a_task_id", False), ("request.action_binding", dict(type="canonical_request_digest", digest=digest)),
        ("policy.policy_snapshot", dict(uri="urn:p", media_type="", digest=digest)), ("policy.policy_ref", ""),
        ("proof", dict(format="other")), ("proof", dict(kid="")), ("proof", []),
        ("evidence.0.type", "unknown"), ("evidence.0.protocol_hint", "ap2"),
        ("evidence.0.verification.status_result", []), ("evidence.0.verification.failure_reason", ""),
        ("evidence.0.verification.checked_at", "2027-02-29T00:00:00Z"), ("evidence.0.digest.alg", "sha-1"),
        (limits+"approval", "required"), (limits+"approval", {}), (limits+"approval", dict(mode="")),
        (limits+"approval", dict(mode="required", policy_ref="")),
        (limits+"target_resource", 1), (limits+"max_amount_usd", 1), (limits+"resource", "x"),
        ("attenuation.effective_constraints", {}), (limits+"tool_allowlist", [""]),
        (limits+"expires_at", "2027-01-01"), (limits+"max_amount.currency", "USD\n"),
        (limits+"max_amount.value", "25\n"), (limits+"max_amount.value", "01"), (limits+"max_amount.value", -1),
        ("issuer.key_id", ""), ("execution.action_binding", dict(type="profile_defined_digest", digest=digest)),
        ("execution.a2a_context_id", ""), ("result.error", "oops"), ("result.policy_violations", ["bad\n"]),
        ("result.side_effects.0.tool_id", False), ("result.side_effects.0.tool", ""), ("result.side_effects.0.name", 1),
    ]:
        def mutate(receipt):
            parent = receipt
            *path, key = field.split(".")
            for part in path:
                parent = parent[int(part) if part.isdigit() else part]
            parent[key] = value
        index = int(field.split(".")[0] in ("result", "execution", "issuer"))
        change_receipt(add("invalid-" + field + "-" + str(len(rows)), invalid=True), index, mutate)
    for path in ("decision", "change"):
        def withheld(receipt):
            target = receipt["decision"] if path == "decision" else receipt["attenuation"]["changes"][0]
            target.update(reason_withheld=True, reason_visibility="disclosed")
        change_receipt(add("disclosed-" + path, invalid=True), 0, withheld)

    for row in rows:
        resign(row["input"])
    return rows


def cases():
    table = fixtures.scenarios()["cases"]
    valid, invalid = [], []

    def add(name, key="W01", *, reject=False):
        case = deepcopy(table[key])
        (invalid if reject else valid).append(dict(name=name, input=case))
        return case

    def plan(name, key="W01", **kwargs):
        return add(name, key, **kwargs)["current_revision"]

    for state in ("partial", "unavailable"):
        plan(state)["inventory_state"] = state
    for count in (0, 1):
        plan("prefix-" + str(count))["included_delivery_count"] = count
    plan("undetermined")["requirements"][0]["obligation"] = "undetermined"
    plan("late")["requirements"][1]["due_at"] = "2027-01-01T10:26:59.999999Z"
    plan("inclusive-deadline")["requirements"][1]["due_at"] = "2027-01-01T10:27:00Z"
    plan("inclusive-cutoff", "W13")["assessment_cutoff"] = "2027-01-01T10:40:00Z"
    plan("equal-time-offset")["assessment_cutoff"] = "2027-01-01T19:45:00.0+09:00"
    plan("grant-end")["authority_policy"]["grants"][0]["valid_until"] = "2027-01-01T10:45:00Z"
    plan("grant-start")["authority_policy"]["grants"][0]["valid_from"] = "2027-01-01T10:05:00.1Z"
    plan("grant-operation")["authority_policy"]["grants"][0]["operation_ids"] = ["B"]
    plan("cutover-equality")["authority_policy"]["algorithm_cutover"]["admission_pq_required_from"] = "2027-01-01T10:05:00Z"
    waived = plan("waived-ungranted")
    waived["requirements"][0].update(obligation="waived_by_receiver", waiver_digest="a"*64)
    waived["authority_policy"]["grants"].pop(0)
    reqs = plan("waived-parent-effect")["requirements"]
    reqs[0].update(obligation="waived_by_receiver", waiver_digest="a"*64)
    reqs[0]["expected_context"]["expected_effect_rules"] = dict(
        required_state_transitions=[dict(target="another-order", before="pending", after="purchased")])
    plan("pending-parent", "W14")["included_delivery_count"] = 0
    add("unknown")["deliveries"][1]["received_at"] = None
    orphan = add("no-parent")
    orphan["deliveries"].pop(0)
    orphan["current_revision"]["included_delivery_count"] = 1
    for repeated in (True, False):
        case = add("redelivery" if repeated else "ambiguous")
        case["deliveries"].append(dict(case["deliveries"][0], event_id="repeat",
                                       entry_id="entry-A" if repeated else "other"))
        case["current_revision"]["included_delivery_count"] += 1
    for name, changes in (
        ("clock-not-committed", dict(clock_write_committed=False)),
        ("explicit", dict(explicit_generation_excluded=True, persisted_clock_high=None, clock_write_committed=False)),
        ("open-route", dict(all_intake_routes_closed_or_governed=False)),
        ("unmanaged", dict(explicit_generation_excluded=True, unmanaged_external_route_possible=True)),
        ("unknown-outcome", dict(slot_state="outcome_unknown")),
        ("clock-microsecond", dict(persisted_clock_high="2027-01-01T10:15:00.000001Z")),
    ):
        plan(name, "W02")["requirements"][2]["expected_context"]["handoff_predecessor"].update(changes)
    plan("lineage-self", "W02")["requirements"][2]["expected_context"]["reauthorization_lineage"]["held_operation_id"] = "B"
    add("held-unsigned", "W02")["deliveries"][0]["proof_sha256"] = None
    plan("acceptance", "W02")["requirements"][2]["expected_context"]["caller_accepted_effective_request_hash"] = None
    plan("bad-expected-action")["requirements"][0]["expected_context"]["action"] = "other"
    for name, changes in (
        ("previous", dict(previous_report_sha256=None)),
        ("basis", dict(revision_basis_digest=None)),
        ("cutoff", dict(assessment_cutoff="2027-01-01T10:14:00Z")),
        ("count", dict(included_delivery_count=1)),
    ):
        plan(name, "W15").update(changes)
    # Make the old evaluation later than its cutoff and freeze a new valid prefix.
    case = add("evaluation", "W15")
    case["current_revision"].update(assessment_cutoff="2027-01-01T10:15:00Z", evaluation_time="2027-01-01T10:15:00Z")
    old = case["prior_saved_reports"][0]["selection_snapshot"]
    old["evaluation_time"] = "2027-01-01T10:16:00Z"
    saved = reader.assess_workflow(dict(case, current_revision=old, prior_saved_reports=[]))
    case["prior_saved_reports"] = [saved]
    case["current_revision"]["previous_report_sha256"] = reader.report_sha256(saved)
    plan("basis-omitted", "W15").pop("revision_basis_digest")
    plan("removed", "W15")["requirements"].pop(0)
    add("prefix-tamper", "W15")["deliveries"][0]["event_id"] = "edited"
    case = add("append-old-arrival", "W15")
    case["deliveries"].append(dict(case["deliveries"][0], event_id="appended"))
    case["current_revision"]["included_delivery_count"] += 1
    case = add("third-revision", "W15")
    second = reader.assess_workflow(case)
    case["prior_saved_reports"].append(second)
    case["current_revision"].update(revision=3, previous_report_sha256=reader.report_sha256(second),
                                    revision_basis_digest="e"*64)
    for name, change in (("digest", lambda p: p["admission"]["digest"].update(value="0"*64)),
                         ("hash", lambda p: p["execution"].update(effective_request_hash="sha-256:" + "0"*64)),
                         ("runtime", lambda p: p["execution"].update(runtime="another")),
                         ("violation", lambda p: p["result"].update(policy_violations=["limit"])),
                         ("tool", lambda p: p["result"]["side_effects"][0].update(tool="wire")),
                         ("amount", lambda p: p["result"]["side_effects"][0]["amount"].update(value="25.00000001")),
                         ("wrong-after", lambda p: p["result"]["side_effects"][0]["state_transitions"][0].update(after="pending"))):
        change_receipt(add(name), 1, change)
    add("unused-digest", reject=True)["objects"]["0"*64] = "unused"
    add("missing-object", reject=True)["deliveries"][1]["proof_sha256"] = "0"*64
    add("early-arrival", reject=True)["deliveries"][0]["received_at"] = "2027-01-01T10:04:59.99Z"
    plan("calendar", reject=True)["assessment_cutoff"] = "2027-02-29T00:00:00Z"
    plan("boolean-count", reject=True)["included_delivery_count"] = True
    plan("unsupported", reject=True)["verifier_capabilities"]["enabled_algorithms"] = ["none"]
    plan("misbound", reject=True)["authority_policy"]["grants"][0]["allowed_algorithms"] = ["ML-DSA-65"]
    plan("extra", reject=True)["requirements"][0]["expected_context"]["extension"] = 1
    plan("akp-es", reject=True)["authority_policy"]["verification_keys"][0]["jwk_akp_pub"] = "a"
    plan("akp-ml", reject=True)["authority_policy"]["verification_keys"][2]["jwk_akp_pub"] = "a"*2603
    plan("der", reject=True)["authority_policy"]["verification_keys"][2]["spki_der_base64"] += "="
    policy = plan("off-curve", reject=True)["authority_policy"]
    key = policy["verification_keys"][0]
    old_kid = key["key_sha256"]
    der = jcs.SPKI_PREFIX + bytes(64)
    key.update(key_sha256=reader.sha(der), spki_der_base64=base64.b64encode(der).decode())
    for grant in policy["grants"]:
        if grant["key_sha256"] == old_kid:
            grant["key_sha256"] = key["key_sha256"]
    change_receipt(add("version", reject=True), 0, lambda a: a.update(version="other"))
    change_receipt(add("window", reject=True), 0, lambda a: a.update(expires_at="2027-01-01T10:04:00Z"))
    change_receipt(add("finish", reject=True), 1, lambda p: p["execution"].update(finished_at="2027-01-01T10:30:00Z"))
    change_receipt(add("result", reject=True), 1, lambda p: p["result"].pop("output_hash"))
    policy = plan("akp-one-bit", reject=True)["authority_policy"]
    key = policy["verification_keys"][2]
    public = bytearray(base64.b64decode(key["spki_der_base64"])[22:])
    public[-1] ^= 1
    key["jwk_akp_pub"] = jcs.b64url(public).decode()
    for row in signed_cases(table):
        (invalid if row.pop("invalid") else valid).append(row)
    for row in valid:
        report = row["expected"] = reader.assess_workflow(row["input"])
        if row.get("signed"):
            selected = next(r for r in report["requirements"] if r["requirement_id"] == row["target"])
            if selected["primary_reason"] != row["reason"]:
                raise AssertionError((row["name"], selected["primary_reason"], row["reason"]))
            disposition = (reader.HANDOFF if row["reason"] in reader.TRANSFER_ERRORS else
                           reader.SATISFIED if row["reason"] == "LINKAGE_MATCHED" else reader.LINKAGE)
            if report["review_disposition"] != disposition:
                raise AssertionError((row["name"], report["review_disposition"], disposition))
    return dict(valid=valid, invalid=invalid)


def crypto_vectors():
    case = fixtures.scenarios()["cases"]["W01"]
    keys = case["current_revision"]["authority_policy"]["verification_keys"]
    vectors = []

    def wire(raw):
        return None if raw is None else base64.b64encode(raw).decode()

    def one(name, source, proof, reason, enabled=jcs.ALGORITHMS):
        result = jcs.verify_jcs_agile(source, proof, typ, keys, enabled)
        if result["reason"] != reason:
            raise ValueError(name + ": " + result["reason"])
        vectors.append(dict(name=name, source=wire(source), proof=wire(proof), enabled=enabled, typ=typ, expected=result))

    for event in case["deliveries"]:
        typ = reader.expected_type(event["record_kind"])
        source, proof = (case["objects"][event[k]].encode() for k in ("payload_sha256", "proof_sha256"))
        alg = "ES256" if event["record_kind"] == "admission" else "ML-DSA-65"
        one(alg, source, proof, "SIGNATURE_VERIFIED")
        one(alg + "-whitespace", b" \n" + source, proof, "SIGNATURE_VERIFIED")
        one(alg + "-wrong", b"{}", proof, "SIGNATURE_MISMATCH")
        head, signature = proof.split(b"..")
        header = jcs.parse(jcs._segment(head))

        def compact(sig=signature, **changes):
            return jcs.b64url(reader.canonical_json_bytes(dict(header, **changes))) + b".." + sig

        one(alg + "-key", source, compact(kid="0"*64), "UNKNOWN_KEY")
        one(alg + "-confusion", source, compact(kid=keys[2 if alg == "ES256" else 0]["key_sha256"]),
            "KEY_ALGORITHM_MISMATCH")
        one(alg + "-length", source, compact(b"AA"), "INVALID_DETACHED_JWS")
        one(alg + "-type", source, compact(b"AA", typ="other"), "RECEIPT_TYPE_MISMATCH")
        one(alg + "-zero", source, compact(jcs.b64url(bytes(len(jcs._segment(signature))))), "SIGNATURE_MISMATCH")
    one("missing", None, b"a"*16385, "MISSING_RECEIPT")
    one("missing-proof", source, None, "MISSING_PROOF")
    one("proof-size", source, b"a"*16385, "INPUT_TOO_LARGE")
    one("legacy", source, proof, "UNSUPPORTED_ALGORITHM", ["ES256"])
    one("legacy-short", source, compact(b"AA", typ="other"), "UNSUPPORTED_ALGORITHM", ["ES256"])
    one("extension", source, compact(b"AA", extra=42, alg="none"), "UNSUPPORTED_PROTECTED_HEADER")
    one("none", source, compact(b"AA", alg="none"), "ALG_NONE_FORBIDDEN")
    one("unknown", source, compact(b"AA", alg="future"), "UNSUPPORTED_ALGORITHM")
    one("printable", source, compact(b"AA", alg="future version"), "UNSUPPORTED_ALGORITHM")
    one("control", source, compact(b"AA", alg="ES256\n"), "INVALID_DETACHED_JWS")
    one("noncanonical", source, compact(b"AB", alg="future"), "INVALID_DETACHED_JWS")
    one("bad-header", source, compact(b"AA", extra=True, kid="bad"), "INVALID_DETACHED_JWS")
    for i, raw in enumerate([b'{"a":1,"\\u0061":2}', b'"\\ud800"', b'\xef\xbb\xbf{}', b'\xff', b'{']):
        one("domain-" + str(i), raw, proof, "JCS_INVALID_JSON")
    for raw in (b'1.0', b'1e0', b'9007199254740992', b'-9007199254740992'):
        one(raw.decode(), raw, proof, "JCS_UNSAFE_NUMBER")
    one("depth", b"["*65 + b"]"*65, proof, "JCS_EXCEEDS_MAX_DEPTH")
    for i, raw in enumerate((b'["\\ud800", 1.5]', b'{"x":1,"x":2,"y":1.2}', b"["*66 + b"}",
                             b'[1.5, "\\ufffe"]', b'[1.5, "\\ud800"]', b'{"a":1.2,"\\u0061":0}',
                             b'[-Infinity,]', b"[NaN,0]x", b"["*1500 + b"}", b'{"x":1,}', b"[1,]")):
        one("invalid-before-depth-number-" + str(i), raw, proof, "JCS_INVALID_JSON")
    for raw in (b"NaN", b"Infinity", b"-Infinity", b"1e400"):
        one(raw.decode(), raw, proof, "JCS_UNSAFE_NUMBER")
    one("depth-before-number", b"["*65 + b"1.5" + b"]"*65, proof, "JCS_EXCEEDS_MAX_DEPTH")
    one("number-before-depth", b"[1.5," + b"["*64 + b"]"*65, proof, "JCS_EXCEEDS_MAX_DEPTH")
    one("deep-valid-syntax", b"["*1500 + b"]"*1500, proof, "JCS_EXCEEDS_MAX_DEPTH")
    one("depth-ok", b"["*64 + b"]"*64, proof, "SIGNATURE_MISMATCH")
    return dict(keys=keys, crypto=vectors)


if __name__ == "__main__":
    print(json.dumps({**cases(), **crypto_vectors()}, separators=(",", ":")))

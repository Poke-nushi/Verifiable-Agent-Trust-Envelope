"""Generate fresh receiver, strict input and detached-proof parity checks."""

import base64
from copy import deepcopy
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
import sys
from types import ModuleType

HERE = Path(__file__).resolve().parent
# Resolve siblings from this directory even with isolated imports and safe paths.
_PACKAGE = "_vate_receiver_authority_selection_" + sha256(str(HERE).encode()).hexdigest()[:16]
if _PACKAGE not in sys.modules:
    sys.modules[_PACKAGE] = ModuleType(_PACKAGE)
    sys.modules[_PACKAGE].__path__ = [str(HERE)]

jcs = import_module(".jcs_p256_stdlib", _PACKAGE)
reader = import_module(".receiver_selection", _PACKAGE)
fixtures = import_module(".run_examples", _PACKAGE)
assess = reader.assess_receiver_authority_selection
encode = reader.canonical_json_bytes
bundle = fixtures.bundle
append_delivery = fixtures.append_delivery
at = fixtures.at
replace_receipt = fixtures.replace_receipt
revise = fixtures.revise
omit = fixtures.omit


def change(original, path, value):
    case = deepcopy(original)
    cursor = case
    parts = [int(k) if k.isdigit() else k for k in path.split(".")]
    for key in parts[:-1]:
        cursor = cursor[key]
    cursor[parts[-1]] = value
    return case


def change_admission(case, **fields):
    """Keep the post signed against the changed admission."""
    admission = replace_receipt(case, 0, 1, **fields)
    replace_receipt(case, 1, 2, admission_digest=jcs.sha(encode(admission)))


def waived_admission():
    case = bundle(operations="A", attenuated=True)
    plan = case["current_revision"]
    plan["requirements"][0].update(obligation="waived_by_receiver", waiver_digest=jcs.sha(b"waiver"))
    plan["evaluator_profile"] = reader.V2
    attenuation = json.loads(case["objects"][case["deliveries"][0]["payload_sha256"]])["attenuation"]
    attenuation["effective_constraints"]["max_amount"]["value"] = 1_000_000
    change_admission(case, attenuation=attenuation)
    replace_receipt(case, 1, 2, side_effects=dict(reported_amount=5000, currency="USD", tool_used="reserve"))
    return case


def proof_cases():
    raw = '{"z":1,"😀":"𐀀","\\ue000":[-9007199254740991,null,false,"\\n","é"]}'.encode()
    proof = fixtures.sign(raw, "admission", 1).encode()
    segment, sig = proof.split(b"..")
    header = json.loads(base64.urlsafe_b64decode(segment + b"=="))

    def patched(**fields):
        return jcs.b64url(encode(dict(header, **fields))) + b".." + sig

    yield "verified", raw, proof, "SIGNATURE_VERIFIED"
    yield "whitespace", b"\n" + raw, proof, "SIGNATURE_VERIFIED"
    yield "tampered", b"{}", proof, "SIGNATURE_MISMATCH"
    yield "wrong-type", raw, patched(typ=reader.expected_type("post_execution")), "RECEIPT_TYPE_MISMATCH"
    yield "unknown", raw, patched(kid=fixtures.KEYS[4]["key_sha256"]), "UNKNOWN_KEY"
    yield "algorithm", raw, patched(alg="ES384"), "UNSUPPORTED_ALGORITHM"
    yield "extension", raw, patched(crit=["extra"]), "UNSUPPORTED_PROTECTED_HEADER"
    yield "numeric-extension", raw, patched(extra=1.5), "UNSUPPORTED_PROTECTED_HEADER"
    yield "malformed-required", raw, patched(typ=False, extra=True), "INVALID_DETACHED_JWS"
    yield "compact-padding", raw, proof + b"=", "INVALID_DETACHED_JWS"
    yield "bad-header", raw, b"!!!.." + sig, "INVALID_DETACHED_JWS"
    yield "invalid-utf8-proof", raw, b"\xff", "INVALID_DETACHED_JWS"
    yield "duplicate-header", raw, jcs.b64url(b'{"alg":"other",' + encode(header)[1:]) + b".." + sig, "INVALID_DETACHED_JWS"
    yield "embedded", raw, segment + b".e30." + sig, "INVALID_DETACHED_JWS"
    yield "short", raw, segment + b".." + jcs.b64url(bytes(63)), "INVALID_DETACHED_JWS"
    yield "null-source", None, proof, "MISSING_RECEIPT"
    yield "null-proof", raw, None, "MISSING_PROOF"
    yield "proof-limit", raw, b"x" * 4097, "INPUT_TOO_LARGE"
    yield "bad-text", b"\xff", proof, "JCS_INVALID_UTF8"
    yield "bad-source", b"[}", proof, "JCS_INVALID_JSON"
    yield "bad-unicode", b'"\\ufffe"', proof, "JCS_INVALID_UNICODE"
    yield "duplicate-key", b'{"a":1,"\\u0061":2}', proof, "JCS_DUPLICATE_KEY"
    yield "depth", b"[" * 65 + b"]" * 65, proof, "JCS_NESTING_TOO_DEEP"
    for r, s in ((0, 1), (1, 0), (jcs.N, 1), (1, jcs.N)):
        yield f"range-{r}-{s}", raw, segment + b".." + jcs.b64url(fixtures.octets(r) + fixtures.octets(s)), "SIGNATURE_MISMATCH"


def parent_vectors(add):
    for name, decision, reason in (
        ("waived-parent-absent", reader.MISSING, "MISSING_ADMISSION_FOR_LINKAGE"),
        ("waived-parent-ambiguous", reader.MISSING, "MISSING_ADMISSION_FOR_LINKAGE"),
        ("waived-parent-unsigned", reader.AUTHORITY, "UNVERIFIED_ADMISSION_FOR_LINKAGE"),
        ("waived-parent-ungranted", reader.AUTHORITY, "UNVERIFIED_ADMISSION_FOR_LINKAGE"),
        ("waived-parent-verified", reader.SATISFIED, "LINKAGE_MATCHED"),
        ("waived-parent-over-cap", reader.LINKAGE, "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED"),
        ("waived-parent-inverted", reader.LINKAGE, "INVALID_RECEIPT_WINDOW"),
        ("waived-parent-before-issue", reader.LINKAGE, "INVALID_RECEIPT_WINDOW"),
    ):
        case = waived_admission()
        admission = case["deliveries"][0]
        if name == "waived-parent-absent":
            del case["deliveries"][0]
            case["current_revision"]["included_delivery_count"] = 1
        elif name == "waived-parent-ambiguous":
            append_delivery(case, dict(admission, entry_id="other", event_id="other"))
        elif name == "waived-parent-unsigned":
            admission["proof_jws"] = None
        elif name == "waived-parent-ungranted":
            del case["current_revision"]["authority_policy"]["grants"][0]
        elif name == "waived-parent-over-cap":
            effects = dict(reported_amount=1_000_001, currency="USD", tool_used="reserve")
            replace_receipt(case, 1, 2, side_effects=effects)
        elif name == "waived-parent-inverted":
            change_admission(case, expires_at=at(6))
        elif name == "waived-parent-before-issue":
            admission["received_at"] = at(6)
        status = {reader.SATISFIED: "matched", reader.LINKAGE: "mismatch"}.get(decision, "not_assessed")
        add(name, case, decision, fields={
            "requirements.0.event_id": None, "requirements.0.signature.reason": "MISSING_RECEIPT",
            "requirements.0.issuer_authority.reason": "SIGNATURE_NOT_VERIFIED",
            "requirements.0.linkage_reason": "NO_SELECTED_RECORD",
            "requirements.1.signature.status": "verified", "requirements.1.issuer_authority.status": "authorized_under_policy",
            "requirements.1.receipt_linkage": status,
            "requirements.1.linkage_reason": reason,
        })

    case = waived_admission()
    case["current_revision"]["requirements"].reverse()
    add("post-before-parent", case, reader.SATISFIED, fields={"requirements.0.linkage_reason": "LINKAGE_MATCHED"})
    case = waived_admission()
    case["deliveries"][0]["proof_jws"] = None
    case["deliveries"][1]["received_at"] = at(13)
    replace_receipt(case, 1, 2, admission_digest="0"*64)
    add("unverified-before-reference-and-lateness", case, reader.AUTHORITY, fields={
        "requirements.1.timeliness": "late", "requirements.1.linkage_reason": "UNVERIFIED_ADMISSION_FOR_LINKAGE",
    })

    case = bundle(operations="A")
    grants = case["current_revision"]["authority_policy"]["grants"]
    grants.append(dict(grants[0], grant_id="later", valid_from=at(9)))
    grants[0]["valid_until"] = at(9)
    add("split-grants", case, reader.AUTHORITY, fields={
        "requirements.0.issuer_authority.reason": "GRANT_EXPIRED_OR_NOT_YET_VALID",
        "requirements.1.linkage_reason": "UNVERIFIED_ADMISSION_FOR_LINKAGE",
    })


def window_vectors(add, base):
    case = bundle(operations="A")
    change_admission(case, expires_at=at(6))
    add("inverted-admission", case, reader.LINKAGE, fields={
        "requirements.0.linkage_reason": "INVALID_RECEIPT_WINDOW",
        "requirements.1.linkage_reason": "INVALID_RECEIPT_WINDOW",
    })
    add("unsigned-inverted", change(case, "deliveries.0.proof_jws", None), reader.LINKAGE, fields={
        "requirements.0.linkage_reason": "INVALID_RECEIPT_WINDOW",
        "requirements.1.linkage_reason": "UNVERIFIED_ADMISSION_FOR_LINKAGE",
    })
    for name, executed in (("execution-after-issue", 10), ("execution-after-evaluation", 14)):
        case = bundle(operations="A")
        change_admission(case, expires_at=at(15))
        replace_receipt(case, 1, 2, executed_at=at(executed))
        add(name, case, reader.LINKAGE, "INVALID_RECEIPT_WINDOW")
    for index, hour in ((0, 6), (1, 8)):
        case = change(base, f"deliveries.{index}.received_at", at(hour))
        add(f"issued-after-arrival-{index}", case, reader.LINKAGE,
            fields={f"requirements.{index}.linkage_reason": "INVALID_RECEIPT_WINDOW"})
    case = change(base, "deliveries.1.received_at", at(8))
    case["deliveries"][1]["proof_jws"] = None
    add("unsigned-post-after-arrival", case, reader.LINKAGE, fields={
        "requirements.1.linkage_reason": "INVALID_RECEIPT_WINDOW",
    })
    case = bundle(operations="A", cutoff=10)
    change_admission(case, issued_at=at(10), expires_at=at(10))
    replace_receipt(case, 1, 2, executed_at=at(10), issued_at=at(10))
    add("window-equality", case, reader.SATISFIED)


def constraint_vectors(add):
    for permit in (True, False):
        case = bundle(operations="A", attenuated=True)
        case["current_revision"]["evaluator_profile"] = reader.V2
        att = json.loads(case["objects"][case["deliveries"][0]["payload_sha256"]])["attenuation"]
        att["require_new_permit"] = permit
        if not permit:
            att["effective_constraints"]["allowed_tools"] = []
        change_admission(case, attenuation=att)
        replace_receipt(case, 1, 2, side_effects=dict(reported_amount=99, currency="USD", tool_used="reserve"))
        if permit:
            add("attenuated-new-permit", case, reader.LINKAGE, fields={
                "requirements.0.linkage_reason": "ADMISSION_NOT_EXECUTABLE",
                "requirements.1.linkage_reason": "ADMISSION_NOT_EXECUTABLE",
            })
        else:
            add("empty-tools", case, reader.LINKAGE, "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED")

    for name, effects in (
        ("amount-equal", dict(reported_amount=100, currency="USD", tool_used="reserve")),
        ("wrong-tool", dict(reported_amount=99, currency="USD", tool_used="other")),
        ("missing-tool", dict(reported_amount=99, currency="USD")),
        ("currency", dict(reported_amount=99, currency="GBP", tool_used="reserve")),
        ("amount-absent", dict(currency="USD", tool_used="reserve")),
        ("effects-absent", {}),
    ):
        case = bundle(attenuated=True)
        case["current_revision"]["evaluator_profile"] = reader.V2
        replace_receipt(case, 1, 2, side_effects=effects)
        add(name, case, reader.SATISFIED if name == "amount-equal" else reader.LINKAGE,
            None if name == "amount-equal" else "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED")


def arrival_vectors(add, base, plan):
    case = bundle()
    append_delivery(case, dict(case["deliveries"][0], event_id="repeat", received_at=at(11)))
    add("retransmit", case, reader.SATISFIED)
    case = deepcopy(case)
    case["deliveries"][-1].update(entry_id="other", received_at=None)
    add("unknown-competitor", case, reader.MISSING, "UNKNOWN_ARRIVAL_TIME")
    case = bundle(operations="A")
    first = case["deliveries"][1]
    append_delivery(case, dict(first, event_id="also-ten", received_at="2027-01-01T19:00:00+09:00"))
    _, receipts = reader.validate(case)
    included, _, _, _ = reader.inventory(case["deliveries"], receipts, case["current_revision"])
    chosen = included[("post_execution", "order-A", "warehouse")]["A"]
    if (chosen["event_id"], chosen["received_at"]) != ("event-A-post_execution", at(10)):
        raise AssertionError("arrival tie changed the selected event or its timestamp")
    add("arrival-tie", case, reader.SATISFIED, fields={"requirements.1.event_id": "event-A-post_execution"})
    reversed_tie = deepcopy(case)
    reversed_tie["deliveries"][1:] = reversed(reversed_tie["deliveries"][1:])
    add("arrival-tie-offset-first", reversed_tie, reader.SATISFIED, fields={"requirements.1.event_id": "also-ten"})
    case = deepcopy(case)
    revise(case)
    add("arrival-tie-replay", case, reader.SATISFIED, "VERIFIED")
    case = bundle()
    append_delivery(case, dict(case["deliveries"][1], event_id="earliest", received_at=at(9)))
    add("earliest-arrival", case, reader.SATISFIED, fields={"requirements.1.event_id": "earliest"})

    add("empty-prefix", change(base, plan+"included_delivery_count", 0), reader.MISSING,
        fields={"inventory_sha256": jcs.sha(b"[]")})
    case = bundle()
    revise(case)
    append_delivery(case, dict(case["deliveries"][1], event_id="unknown", entry_id="other", received_at=None))
    add("append-unknown", case, reader.MISSING, "VERIFIED", fields={
        "requirements.1.coverage_reason": "UNKNOWN_ARRIVAL_TIME", "history_summary.preserved_report_count": 1,
    })
    add("append-unknown-same-entry", change(case, "deliveries.4.entry_id", "A"), reader.SATISFIED, "VERIFIED")
    case = bundle()
    post = case["deliveries"][1]
    post.update(entry_id="A-post", received_at=None)
    case["current_revision"]["requirements"][1]["due_at"] = at(14)
    revise(case)
    old = case["prior_saved_reports"][0]
    if (old["requirements"][1]["coverage_reason"] != "UNKNOWN_ARRIVAL_TIME"
            or old["inventory_sha256"] != jcs.sha(encode(case["deliveries"]))):
        raise AssertionError("the undated delivery must remain in the first inventory")
    append_delivery(case, dict(post, event_id="confirmed", received_at=at(14)))
    add("confirm-unknown", case, reader.SATISFIED, "VERIFIED", fields={
        "history_summary.preserved_report_count": 1, "history_summary.previous_disposition": reader.MISSING,
        "requirements.1.record_coverage": "present", "requirements.1.event_id": "confirmed",
        "inventory_sha256": jcs.sha(encode(case["deliveries"])),
    })
    add("confirmation-after-cutoff", change(case, "deliveries.4.received_at", at(16)), reader.MISSING, "VERIFIED",
        fields={"requirements.1.coverage_reason": "UNKNOWN_ARRIVAL_TIME", "inventory_sha256": old["inventory_sha256"]})
    add("confirmation-late", change(case, "deliveries.4.received_at", at(15)), reader.MISSING, "VERIFIED",
        fields={"requirements.1.record_coverage": "present", "requirements.1.timeliness": "late"})
    add("confirm-outside-prefix", change(case, plan+"included_delivery_count", 4), reader.MISSING, "VERIFIED",
        fields={"requirements.1.coverage_reason": "UNKNOWN_ARRIVAL_TIME", "inventory_sha256": old["inventory_sha256"]})
    add("backdated-append", change(fixtures.late_arrival(), "deliveries.3.received_at", at(10)),
        reader.SATISFIED, "VERIFIED", fields={"history_summary.preserved_report_count": 1})


def history_vectors(add, base, plan, req):
    for name, path, value, reason in (
        ("digest-chain", plan+"previous_report_sha256", "0"*64, "PREVIOUS_REPORT_CHAIN_BROKEN"),
        ("number", plan+"revision", 3, "PREVIOUS_REPORT_CHAIN_BROKEN"),
        ("namespace", plan+"namespace", "other", "PREVIOUS_REPORT_CHAIN_BROKEN"),
        ("review-set", plan+"review_set_id", "other", "PREVIOUS_REPORT_CHAIN_BROKEN"),
        ("cutoff", plan+"assessment_cutoff", at(10), "REVISION_CUTOFF_REGRESSED"),
        ("prefix-regression", plan+"included_delivery_count", 2, "REVISION_DELIVERY_COUNT_REGRESSED"),
        ("basis", plan+"revision_basis_digest", None, "REVISION_BASIS_REQUIRED"),
        ("rebind", req+"operation_id", "new", "REQUIREMENT_REMOVED"),
        ("rebind-context", req+"expected_context.action", "other", "REQUIREMENT_REMOVED"),
        ("saved-policy", "prior_saved_reports.0.selection_snapshot.authority_policy.policy_id", "other", "HISTORICAL_REPORT_TAMPERED"),
        ("saved-count", "prior_saved_reports.0.history_summary.preserved_report_count", 1, "HISTORICAL_REPORT_TAMPERED"),
        ("edit-prefix", "deliveries.1.received_at", at(11), "HISTORICAL_REPORT_TAMPERED"),
    ):
        add(name, change(fixtures.late_arrival(), path, value), reader.HISTORY, reason)
    case = fixtures.late_arrival()
    case["deliveries"][:2] = reversed(case["deliveries"][:2])
    add("reorder-prefix", case, reader.HISTORY, "HISTORICAL_REPORT_TAMPERED")
    case = change(base, "deliveries.1.received_at", at(16))
    add("prefix-beyond-cutoff", case, reader.MISSING, fields={
        "delivery_prefix_sha256": jcs.sha(encode(case["deliveries"])),
        "inventory_sha256": jcs.sha(encode(case["deliveries"][:1] + case["deliveries"][2:])),
    })
    case = deepcopy(case)
    revise(case, 17)
    add("edit-beyond-old-cutoff", change(case, "deliveries.1.event_id", "altered"),
        reader.HISTORY, "HISTORICAL_REPORT_TAMPERED")
    case["deliveries"][:2] = reversed(case["deliveries"][:2])
    add("reorder-beyond-old-cutoff", case, reader.HISTORY, "HISTORICAL_REPORT_TAMPERED")
    case = bundle(cutoff=11)
    case["current_revision"]["evaluation_time"] = at(16)
    revise(case)
    add("evaluation-regression", case, reader.HISTORY, "REVISION_EVALUATION_TIME_REGRESSED")
    add("evaluation-before-count", change(case, plan+"included_delivery_count", 3),
        reader.HISTORY, "REVISION_EVALUATION_TIME_REGRESSED")
    add("cutoff-before-evaluation", change(case, plan+"assessment_cutoff", at(10)),
        reader.HISTORY, "REVISION_CUTOFF_REGRESSED")
    for field in ("grants", "verification_keys"):
        case = bundle()
        revise(case, 13)["authority_policy"][field].reverse()
        add("reordered-" + field, case, reader.SATISFIED, "VERIFIED",
            fields={"history_summary.policy_changed_from_previous": True})
    case = fixtures.upgrade()
    revise(case, 16)
    add("third-revision", case, reader.LINKAGE)
    add("older-tamper", change(case, "prior_saved_reports.0.inventory_sha256", "a"*64), reader.HISTORY, "HISTORICAL_REPORT_TAMPERED")
    add("inner-chain", change(case, "prior_saved_reports.1.selection_snapshot.previous_report_sha256", "0"*64),
        reader.HISTORY, "PREVIOUS_REPORT_CHAIN_BROKEN")
    case = fixtures.late_arrival()
    del case["current_revision"]["revision_basis_digest"]
    add("basis-omitted", case, reader.HISTORY, "REVISION_BASIS_REQUIRED")


def vectors():
    valid, invalid, crypto = [], [], []
    base = bundle()
    plan = "current_revision."
    policy = plan + "authority_policy."
    req = plan + "requirements.0."
    grant = policy + "grants.0."

    def add(name, case, decision, reason=None, *, fields=None):
        result = assess(case)
        codes = {result["archive_integrity"]["reason"]}
        for row in result["requirements"]:
            codes.update([row["coverage_reason"], row["signature"]["reason"], row["linkage_reason"],
                          row["issuer_authority"]["reason"]])
        if result["review_disposition"] != decision or (reason and reason not in codes):
            raise AssertionError((name, result["review_disposition"], codes))
        for path, expected in (fields or {}).items():
            actual = result
            for key in path.split("."):
                actual = actual[int(key) if key.isdigit() else key]
            if type(actual) is not type(expected) or actual != expected:
                raise AssertionError((name, path, expected, actual))
        valid.append(dict(name=name, input=case, expected=result))

    def reject(name, case, schema=True):
        for value in (case, encode(case)):
            try:
                assess(value)
            except ValueError as exc:
                if str(exc) != "SCHEMA_INVALID":
                    raise
            else:
                raise AssertionError((name, type(value)))
        invalid.append(dict(name=name, input=case, schema=schema))

    for name, path, value, decision, code in (
        ("unavailable", plan+"inventory_state", "unavailable", reader.MISSING, "INVENTORY_NOT_CLOSED"),
        ("unknown", "deliveries.1.received_at", None, reader.MISSING, "UNKNOWN_ARRIVAL_TIME"),
        ("labels-ignored", "deliveries.1.record_slot", "admission", reader.SATISFIED, None),
        ("undetermined", req+"obligation", "undetermined", reader.MISSING, "OBLIGATION_UNDETERMINED"),
        ("late", "deliveries.1.received_at", "2027-01-01T12:00:00.000001Z", reader.MISSING, "RECORD_PRESENT"),
        ("deadline", "deliveries.1.received_at", "2027-01-01t13:00:00.0+01:00", reader.SATISFIED, None),
        ("cutoff-equal", plan+"assessment_cutoff", at(10), reader.SATISFIED, None),
        ("after-cutoff", "deliveries.1.received_at", "2027-01-01T13:00:00.000001Z", reader.MISSING, "REQUIRED_RECORD_MISSING"),
        ("missing-proof", "deliveries.1.proof_jws", None, reader.AUTHORITY, "MISSING_PROOF"),
        ("invalid-proof", "deliveries.0.proof_jws", "?", reader.AUTHORITY, "INVALID_DETACHED_JWS"),
        ("wrong-type", "deliveries.0.proof_jws", base["deliveries"][1]["proof_jws"], reader.AUTHORITY, "RECEIPT_TYPE_MISMATCH"),
        ("wrong-key", grant+"key_sha256", fixtures.KEYS[3]["key_sha256"], reader.AUTHORITY, "KEY_NOT_GRANTED_TO_ISSUER"),
        ("wrong-role", grant+"role", "runtime", reader.AUTHORITY, "ROLE_OR_RECORD_KIND_NOT_GRANTED"),
        ("wrong-scope", grant+"runtime", "other", reader.AUTHORITY, "SCOPE_NOT_GRANTED"),
        ("issued-equal", grant+"valid_from", at(7), reader.SATISFIED, None),
        ("issued-early", grant+"valid_from", "2027-01-01T07:00:00.01Z", reader.AUTHORITY, "GRANT_EXPIRED_OR_NOT_YET_VALID"),
        ("grant-end", grant+"valid_until", at(13), reader.AUTHORITY, "GRANT_EXPIRED_OR_NOT_YET_VALID"),
        ("action", req+"expected_context.action", "other", reader.LINKAGE, "ACTION_MISMATCH"),
        ("binding", req+"expected_context.action_binding_digest", jcs.sha(b"x"), reader.LINKAGE, "ACTION_BINDING_DIGEST_MISMATCH"),
        ("effective", req+"expected_context.expected_effective_request_hash", jcs.sha(b"x"), reader.LINKAGE,
         "ADMISSION_EFFECTIVE_REQUEST_HASH_MISMATCH"),
        ("parent-absent", "deliveries.0.received_at", at(14), reader.MISSING, "MISSING_ADMISSION_FOR_LINKAGE"),
    ):
        source = bundle(operations="A") if path.startswith(grant) else base
        add(name, change(source, path, value), decision, code)

    for name, index, fields, decision, reason in (
        ("deny", 0, {"decision": {"outcome": "deny"}}, reader.LINKAGE, "ADMISSION_NOT_EXECUTABLE"),
        ("permit", 0, {"decision": {"outcome": "allow", "require_new_permit": True}}, reader.LINKAGE, "ADMISSION_NOT_EXECUTABLE"),
        ("post-ref", 1, {"admission_receipt_id": "wrong"}, reader.LINKAGE, "POST_EXEC_ADMISSION_ID_MISMATCH"),
        ("post-digest", 1, {"admission_digest": "0"*64}, reader.LINKAGE, "POST_EXEC_ADMISSION_DIGEST_MISMATCH"),
        ("issued-after", 1, {"issued_at": at(14)}, reader.LINKAGE, "ISSUED_AFTER_EVALUATION_TIME"),
        ("post-early", 1, {"executed_at": at(6)}, reader.LINKAGE, "POST_EXEC_OUTSIDE_ADMISSION_WINDOW"),
        ("post-late", 1, {"executed_at": at(11), "issued_at": at(11)}, reader.LINKAGE, "POST_EXEC_OUTSIDE_ADMISSION_WINDOW"),
        ("post-start", 1, {"executed_at": at(7)}, reader.SATISFIED, None),
        ("post-end", 1, {"executed_at": at(10), "issued_at": at(10)}, reader.SATISFIED, None),
    ):
        case = bundle()
        if index == 0:
            change_admission(case, **fields)
        else:
            replace_receipt(case, 1, 2, **fields)
        if name == "post-late":
            case["deliveries"][1]["received_at"] = at(11)
        expected = "INVALID_RECEIPT_WINDOW" if name == "issued-after" else reason or "LINKAGE_MATCHED"
        checks = {"requirements.1.linkage_reason": expected}
        if index == 0:
            checks["requirements.0.linkage_reason"] = expected
        add(name, case, decision, reason, fields=checks)

    parent_vectors(add)
    window_vectors(add, base)
    constraint_vectors(add)
    case = bundle()
    event = case["deliveries"][1]
    original = event["proof_jws"]
    replace_receipt(case, 1, 2, issued_at=at(10))
    event["proof_jws"] = original
    add("modified-signed-payload", case, reader.AUTHORITY, "SIGNATURE_MISMATCH")
    add("oversize-proof", change(base, "deliveries.0.proof_jws", "x"*4097), reader.AUTHORITY, "INPUT_TOO_LARGE")
    add("pending-equal", omit(bundle(cutoff=12), 1), reader.WAIT)
    add("rotation-retained", fixtures.rotation(retire=False), reader.SATISFIED)
    case = bundle()
    case["deliveries"][1]["proof_jws"] = None
    case["current_revision"]["requirements"][1].update(obligation="waived_by_receiver", waiver_digest=jcs.sha(b"w"))
    add("waived-present", case, reader.SATISFIED)
    arrival_vectors(add, base, plan)
    case = bundle()
    case["current_revision"]["inventory_state"] = "partial"
    case["deliveries"][1]["proof_jws"] = None
    add("auth-before-coverage", case, reader.AUTHORITY)
    add("link-before-auth", change(case, req+"expected_context.action", "other"), reader.LINKAGE)
    for field in ("transaction_id", "runtime"):
        case = bundle(operations="A")
        case["current_revision"]["requirements"][1]["expected_context"][field] = "other"
        replace_receipt(case, 1, 2, **{field: "other"})
        add("cross-" + field, case, reader.LINKAGE, field.upper()+"_MISMATCH")

    history_vectors(add, base, plan, req)
    for name, path, value in (
        ("version", "schema_version", "other"), ("extra", "extra", False), ("unicode", "receiver_id", "é"),
        ("id-newline", "receiver_id", "receiver\n"), ("bad-revision", plan+"revision", True),
        ("boolean-count", plan+"included_delivery_count", True), ("negative-count", plan+"included_delivery_count", -1),
        ("oversize-count", plan+"included_delivery_count", 257),
        ("bad-obligation", req+"obligation", "optional"), ("no-waiver", req+"obligation", "waived_by_receiver"),
        ("unexpected-waiver", req+"waiver_digest", "a"*64), ("empty", plan+"requirements", []),
        ("no-keys", policy+"verification_keys", []), ("too-many-keys", policy+"verification_keys", [fixtures.KEYS[1]]*17),
        ("bad-time", grant+"valid_until", "2027-02-30T00:00:00Z"), ("kind", grant+"record_kind", "post"),
        ("seconds", "deliveries.1.received_at", "2027-01-01T10:00:60Z"),
        ("fraction", req+"due_at", "2027-01-01T10:00:00.1234567Z"), ("hint-extra", "deliveries.0.sender_hint", dict(grant={})),
        ("proof-type", "deliveries.0.proof_jws", False), ("proof-absent", "deliveries.0", {}),
        ("bad-digest", "deliveries.0.payload_sha256", "a"*64+"\n"), ("bad-objects", "objects", []),
        ("key-extra", policy+"verification_keys.0.other", True), ("grant-extra", grant+"extra", None),
        ("bad-key-encoding", policy+"verification_keys.2.spki_der_base64", "not-base64"),
        ("bad-policy", policy+"policy_id", None), ("empty-hash", req+"expected_context.action_binding_digest", ""),
    ):
        reject(name, change(base, path, value))
    case = bundle()
    del case["current_revision"]["included_delivery_count"]
    reject("missing-count", case)
    case = fixtures.late_arrival()
    del case["prior_saved_reports"][0]["selection_snapshot"]["included_delivery_count"]
    reject("saved-missing-count", case)
    reject("saved-count-past-end", change(fixtures.late_arrival(),
           "prior_saved_reports.0.selection_snapshot.included_delivery_count", 5), False)
    case = bundle()
    case["deliveries"].append(dict(case["deliveries"][1], event_id="changed-proof", received_at=at(16), proof_jws=None))
    reject("slot-conflict-outside-prefix", case, False)
    reject("lone-high-hint", change(base, "deliveries.0.sender_hint", dict(claimed_issuer_id="\ud800")), False)
    reject("lone-low-proof", change(base, "deliveries.1.proof_jws", "x\udfff"), False)
    case = fixtures.late_arrival()
    case["prior_saved_reports"][0]["\ud800"] = "ignored"
    reject("lone-surrogate-key", case, False)
    add("paired-surrogate", change(base, "deliveries.0.sender_hint", dict(claimed_issuer_id="😀")), reader.SATISFIED)
    bad_der = jcs.SPKI_PREFIX + bytes(64)
    for name, path, value in (
        ("off-curve", policy+"verification_keys.2", dict(key_sha256=jcs.sha(bad_der),
            spki_der_base64=base64.b64encode(bad_der).decode())),
        ("key-digest", policy+"verification_keys.0.key_sha256", "a"*64),
        ("duplicate-key", policy+"verification_keys.1", fixtures.KEYS[1]),
        ("duplicate-grant", grant+"grant_id", "grant-B-admission"),
        ("unknown-grant-key", grant+"key_sha256", fixtures.KEYS[4]["key_sha256"]),
        ("empty-window", grant+"valid_until", at(6)), ("cutoff-order", plan+"evaluation_time", at(11)),
        ("count-past-end", plan+"included_delivery_count", 5),
        ("duplicate-id", req+"requirement_id", "B-admission"), ("same-operation", req+"operation_id", "Op-B"),
        ("subject-alias", req+"expected_context.transaction_id", "order-B"),
        ("duplicate-event", "deliveries.0.event_id", "event-B-admission"),
        ("slot-conflict", "deliveries.0.entry_id", "B"), ("missing-object", "deliveries.0.payload_sha256", "0"*64),
    ):
        reject(name, change(base, path, value), False)
    for original, replacement in (("101", "1.01e2"), ("101", "9007199254740992"), ("101", "true")):
        case = bundle()
        event = case["deliveries"][1]
        old = case["objects"].pop(event["payload_sha256"])
        new = old.replace('"reported_amount":' + original, '"reported_amount":' + replacement)
        event["payload_sha256"] = jcs.sha(new.encode())
        case["objects"][event["payload_sha256"]] = new
        reject("receipt-amount-" + replacement, case, False)
    for name, text in (("duplicate", '{"a":1,"a":1}'), ("unsafe", '{"n":9007199254740992}'),
                       ("float", '{"n":1.0}'), ("invalid", "not json"), ("untyped", "{}")):
        case = bundle()
        case["objects"][jcs.sha(text.encode())] = text
        reject("object-" + name, case, False)
    case = bundle()
    case["objects"]["a"*64] = next(iter(case["objects"].values()))
    reject("unreferenced-digest", case, False)
    for name, raw, proof, reason in proof_cases():
        result = jcs.verify_jcs_es256(raw, proof, reader.expected_type("admission"), [fixtures.KEYS[1]])
        if result["reason"] != reason:
            raise AssertionError((name, result))
        crypto.append(dict(name=name, source=raw.hex() if raw is not None else None,
                           proof=proof.hex() if proof is not None else None, expected=result))
    return dict(valid=valid, invalid=invalid, crypto=crypto, key=fixtures.KEYS[1])


if __name__ == "__main__":
    sys.stdout.buffer.write(encode(vectors()))

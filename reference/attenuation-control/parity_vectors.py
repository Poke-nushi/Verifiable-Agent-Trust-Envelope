"""Emit live Python assessments and exact wire inputs for the TypeScript reader."""

from __future__ import annotations

from copy import deepcopy
import importlib.util
import json
from pathlib import Path


def _load():
    path = Path(__file__).resolve().with_name("lineage_comparison.py")
    spec = importlib.util.spec_from_file_location("_attenuation_comparison", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("lineage reader unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lc = _load()
ex, ac = lc.ex, lc.ac
OUTCOMES = ("success", "partial_success", "failed", "cancelled")


def vector(name, case, *, lineage=False, **changes):
    args = lc.inputs(case)
    args.update(changes)
    if lineage:
        expected = lc.assess_hold_lineage(**args)
    else:
        options = dict(args)
        expected = ac.assess_attenuation_control(options.pop("admission_receipt_bytes"), **options)
    return {"name": name, **lc.wire(args), "expected": expected}


def bundle(*args):
    sample = ex.bundle(*args)
    sample["expected_admission_request_ref"] = ac.reference(ac.encode(sample["admission_request"]))
    return sample


def mutations(obj, path=()):
    """One structural fault per vector. Leave enclosing digest links intact."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            label = ".".join(map(str, (*path, key)))
            yield label + " missing", {k: v for k, v in obj.items() if k != key}
            yield label + " wrong type", {**obj, key: False if type(value) is not bool else 1}
            for description, child in mutations(value, (*path, key)):
                yield description, {**obj, key: child}
    elif isinstance(obj, list) and obj:
        yield ".".join(map(str, path)) + " empty", []
        for description, child in mutations(obj[0], (*path, 0)):
            yield description, [child, *obj[1:]]


def controls():
    fixed = {}
    for path in sorted(ex.EXAMPLES.glob("*.json")):
        case = fixed[path.stem] = ac.decode(path.read_bytes())
        case["expected_admission_request_ref"] = ac.reference(ac.encode(case["admission_request"]))
        entry = vector("fixed/" + path.stem, case)
        if not ac.same(entry["expected"], case["assessment"]):
            raise ValueError(path.stem + ": changed assessment")
        yield entry

    cap = fixed["guardrail-cap-narrow"]
    for key in ("admission_receipt", "post_execution_receipt"):
        for name, changed in mutations(cap[key]):
            yield vector(key + "/" + name, {**cap, key: changed})
    # Rebind each edited artifact so the reader reaches its structural checks.
    for key in ("admission_request", "original", "effective"):
        for name, changed in mutations(cap[key]):
            other = deepcopy(cap)
            other[key] = changed
            ref = ac.reference(ac.encode(changed))
            other["admission_receipt"]["attenuation_control"][key + "_ref"] = ref
            if key == "admission_request":
                other["expected_admission_request_ref"] = ref
            yield vector(key + "/" + name, other)
    for i, raw in enumerate((b'\xff', br'{"a":1,"\u0061":2}', br'"\ud800"', b'1.0', b'1e3', b'-Infinity',
                             b'9007199254740992', b'-9007199254740992', b'[' * 65 + b'0' + b']' * 65)):
        yield vector(f"raw-admission/{i}", cap, admission_receipt_bytes=raw)
        yield vector(f"raw-post/{i}", cap, post_execution_receipt=raw)
    yield vector("no-pin", cap, expected_admission_request_ref=None)
    yield vector("wrong-pin", cap, expected_admission_request_ref=ac.reference(b"{}"))
    yield vector("no-inputs", cap, artifacts={})
    artifacts = lc.attempt_inputs(cap)["artifacts"]
    yield vector("bad-digest", cap, artifacts={k: b"{}" for k in artifacts})
    yield vector("admission-only", cap, caller_policy=None, post_execution_receipt=None, purpose_requirements=None)
    for i, policy in enumerate(({}, {"accept_partial": 1}, {"accept_partial": 0.5},
                                {"accept_partial": -0.0}, {"accept_partial": 1.0}, {"required_fields": [-0.0]},
                                {"required_terms": None}, {"extra": False},
                                {"required_terms": ["missing"], "required_fields": ["x"]})):
        yield vector(f"caller/{i}", cap, caller_policy=policy)
    for i, goal in enumerate(({}, {"needed_fields": None}, {"needed_terms": [0.5]},
                              {"needed_terms": [1.0]}, {"needed_fields": [-0.0]},
                              {"unknown": True}, {"needed_terms": ["x", "x"]})):
        yield vector(f"purpose/{i}", cap, purpose_requirements=goal)
    for i, violations in enumerate((["local_refusal"], ["admission_expired_before_execution"], ["bad\n"], [1], None)):
        other = deepcopy(cap)
        other["post_execution_receipt"]["result"]["policy_violations"] = violations
        yield vector(f"violations/{i}", other)
    for timing in ("2026-12-26T10:05:00.000001Z", "2026-12-26t19:05:00.000000+09:00",
                   "2026-12-26T10:04:59.999999Z", "2026-02-29T10:00:00Z", "0000-01-01T00:00:00Z",
                   "2026-12-26T10:04:60Z", "2026-12-26T10:04:59.0000000Z", "2026-12-26T10:04:59+24:00"):
        other = deepcopy(cap)
        other["post_execution_receipt"]["execution"]["finished_at"] = timing
        yield vector("time/" + timing, other)
    for hint in ("ucp", "mcp-oauth", None):
        other = deepcopy(cap)
        request = other["admission_request"]
        request["evidence_refs"][0]["protocol_hint"] = hint
        pin = ac.reference(ac.encode(request))
        other["expected_admission_request_ref"] = other["admission_receipt"]["attenuation_control"]["admission_request_ref"] = pin
        yield vector("bad-evidence/" + str(hint), other)
    for name in ("no-fields-denied", "substantive-term-hold"):
        yield vector("closed/" + name, fixed[name], post_execution_receipt=b"{}")
    other = deepcopy(cap)
    edit = other["admission_receipt"]["attenuation"]["changes"][0]
    edit.update(path="/constraints/max_amount/value", **{"from": "1000.00", "to": "30.00"})
    other["post_execution_receipt"]["admission"]["digest"] = ac.digest(ac.encode(other["admission_receipt"]))
    yield vector("cap-value-path", other)
    for path in ("__proto__", "prototype", "constructor", ".", "..", "~2", "~", "", "a\x00b"):
        other = deepcopy(cap)
        other["admission_receipt"]["attenuation"]["changes"][0]["path"] = "/target/requested_terms/" + path
        yield vector("unsafe-path/" + path, other)

    partial = deepcopy(fixed["partial-disclosure-accepted"])
    receipt = partial["admission_receipt"]
    changes = receipt["attenuation"]["changes"]
    changes[:] = [{"op": "replace", "path": "/target/requested_fields", "from": ex.OWN + ex.DISTRICT,
                   "to": ex.OWN + ["peer_sales"], "reason_code": "FIELD_NOT_DISCLOSABLE"}, changes[-1]]
    partial["post_execution_receipt"]["admission"]["digest"] = ac.digest(ac.encode(receipt))
    yield vector("immutable-intermediate-fields", partial)
    yield vector("immutable-noncanonical-wire", partial, admission_receipt_bytes=b" " + ac.encode(receipt))
    for path in ("01", "1.0", "-1", "7/0"):
        other = deepcopy(partial)
        other["admission_receipt"]["attenuation"]["changes"][-1]["path"] = "/target/requested_fields/" + path
        yield vector("index/" + path, other)
    order = "commerce.order"
    # Numeric-looking term names enumerate in a different order in JavaScript.
    # A first failure on "10" must not be hidden by a later malformed "2".
    numeric = bundle(
        ex.operation(order, {"2": 2}), {"supported_terms": ["2"]}, ex.CALLER, {"needed_terms": ["2"]},
        [lc._state({"2": False, "10": 1})])
    yield vector("numeric-term-first-failure", numeric)
    yield vector("numeric-term-reverse-order", numeric,
                 post_execution_receipt=json.dumps(numeric["post_execution_receipt"]).encode())
    mixed = bundle(ex.operation(order, {"quantity": 2, "other": False}, tool_allowlist=["a", "b"],
                                target_resource="*", expires_at=ex.END),
                   {"supported_terms": ["quantity"], "constraints": {"tool_allowlist": ["b"],
                    "target_resource": "store:42/*", "expires_at": "2026-12-26T10:04:59.999999Z"}},
                   ex.CALLER, {"needed_terms": ["quantity"]})
    yield vector("mixed", mixed)
    yield vector("all-caller-reasons", mixed, caller_policy={"required_fields": ["quantity"], "required_terms": ["other"]})
    terms = {"x/~01": True, "a~1/b": 2, "toString": "ok", "😀": 3, "\ue000": False, "10": 10, "2": 2}
    remaining = {k: v for k, v in terms.items() if "/" not in k}
    yield vector("escaped-pointer-and-unicode-order", bundle(
        ex.operation(order, terms), {"supported_terms": list(remaining), "opaque": ["x/~01"]},
        ex.CALLER, {"needed_terms": list(terms)}, [lc._state(remaining)]))
    yield vector("mixed-held-revision", bundle(
        ex.operation(order, {"fee": ex.usd("1"), "waive": True, "delivery": "day", "other": 2,
                             "deadline": "2028-02-29T10:00:00.000002Z"}),
        {"supported_terms": ["fee", "waive", "delivery", "deadline"],
         "term_replacements": {"fee": ex.usd("0.99999999"), "waive": False, "delivery": "night",
                               "deadline": "2028-02-29T11:00:00.000001+01:00"}},
        ex.CALLER, {"needed_terms": ["fee"]}))
    # The wire edit fits in 2 MiB. Escaping it to ASCII for a replay copy
    # would fail before the reader can detect the inconsistent candidate.
    large = bundle(ex.operation(order, {"delivery": "day"}),
                   {"supported_terms": ["delivery"], "term_replacements": {"delivery": "night"}},
                   ex.CALLER, {"needed_terms": ["delivery"]})
    receipt = deepcopy(large["admission_receipt"])
    receipt["attenuation"]["changes"][0]["to"] = "店" * 350_000
    raw = json.dumps(receipt, ensure_ascii=False).encode()
    yield vector("replay/large-utf8", large, admission_receipt_bytes=raw)
    terms = {"goods": ex.usd("999999999999999999.99999998"), "fee": ex.usd("0.00000001"),
             "tax": {"currency": "JPY", "value": "5"}}
    multi = bundle(ex.operation(order, terms), {"supported_terms": list(terms)}, ex.CALLER,
                   {"needed_terms": list(terms)}, [lc._state({k: v}, v) for k, v in terms.items()])
    yield vector("multi-currency", multi)
    multi["post_execution_receipt"]["result"]["side_effects"][0]["amount"] = ex.usd("999999999999999999.99999997")
    yield vector("one-unit-short", multi)
    deadline = "2028-02-29T00:00:00.000001Z"
    for fraction in range(1, 7):
        term = {"deadline": "2028-02-29T00:00:00." + "1" * fraction + "Z"}
        row = lc._state({"deadline": "2028-02-28T19:00:00." + ("1" * fraction).ljust(6, "0") + "-05:00"})
        yield vector(f"fractional-precision/{fraction}", bundle(
            ex.operation(order, term), {"supported_terms": ["deadline"]}, ex.CALLER, {"needed_terms": ["deadline"]}, [row]))
    terms = {"quantity": 2, "flag": True, "deadline": deadline}
    for outcome in OUTCOMES:
        removed = lc._removed_price()
        result = removed["post_execution_receipt"]["result"]
        result["outcome"] = outcome
        yield vector("removed-price/positive/" + outcome, removed)
        result["side_effects"][0]["amount"] = ex.usd("0")
        yield vector("removed-price/zero/" + outcome, removed)
        rows = []
        for key, value in terms.items():
            change = {"before": None, "condition_id": "slot", "oracle": {"condition_id": "slot", "met": True},
                      "after_if_met": value, "after_if_unmet": None}
            rows.append({"effect_type": "state_transition", "transitions": {key: change}})
        conditional = bundle(ex.operation(order, terms), {"supported_terms": list(terms)},
                             ex.CALLER, {"needed_terms": list(terms)}, rows)
        result = conditional["post_execution_receipt"]["result"]
        result["outcome"] = outcome
        yield vector("conditional/" + outcome, conditional)
        flag = result["side_effects"][1]["transitions"]["flag"]
        flag["oracle"]["met"] = False
        yield vector("contradictory-oracle/" + outcome, conditional)
        flag["oracle"]["met"] = True
        flag["after_if_unmet"] = 1
        yield vector("unselected-branch-type/" + outcome, conditional)
        flag["after_if_unmet"] = None
        flag["oracle"]["met"] = 1
        yield vector("numeric-oracle/" + outcome, conditional)


def _rebind(case):
    """Keep every downstream link valid when deliberately changing the candidate."""
    receipt, effective = case["admission_receipt"], case["effective"]
    control = receipt["attenuation_control"]
    control["effective_ref"] = ac.reference(ac.encode(effective))
    receipt["request"]["action_binding"] = ac.action_binding(effective)
    if "attenuation" in receipt:
        receipt["attenuation"].update(effective_request_hash=ac.object_hash(effective),
                                      effective_constraints=ac._effective_constraints(effective, control["control_kind"]))
    if "post_execution_receipt" in case:
        post = case["post_execution_receipt"]
        post["admission"]["digest"] = ac.digest(ac.encode(receipt))
        post["execution"]["effective_request_hash"] = ac.object_hash(effective)


def _select(case, **fields):
    case["permit"].update(fields)
    case["authorized_permit_ref"] = ac.reference(ac.encode(case["permit"]))
    return case


def successor(case, operation, **policy):
    """Issue the successor afresh, including a new principal selection."""
    updated = deepcopy(case)
    updated.pop("post_execution_receipt", None)
    updated.pop("effective", None)
    updated.update(lc._attempt(operation, {"supported_terms": list(operation["target"]["requested_terms"]),
                                          **policy}, "ucp"))
    return _select(updated, approved_operation_hash=ac.object_hash(operation))


def bounded_hold(case):
    initial = deepcopy(case["prior"]["original"])
    initial["constraints"].update(tool_allowlist=["commerce.order", "read", "export"],
                                  target_resource="*", expires_at=ex.END)
    constraints = {"max_amount": ex.usd("30.00"), "tool_allowlist": ["commerce.order", "read"],
                   "target_resource": "store:42/*", "expires_at": "2026-12-26T10:04:00Z"}
    prior = lc._attempt(initial, {"supported_terms": list(initial["target"]["requested_terms"]),
                                 "term_replacements": {"quantity": 60}, "constraints": constraints},
                        "ucp", prior=True)
    result = successor(case, deepcopy(prior["effective"]))
    result["prior"] = prior
    return _select(result, resolves_hold_receipt_ref=ac.reference(ac.encode(prior["admission_receipt"])))


def semantic_cases(cases):
    """Each tuple pins an expected first failure independently of either reader."""
    admission, effect, lineage = "admission_layer", "execution_effect_layer", "lineage_layer"
    for field, layer in (("caller_policy", "caller_acceptance_layer"), ("purpose_requirements", "purpose_layer")):
        for name, value, code in (
            ("zero-first", {"10": 2**53, "0": 0.5}, "UNSUPPORTED_JSON_VALUE"),
            ("ten-before-two", {"2": 0.5, "10": 2**53}, "UNSAFE_JSON_INTEGER"),
            ("code-points", {"x": [{"\U00010000": 0.5, "\ue000": 2**53}]}, "UNSAFE_JSON_INTEGER"),
            ("overflow", {"x": 10**309}, "UNSAFE_JSON_INTEGER"),
        ):
            yield f"{field}/{name}", {**cases["C01"], field: value}, layer, code

    for group, key, value, code in (
        ("admission", "receipt_id", "urn:other", "POST_EXEC_ADMISSION_RECEIPT_ID_MISMATCH"),
        ("admission", "decision", "attenuate", "POST_EXEC_ADMISSION_DECISION_MISMATCH"),
        ("admission", "digest", ac.digest(b"{}"), "POST_EXEC_ADMISSION_DIGEST_MISMATCH"),
        ("execution", "transaction_id", "other", "POST_EXEC_TRANSACTION_MISMATCH"),
        ("execution", "runtime", "other", "POST_EXEC_RUNTIME_MISMATCH"),
        ("execution", "effective_request_hash", ac.object_hash({}), "POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH"),
        ("execution", "action_binding", ac.action_binding(cases["C01"]["effective"]), "POST_EXEC_ACTION_BINDING_MISMATCH"),
        ("execution", "started_at", "2026-12-26T10:01:59.999999Z", "POST_EXEC_ADMISSION_EXPIRED"),
        ("execution", "finished_at", "2026-12-26T10:05:00.000001Z", "POST_EXEC_ADMISSION_EXPIRED"),
    ):
        other = deepcopy(cases["C09"])
        other["post_execution_receipt"][group][key] = value
        yield "link/" + key, other, effect, code

    other = deepcopy(cases["C09"])
    post = other["post_execution_receipt"]
    post["admission"].update(receipt_id="another", digest=ac.digest(b"other"))
    post["execution"].update(runtime="other", transaction_id="other")
    yield "link/id-before-digest-and-execution", other, effect, "POST_EXEC_ADMISSION_RECEIPT_ID_MISMATCH"
    for key in ("principal", "actor", "runtime"):
        other = deepcopy(cases["C09"])
        receipt = other["admission_receipt"]
        receipt["subject"][key] = "other"
        yield "subject/" + key, deepcopy(other), admission, "RECEIPT_SUBJECT_MISMATCH"
        receipt["decision"]["outcome"] = "unknown"
        yield "outcome-before-subject/" + key, other, admission, "SCHEMA_INVALID"

    other = deepcopy(cases["C01"])
    lc._report(other, [{"effect_type": "field_disclosure", "disclosed_fields": ex.OWN + ["peer_sales"]}])
    yield "disclosure/outside-scope", other, effect, "POST_EXEC_DISCLOSURE_EXCEEDS_ADMITTED_SCOPE"
    for value in ("35.00000001", "36"):
        other = deepcopy(cases["C09"])
        lc._report(other, [lc._state({"goods": ex.usd("25")}, ex.usd(value))], "partial_success")
        yield "cap/above-" + value, other, effect, ac.EXCEEDED
    other = deepcopy(cases["C09"])
    lc._report(other, [lc._state({k: v}, ex.usd("18")) for k, v in other["effective"]["target"]["requested_terms"].items()])
    yield "cap/aggregate", other, effect, ac.EXCEEDED
    for name, key in (("repeated", "goods"), ("unknown", "tax")):
        other = deepcopy(cases["C09"])
        lc._report(other, [lc._state({"goods": ex.usd("25")}, ex.usd("25")), lc._state({key: ex.usd("25")})],
                   "partial_success")
        yield "terms/" + name, other, effect, "POST_EXEC_UNADMITTED_OR_DUPLICATE_TERM"

    # Recompute the hashes, bindings and constraints around each invalid edit.
    for key, original, valid, expanded in (
        ("max_amount", ex.usd("30"), ex.usd("25"), ex.usd("31")),
        ("tool_allowlist", ["read", "order"], ["order"], ["read", "order", "write"]),
        ("target_resource", "store:42/*", "store:42/record", "*"),
        ("expires_at", "2026-12-26T10:04:00Z", "2026-12-26T10:03:00Z", ex.END),
    ):
        op = ex.operation("commerce.order", {"quantity": 2}, **{key: original})
        other = lc._attempt(op, {"supported_terms": ["quantity"], "constraints": {key: valid}}, "ucp")
        other["admission_receipt"]["attenuation"]["changes"][0]["to"] = expanded
        other["effective"]["constraints"][key] = expanded
        _rebind(other)
        yield "expansion/" + key, other, admission, "CONSTRAINT_NOT_NARROWED"

    for key, old, proposed, expanded in (
        ("quantity", 100, 60, 101), ("fee", ex.usd("25"), ex.usd("24"), ex.usd("26")),
        ("deadline", lc.SUBMITTED, lc.ISSUED, ex.END),
    ):
        op = ex.operation("commerce.order", {key: old})
        other = lc._attempt(op, {"supported_terms": [key], "term_replacements": {key: proposed}}, "ucp")
        other["admission_receipt"]["attenuation"]["changes"][0]["to"] = expanded
        other["effective"]["target"]["requested_terms"][key] = expanded
        _rebind(other)
        yield "expansion/" + key, other, admission, "CONSTRAINT_NOT_NARROWED"

    other = deepcopy(cases["C09"])
    other["effective"]["target"]["requested_terms"]["shipping"] = ex.usd("4")
    _rebind(other)
    yield "allow/changed", other, admission, "ALLOW_REQUEST_CHANGED"
    for mode in ac.FRESH:
        op = ex.operation("commerce.order", {"quantity": 2}, approval={"mode": mode})
        other = lc._attempt(op, {"supported_terms": ["quantity"]}, "ucp")
        receipt = other["admission_receipt"]
        receipt["decision"] = {"outcome": "allow", "reason_codes": ["POLICY_MATCH"]}
        receipt["attenuation_control"]["control_kind"] = ac.ALLOW
        other["effective"] = deepcopy(op)
        _rebind(other)
        yield "allow/" + mode, other, admission, "FRESH_PERMIT_REQUIRED"
    other = deepcopy(cases["C04"]["prior"])
    other["admission_receipt"]["attenuation"].update(mode="narrow", require_new_permit=False)
    yield "hold/permit-flag-cleared", other, admission, "CONTROL_KIND_MISMATCH"
    other = deepcopy(cases["C01"])
    other["admission_receipt"]["attenuation"]["effective_constraints"]["admitted_fields"] = ex.OWN + ex.DISTRICT
    yield "projection/stale-constraints", other, admission, "EFFECTIVE_CONSTRAINTS_MISMATCH"
    for key, code in (("original_request_hash", "ORIGINAL_HASH_MISMATCH"),
                      ("effective_request_hash", "EFFECTIVE_HASH_MISMATCH")):
        other = deepcopy(cases["C01"])
        other["admission_receipt"]["attenuation"][key] = ac.object_hash({})
        yield "projection/" + key, other, admission, code
    other = deepcopy(cases["C01"])
    other["admission_receipt"]["request"]["action_binding"] = ac.action_binding(other["original"])
    yield "projection/action-binding", other, admission, "ACTION_BINDING_MISMATCH"
    other = deepcopy(cases["C01"])
    other["admission_receipt"]["attenuation"]["changes"][0]["from"] = "different"
    yield "projection/from", other, admission, "ATTENUATION_FROM_MISMATCH"
    other = deepcopy(cases["C01"])
    other["effective"]["target"]["requested_fields"].pop()
    _rebind(other)
    yield "projection/reconstruction", other, admission, "EFFECTIVE_RECONSTRUCTION_MISMATCH"
    other = deepcopy(cases["C01"])
    other["admission_receipt"]["attenuation_control"]["control_kind"] = ac.NARROW
    yield "projection/kind", other, admission, "CONTROL_KIND_MISMATCH"
    op = ex.operation("commerce.order", {"quantity": 1}, expires_at=ex.END)
    other = lc._attempt(op, {"supported_terms": ["quantity"], "constraints": {"expires_at": "2026-12-26T10:04:00Z"}}, "ucp")
    other["admission_receipt"]["expires_at"] = ex.END
    yield "projection/window", other, admission, "RECEIPT_WINDOW_EXCEEDS_REQUEST"

    base = bounded_hold(cases["C04"])
    for key, value in (("operation_id", "different-order"), ("tool_allowlist", ["commerce.order", "export"]),
                       ("target_resource", "*"), ("target_resource", None),
                       ("expires_at", "2026-12-26T10:04:00.000001Z"), ("expires_at", None)):
        op = deepcopy(base["original"])
        if key == "operation_id":
            op[key] = value
        elif value is None:
            del op["constraints"][key]
        else:
            op["constraints"][key] = value
        yield f"held/{key}/{value}", successor(base, op), lineage, "PERMIT_CANDIDATE_MISMATCH"
    op = deepcopy(base["original"])
    op["constraints"]["tool_allowlist"].append("write")
    restored = successor(base, op, constraints={"tool_allowlist": ["commerce.order"]})
    yield "held/widened-then-narrowed", restored, lineage, "PERMIT_CANDIDATE_MISMATCH"
    op = deepcopy(base["original"])
    op["constraints"]["max_amount"] = ex.usd("31")
    other = successor(base, op, constraints={"max_amount": ex.usd("29")})
    del other["permit"]["approved_max_amount"]
    yield "held/cap-without-permit-cap", _select(other), lineage, "PERMIT_AMOUNT_MISMATCH"
    other = deepcopy(cases["C07"])
    other["prior_attempt_state"] = "not_executable"
    yield "prior/state-without-receipt", other, lineage, "PRIOR_ATTEMPT_STATE_UNCONFIRMED"
    for key in ("prior_artifacts", "prior_expected_admission_request_ref"):
        other = deepcopy(cases["C07"])
        other[key] = lc.inputs(cases["C04"])[key]
        yield "prior/orphan-" + key, other, lineage, "PRIOR_ATTEMPT_STATE_UNCONFIRMED"
    yield "prior/orphan-empty", {**cases["C07"], "prior_artifacts": {}}, lineage, "PRIOR_ATTEMPT_STATE_UNCONFIRMED"

    other = deepcopy(cases["C04"])
    prior = other["prior"]
    prior["admission_request"]["principal"] = "urn:example:other"
    prior["admission_receipt"]["subject"]["principal"] = "urn:example:other"
    pin = ac.reference(ac.encode(prior["admission_request"]))
    prior["expected_admission_request_ref"] = prior["admission_receipt"]["attenuation_control"]["admission_request_ref"] = pin
    _select(other, resolves_hold_receipt_ref=ac.reference(ac.encode(prior["admission_receipt"])))
    yield "held/other-principal", other, lineage, "PERMIT_SUBJECT_MISMATCH"
    for linked in (True, False):
        other = deepcopy(cases["C04"])
        receipt = other["prior"]["admission_receipt"]
        receipt["subject"]["principal"] = "different"
        _select(other, resolves_hold_receipt_ref=ac.reference(ac.encode(receipt)) if linked else None)
        yield f"prior/invalid/{linked}", other, lineage, "NOT_A_HOLD" if linked else "PRIOR_ATTEMPT_STATE_UNCONFIRMED"
    other = deepcopy(cases["C08"])
    other["prior_attempt_state"] = "confirmed_unused_or_closed"
    _select(other, resolves_hold_receipt_ref=ac.reference(ac.encode(other["prior"]["admission_receipt"])))
    yield "prior/closed-executable-is-not-a-hold", other, lineage, "NOT_A_HOLD"
    for field, value in (("contract", "different"), ("permit_id", ""), ("issued_at", "2026-12-27T00:00:00Z"),
                         ("resolves_hold_receipt_ref", {"uri": "wrong"}), ("approved_max_amount", ex.usd("1e0"))):
        other = _select(deepcopy(cases["C04"]), **{field: value})
        yield "permit/schema-" + field, other, lineage, "PERMIT_SCHEMA_INVALID"

    op = deepcopy(cases["C07"]["original"])
    del op["constraints"]["max_amount"]
    for value in (ex.usd("24.99999999"), {"currency": "JPY", "value": "25"}):
        other = _select(successor(cases["C07"], op), approved_max_amount=value)
        yield "uncapped/" + value["currency"], other, lineage, "PERMIT_AMOUNT_MISMATCH"
    other = deepcopy(cases["C04"])
    other["prior"]["admission_receipt"]["expires_at"] = lc.ISSUED
    _select(other, resolves_hold_receipt_ref=ac.reference(ac.encode(other["prior"]["admission_receipt"])))
    yield "held/expired-ticket", other, lineage, None
    for key in sorted(lc.LINEAGE_INPUTS):
        other = deepcopy(cases["C01"])
        other[key] = lc.inputs(cases["C04"])[key]
        yield "selector/" + key, other, lineage, "PERMIT_NOT_SELECTED"
        yield "selector/null-" + key, {**cases["C01"], key: None}, lineage, "PERMIT_NOT_SELECTED"

    # Two faults per row. These expectations also specify the precedence.
    other = deepcopy(cases["C08"])
    del other["permit"]
    yield "priority/open-before-selection", other, lineage, "UNFENCED_EXECUTABLE_PREDECESSOR"
    other = deepcopy(cases["C04"])
    other["admission_receipt"]["subject"]["actor"] = "other"
    del other["authorized_permit_ref"]
    yield "priority/selection-before-gate", other, lineage, "PERMIT_NOT_SELECTED"
    other = _select(deepcopy(other), principal="other")
    yield "priority/gate-before-subject", other, lineage, "SUCCESSOR_NOT_EXECUTABLE"
    other = _select(deepcopy(cases["C04"]), principal="other", issued_at=ex.END)
    yield "priority/subject-before-time", other, lineage, "PERMIT_SUBJECT_MISMATCH"
    other = _select(deepcopy(cases["C04"]), issued_at=ex.END, resolves_hold_receipt_ref=ac.reference(b"{}"))
    yield "priority/time-before-hold", other, lineage, "PERMIT_AFTER_SUBMISSION"
    other = _select(deepcopy(cases["C04"]), expires_at=lc.SUBMITTED, resolves_hold_receipt_ref=ac.reference(b"{}"))
    yield "priority/expiry-before-hold", other, lineage, "SUBMISSION_OUTLASTS_PERMIT"
    other = deepcopy(cases["C06"])
    other["prior_attempt_state"] = "confirmed_unused_or_closed"
    yield "priority/state-before-hold-time", other, lineage, "PRIOR_ATTEMPT_STATE_UNCONFIRMED"
    other = _select(deepcopy(cases["C05"]), issued_at=ex.START)
    yield "priority/hold-time-before-target", other, lineage, "PERMIT_BEFORE_HOLD"
    other = _select(deepcopy(cases["C05"]), approved_operation_hash=ac.object_hash({}))
    yield "priority/target-before-hash", other, lineage, "PERMIT_CANDIDATE_MISMATCH"
    other = _select(deepcopy(cases["C04"]), approved_max_amount=ex.usd("31"), approved_operation_hash=ac.object_hash({}))
    yield "priority/held-cap-before-hash", other, lineage, "PERMIT_AMOUNT_MISMATCH"
    other = _select(deepcopy(cases["C04"]), approved_max_amount=ex.usd("29"), approved_operation_hash=ac.object_hash({}))
    yield "priority/hash-before-approved-cap", other, lineage, "PERMIT_OPERATION_MISMATCH"


def lineages(cases):
    resolved = cases["C04"]
    yield vector("unselected-permit", resolved, lineage=True, authorized_permit_ref=None)
    yield vector("absent-permit", resolved, lineage=True, permit_bytes=None)
    yield vector("reformatted-permit", resolved, lineage=True, permit_bytes=b" " + ac.encode(resolved["permit"]))
    yield vector("reformatted-hold", resolved, lineage=True,
                 prior_admission_receipt_bytes=b"\n" + ac.encode(resolved["prior"]["admission_receipt"]))
    yield vector("missing-prior", resolved, lineage=True, prior_admission_receipt_bytes=None)
    yield vector("missing-prior-pin", resolved, lineage=True, prior_expected_admission_request_ref=None)
    yield vector("missing-state", resolved, lineage=True, prior_attempt_state=None)
    yield vector("caller-declines", resolved, lineage=True, caller_policy={"required_terms": ["absent"]})
    for key, value in ([(k, "other") for k in lc.SUBJECT] + [
            ("extra", 0), ("issued_at", "2026-12-26T10:02:00.000001Z"), ("issued_at", lc.ISSUED),
            ("issued_at", "2026-12-26T10:00:59.999999Z"), ("expires_at", "2026-12-26T10:04:59.999999Z"),
            ("expires_at", "2026-12-26T10:05:00.0000001Z"), ("approved_operation_hash", ac.object_hash({})),
            ("approved_operation_hash", ac.object_hash({}) + "\n"), ("approved_max_amount", ex.usd("29.99")),
            ("approved_max_amount", ex.usd("31")), ("approved_max_amount", {"currency": "JPY", "value": "30"}),
            ("approved_max_amount", ex.usd("1.000000000")), ("resolves_hold_receipt_ref", None)]):
        raw = ac.encode({**resolved["permit"], key: value})
        yield vector(f"permit/{key}/{value}", resolved, lineage=True, permit_bytes=raw, authorized_permit_ref=ac.reference(raw))
    for raw in (b'{"a":1,"a":2}', b'{"a":1.1}', b'{}'):
        yield vector("permit-wire/" + raw.decode(), resolved, lineage=True, permit_bytes=raw, authorized_permit_ref=ac.reference(raw))
    opened = cases["C08"]
    for state in ("confirmed_unused_or_closed", "not_executable", None):
        yield vector("open-prior/" + str(state), opened, lineage=True, prior_attempt_state=state)
    denied = lc._attempt(resolved["prior"]["original"], {"supported_terms": []}, "ucp", prior=True)
    for linked in (False, True):
        case = deepcopy(resolved)
        case["prior"] = denied
        case["permit"]["resolves_hold_receipt_ref"] = ac.reference(ac.encode(denied["admission_receipt"])) if linked else None
        case["authorized_permit_ref"] = ac.reference(ac.encode(case["permit"]))
        yield vector("denied-prior/" + str(linked), case, lineage=True)
    for policy in ({"supported_terms": []}, {"term_replacements": {"quantity": 30}},
                   {"constraints": {"max_amount": ex.usd("26")}}, {"supported_terms": ["quantity"]}):
        op = resolved["original"]
        next_case = lc._attempt(op, {"supported_terms": list(op["target"]["requested_terms"]), **policy}, "ucp")
        case = {key: value for key, value in resolved.items() if key not in ("effective", "post_execution_receipt")}
        case.update(next_case)
        yield vector("successor/" + str(policy), case, lineage=True)


def main():
    cases = lc.scenarios()["cases"]
    comparison = lc.comparison({"cases": cases})
    samples = []
    for name, case in cases.items():
        samples.append({"name": name, **lc.wire(lc.inputs(case)), "expected": comparison["cases"][name]["vate"],
                        "ledgers": lc.ledger_inputs(case)})
    semantic = [{"name": name, **lc.wire(lc.inputs(case)), "expected": lc.read_case(case)}
                for name, case, _, _ in semantic_cases(cases)]
    print(json.dumps({"assessments": list(controls()), "comparisons": samples, "semantic": semantic,
                      "lineages": list(lineages(cases))}, allow_nan=False, separators=(",", ":")))


if __name__ == "__main__":
    main()

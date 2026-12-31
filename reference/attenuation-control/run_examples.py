"""Generate or check deterministic AL2 bundles without executing the operations."""

from __future__ import annotations

import argparse
from copy import deepcopy
from functools import cache
import importlib.util
import json
from pathlib import Path


@cache
def _load_control():
    # A concurrent import can publish the same path in sys.modules before it is ready.
    # Keep a private module and publish it as ac only after exec_module returns.
    path = Path(__file__).resolve().with_name("attenuation_control.py")
    spec = importlib.util.spec_from_file_location("_example_attenuation_control", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("attenuation control unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ac = _load_control()

EXAMPLES = Path(__file__).resolve().with_name("examples")
OWN = ["store_id", "period", "units", "sales", "returns", "stock", "hours"]
DISTRICT = ["peer_sales", "peer_units", "district_total"]
TERMS = {"credit_amount": 5000, "delivery_date": "2027-01-15"}
POLICY = {"policy_id": "example-receiver", "policy_version": "1", "policy_ref": "urn:example:policy"}
CALLER = {"allow_envelope_narrowing": True, "accept_partial": True}
START = "2026-12-26T10:00:00Z"
END = "2026-12-26T10:05:00Z"


def usd(value):
    return {"currency": "USD", "value": value}


def operation(action, items, **constraints):
    key = "requested_fields" if action == ac.DISCLOSE else "requested_terms"
    return {"preimage_profile": ac.PREIMAGE_PROFILE, "operation_id": "op-" + action,
            "action": action, "target": {"resource": "store:42/record", "audience": "urn:example:store",
                                        key: items},
            "constraints": {"tool_allowlist": [action], **constraints}}


def admission_request(original):
    return {"version": "vate-0.3", "profile": ac.al2.PROFILE,
            "request_id": "request-" + original["operation_id"], "transaction_id": original["operation_id"],
            "issued_at": START, "expires_at": END, "action": original["action"], "target": original["target"],
            "principal": "urn:example:manager", "actor": "urn:example:agent", "runtime": "urn:example:runtime",
            "audience": original["target"]["audience"], "input_hash": ac.object_hash(original),
            "constraints": original["constraints"],
            "evidence_refs": [{"type": "mission_permit", **ac.reference(ac.encode({
                "operation_id": original["operation_id"], "input_hash": ac.object_hash(original)}))}]}


def issue(request, original, policy):
    return ac.issue_admission(ac.encode(request), ac.encode(original), receiver_policy={**POLICY, **policy},
                              issued_at=START, receipt_id="urn:example:admission:" + request["request_id"],
                              verifier_id="urn:example:receiver")


def post(receipt, effective, effects):
    return {"version": receipt["version"], "profile": receipt["profile"], "receipt_type": "post_execution",
            "receipt_id": "urn:example:post:" + receipt["request"]["request_id"], "issued_at": END,
            "issuer": {"id": receipt["subject"]["runtime"], "role": "runtime"},
            "admission": {"receipt_id": receipt["receipt_id"], "uri": receipt["receipt_id"],
                          "digest": ac.digest(ac.encode(receipt)), "decision": receipt["decision"]["outcome"]},
            "execution": {"transaction_id": receipt["request"]["transaction_id"],
                          "runtime": receipt["subject"]["runtime"], "started_at": START, "finished_at": END,
                          "effective_request_hash": ac.object_hash(effective)},
            "result": {"outcome": "success", "output_hash": ac.object_hash(effects),
                       "side_effects": effects, "policy_violations": []}}


def assess(bundle, selected):
    artifacts = {}
    for name in ("original", "admission_request", "effective"):
        if name in bundle:
            raw = ac.encode(bundle[name])
            artifacts[ac.reference(raw)["uri"]] = raw
    post = ac.encode(bundle["post_execution_receipt"]) if "post_execution_receipt" in bundle else None
    return ac.assess_attenuation_control(
        ac.encode(bundle["admission_receipt"]), artifacts, expected_admission_request_ref=selected,
        caller_policy=bundle["caller_policy"], post_execution_receipt=post,
        purpose_requirements=bundle["purpose_requirements"])


def bundle(original, receiver, caller, purpose, effects=None):
    request = admission_request(original)
    selected = ac.reference(ac.encode(request))
    receipt_bytes, effective_bytes = issue(request, original, receiver)
    receipt = ac.decode(receipt_bytes)
    result = {"original": original, "admission_request": request, "admission_receipt": receipt,
              "caller_policy": caller, "purpose_requirements": purpose}
    if effective_bytes is not None:
        result["effective"] = ac.decode(effective_bytes)
    if effects is not None:
        result["post_execution_receipt"] = post(receipt, result["effective"], effects)
    result["assessment"] = assess(result, selected)
    return deepcopy(result)


def examples():
    order = operation("commerce.order", {"amount": usd("25.00")}, max_amount=usd("1000.00"))
    yield "guardrail-cap-narrow", bundle(
        order, {"supported_terms": ["amount"], "constraints": {"max_amount": usd("30.00")}},
        {**CALLER, "required_terms": ["amount"]}, {"needed_terms": ["amount"]},
        [{"effect_type": "state_transition", "amount": usd("25.00"),
          "transitions": {"amount": {"before": None, "after": usd("25.00")}}}])

    all_fields = operation(ac.DISCLOSE, OWN + DISTRICT)
    permitted = {"allowed_fields": OWN, "withheld": ["peer_sales"]}
    mine = {**CALLER, "required_fields": ["store_id", "sales"]}
    own_check = {"needed_fields": ["store_id", "sales"]}
    ranking = {"needed_fields": ["sales", "peer_sales", "district_total"]}
    disclosure = [{"effect_type": "field_disclosure", "disclosed_fields": OWN}]
    yield "partial-disclosure-accepted", bundle(all_fields, permitted, mine, own_check, disclosure)
    yield "permitted-fields-allow", bundle(operation(ac.DISCLOSE, OWN), permitted, mine, own_check, disclosure)
    yield "partial-disclosure-purpose-split", bundle(all_fields, permitted, mine, ranking, disclosure)
    yield "partial-disclosure-declined", bundle(
        all_fields, permitted, {**CALLER, "required_fields": ranking["needed_fields"]}, ranking)
    yield "no-fields-denied", bundle(all_fields, {"allowed_fields": []}, mine, own_check)

    yield "substantive-term-hold", bundle(
        operation("commerce.order", {"quantity": 100}),
        {"supported_terms": ["quantity"], "term_replacements": {"quantity": 60}},
        CALLER, {"needed_terms": ["quantity"]})

    revision = operation("reservation.modify", TERMS)
    required = {**CALLER, "required_terms": list(TERMS)}
    purpose = {"needed_terms": list(TERMS)}
    # The first two receivers claim to support both terms. Check what they actually report.
    claimed = {"supported_terms": list(TERMS)}
    yield "unapplied-term-raw-echo-trap", bundle(
        revision, claimed, required, purpose, [{"kind": "credit", **TERMS}])
    yield "unapplied-term-unchanged-date", bundle(
        revision, claimed, required, purpose,
        [{"effect_type": "state_transition", "transitions": {
            "credit_amount": {"before": 0, "after": 5000},
            "delivery_date": {"before": "2026-12-26", "after": "2026-12-26"}}}])
    yield "unapplied-term-declined", bundle(revision, {"supported_terms": ["credit_amount"]}, required, purpose)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group(required=True)
    options.add_argument("--check", action="store_true", help="compare every generated bundle with the fixed files")
    options.add_argument("--output", type=Path, help="write the bundles to a new or empty directory")
    args = parser.parse_args()
    if args.output:
        try:
            if args.output.exists() and not args.output.is_dir():
                parser.error("output must be a directory")
            args.output.mkdir(parents=True, exist_ok=True)
            if any(args.output.iterdir()):
                parser.error("output directory must be empty")
        except OSError as exc:
            parser.error(f"cannot prepare output directory: {exc}")
    names = set()
    for name, sample in examples():
        report = sample["assessment"]
        admission, caller = report["admission_layer"], report["caller_acceptance_layer"]
        effects, purpose = report["execution_effect_layer"], report["purpose_layer"]
        if not admission["pass"]:
            raise SystemExit(f"{name}: {admission['reason_codes']}")
        filename = name + ".json"
        names.add(filename)
        raw = (json.dumps(sample, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
        if args.check:
            path = EXAMPLES / filename
            if path.is_symlink() or not path.is_file() or path.read_bytes() != raw:
                raise SystemExit(f"example differs: {filename}")
        else:
            (args.output / filename).write_bytes(raw)
        print(name, admission["control_kind"], caller["status"], effects["reason_codes"] or
              effects.get("outcome", effects["status"]), purpose["purpose_status"], sep=" | ")
    if args.check:
        extras = sorted(path.name for path in EXAMPLES.iterdir() if path.name not in names)
        if extras:
            raise SystemExit(f"unexpected example entries: {', '.join(extras)}")
    print(f"{len(names)} examples {'matched' if args.check else 'written'}")


if __name__ == "__main__":
    main()

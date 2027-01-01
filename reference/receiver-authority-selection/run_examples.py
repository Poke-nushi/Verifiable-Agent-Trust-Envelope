"""Regenerate stand-alone receiver bundles using only public test scalars."""

import argparse
import base64
from copy import deepcopy
from functools import lru_cache
from hashlib import sha256
import hmac
import json
from importlib import import_module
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


def octets(value):
    return value.to_bytes(32, "big")


def test_key(scalar):
    if scalar not in (1, 2, 3, 4):
        raise ValueError("public test scalars only")
    der = jcs.SPKI_PREFIX + b"".join(map(octets, jcs.multiply(scalar)))
    return dict(key_sha256=jcs.sha(der), spki_der_base64=base64.b64encode(der).decode())


KEYS = {k: test_key(k) for k in (1, 2, 3, 4)}


@lru_cache(maxsize=128)
def sign(raw, kind, scalar):
    """RFC 6979 / SHA-256. Variable-time fixture code, never use with secret keys."""
    header = dict(alg="ES256", typ=reader.expected_type(kind), kid=KEYS[scalar]["key_sha256"])
    protected = jcs.b64url(reader.canonical_json_bytes(header))
    message = protected + b"." + jcs.b64url(jcs.canonicalize_jcs_json(raw))
    z = int.from_bytes(sha256(message).digest(), "big")
    key, v = b"\x00" * 32, b"\x01" * 32
    for marker in (b"\x00", b"\x01"):
        key = hmac.digest(key, v + marker + octets(scalar) + octets(z % jcs.N), "sha256")
        v = hmac.digest(key, v, "sha256")
    while True:
        v = hmac.digest(key, v, "sha256")
        k = int.from_bytes(v, "big")
        if 1 <= k < jcs.N:
            r = jcs.multiply(k)[0] % jcs.N
            s = pow(k, -1, jcs.N) * (z + r * scalar) % jcs.N
            if r and s:
                return (protected + b".." + jcs.b64url(octets(r) + octets(s))).decode()
        key = hmac.digest(key, v + b"\x00", "sha256")
        v = hmac.digest(key, v, "sha256")


def at(hour):
    return f"2027-01-01T{hour:02}:00:00Z"


def append_delivery(case, event):
    case["deliveries"].append(event)
    case["current_revision"]["included_delivery_count"] = len(case["deliveries"])


def add_operation(case, op, *, attenuated=False, runtime_key=2, received=10):
    plan = case["current_revision"]
    binding = dict(transaction_id="order-" + op, runtime="warehouse", action_binding_digest=jcs.sha(op.encode()))
    context = dict(**binding, action="reserve", expected_effective_request_hash=jcs.sha(("reserve-" + op).encode()))
    effective_hash = context["expected_effective_request_hash"]
    admission = dict(**binding, receipt_type="admission", receipt_id="adm-" + op, action="reserve",
                     issued_at=at(7), expires_at=at(10), issuer_id="reviewer", role="verifier",
                     request=dict(input_hash=effective_hash), decision=dict(outcome="allow"))
    if attenuated:
        admission["request"]["input_hash"] = jcs.sha(b"original")
        admission["decision"]["outcome"] = "attenuate"
        admission["attenuation"] = dict(effective_request_hash=effective_hash, require_new_permit=False,
            effective_constraints=dict(max_amount=dict(currency="USD", value=100), allowed_tools=["reserve"]))
    post = dict(**binding, receipt_type="post_execution", receipt_id="post-" + op, action="reserve",
                issued_at=at(9), executed_at=at(8), issuer_id="warehouse", role="runtime",
                admission_receipt_id=admission["receipt_id"], admission_digest=jcs.sha(reader.canonical_json_bytes(admission)),
                effective_request_hash=effective_hash,
                side_effects=dict(reported_amount=101, currency="USD", tool_used="reserve"))
    for receipt, scalar in ((admission, 1), (post, runtime_key)):
        kind = receipt["receipt_type"]
        name = op + "-" + kind
        plan["requirements"].append(dict(requirement_id=name, operation_id="Op-" + op, record_kind=kind,
            expected_context=deepcopy(context), obligation="required", due_at=at(12)))
        plan["authority_policy"]["grants"].append(dict(**binding, grant_id="grant-" + name,
            issuer_id=receipt["issuer_id"], role=receipt["role"], record_kind=kind,
            key_sha256=KEYS[scalar]["key_sha256"], valid_from=at(6), valid_until=at(20)))
        raw = reader.canonical_json_bytes(receipt)
        case["objects"][jcs.sha(raw)] = raw.decode()
        append_delivery(case, dict(event_id="event-" + name, entry_id=op, received_at=at(received),
                                   record_slot=kind, payload_sha256=jcs.sha(raw), proof_jws=sign(raw, kind, scalar)))


def bundle(*, operations="AB", attenuated=False, cutoff=13):
    policy = dict(policy_id="policy-1", verification_keys=deepcopy([KEYS[i] for i in (1, 2, 3)]), grants=[])
    plan = dict(revision=1, review_set_id="orders", namespace="branch-7", evaluator_profile=reader.V1,
                assessment_cutoff=at(cutoff), evaluation_time=at(cutoff), included_delivery_count=0, inventory_state="closed",
                previous_report_sha256=None, revision_basis_digest=None, requirements=[], authority_policy=policy)
    result = dict(schema_version=reader.CONTRACT, receiver_id="receiver-1", objects={}, deliveries=[],
                  current_revision=plan, prior_saved_reports=[])
    for op in operations:
        add_operation(result, op, attenuated=attenuated and op == "A")
    return result


def revise(case, cutoff=15):
    saved = reader.assess_receiver_authority_selection(case)
    case["prior_saved_reports"].append(saved)
    plan = case["current_revision"]
    plan.update(revision=plan["revision"] + 1, previous_report_sha256=reader.report_sha256(saved),
                revision_basis_digest=jcs.sha(("review-" + str(cutoff)).encode()),
                assessment_cutoff=at(cutoff), evaluation_time=at(cutoff), included_delivery_count=len(case["deliveries"]))
    return plan


def omit(case, count):
    for _ in range(count):
        del case["objects"][case["deliveries"].pop()["payload_sha256"]]
    case["current_revision"]["included_delivery_count"] = len(case["deliveries"])
    return case


def replace_receipt(case, index, scalar, **changes):
    event = case["deliveries"][index]
    receipt = json.loads(case["objects"].pop(event["payload_sha256"]))
    receipt.update(changes)
    raw = reader.canonical_json_bytes(receipt)
    case["objects"][jcs.sha(raw)] = raw.decode()
    event.update(payload_sha256=jcs.sha(raw), proof_jws=sign(raw, receipt["receipt_type"], scalar))
    return receipt


def wrong_role():
    case = bundle()
    changed = replace_receipt(case, 0, 2, issuer_id="warehouse", role="runtime")
    replace_receipt(case, 1, 2, admission_digest=jcs.sha(reader.canonical_json_bytes(changed)))
    return case


def late_arrival():
    case = bundle(cutoff=11)
    event = case["deliveries"][-1]
    event["received_at"] = at(12)
    case["current_revision"]["included_delivery_count"] -= 1
    revise(case)
    return case


def rotation(*, retire=True):
    case = bundle(operations="A")
    policy = revise(case)["authority_policy"]
    policy["policy_id"] = "policy-2"
    if retire:
        policy["grants"][1]["valid_until"] = at(15)
    add_operation(case, "B", runtime_key=3, received=14)
    for req in case["current_revision"]["requirements"][2:]:
        req["due_at"] = at(15)
    return case


def upgrade():
    case = bundle(attenuated=True)
    revise(case)["evaluator_profile"] = reader.V2
    return case


def examples():
    return {
        "complete-two-operation-satisfied.json": bundle(),
        "omitted-operation-missing-block.json": omit(bundle(), 2),
        "wrong-role-valid-signature-denied.json": wrong_role(),
        "late-arrival-preserves-revision-one.json": late_arrival(),
        "key-rotation-policy-change-preserves-prior.json": rotation(),
        "evaluator-v2-upgrade-catches-cap-preserves-v1.json": upgrade(),
    }


def serialize(obj):
    return (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def fixed_files(folder, files, write):
    if write:
        folder.mkdir(parents=True, exist_ok=False)
    elif set(p.name for p in folder.glob("*.json")) != set(files):
        raise ValueError("unexpected fixture set")
    for name, obj in files.items():
        raw = serialize(obj)
        if write:
            with (folder / name).open("xb") as out:
                out.write(raw)
        elif (folder / name).read_bytes() != raw:
            raise ValueError("fixed file differs: " + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--output", type=Path)
    args = parser.parse_args()
    files = {name: dict(input=case, assessment=reader.assess_receiver_authority_selection(case))
             for name, case in examples().items()}
    fixed_files(args.output or HERE / "examples", files, bool(args.output))
    for name, row in files.items():
        print(name, row["assessment"]["review_disposition"])


if __name__ == "__main__":
    main()

"""Recheck a held purchase and a separate purchase after the hold expires. No checkout."""

from datetime import timedelta
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
from authority import (ACTOR, AUDIENCE, NOW, PRINCIPAL, RUNTIME, SECOND, TARGET, TOOL,
                       Instruction, b, caller, jwt, purchase, request_id, sign_fixture)
from store import Store
from purchase_reauthorization import Admission, check_submission, review


def instruction_for_cap(shop, offer, statement, cap, *, until, principal=PRINCIPAL):
    """Fixture only. Sign a buyer ceiling that differs from the merchant's policy."""
    source, policy = shop.authority, shop.verifier.policy
    original = purchase(offer, policy={"max_amount": cap})
    key = request_id(offer, statement)
    raw = b.encode(original)
    expiry = min(offer["expires_at"], statement.get("expires_at", offer["expires_at"]), key=b.core.parse_time)
    request = {"version": b.core.VERSION, "profile": b.core.PROFILE, "request_id": key,
               "transaction_id": original["operation_id"], "action": b.ACTION, "target": TARGET,
               "actor": ACTOR, "principal": principal, "runtime": RUNTIME, "audience": AUDIENCE,
               "issued_at": b.core.iso(shop.now), "expires_at": expiry,
               "input_hash": b.object_hash(original), "constraints": original["constraints"],
               "evidence_refs": [{"type": "local_policy", "uri": policy["policy_ref"],
                                  "media_type": "application/json", "digest": b.digest(b.encode(policy))}]}
    issued = int(shop.now.timestamp())

    def sign(kind, **claims):
        header = {"alg": "ES256", "typ": kind, "kid": key}
        times = {"iat": issued, "nbf": issued, "exp": until, "aud": AUDIENCE}
        return sign_fixture(source.node, b.encode(header), b.encode({**times, **claims}))

    issuer = "urn:example:mock-shop:runtime-issuer"
    token, runtime_key = sign(jwt.TOKEN_TYPE, iss=issuer, sub=RUNTIME,
                              vate_context_hash=b.runtime_context_hash(b.encode(request), raw))
    request["evidence_refs"].append({"type": "runtime_attestation", "uri": "urn:example:mock-shop:runtime-proof",
                                     "media_type": jwt.MEDIA_TYPE, "digest": b.digest(token)})
    wrapper = b.encode(request)
    proof, actor_key = sign(caller.TOKEN_TYPE, iss=ACTOR, sub=ACTOR, grant_id=key,
                            request_sha256=b.digest(wrapper)["value"], original_sha256=b.digest(raw)["value"])
    source.runtime_grants.append(jwt.RuntimeIssuerGrant(issuer, key, runtime_key, RUNTIME, AUDIENCE, issued, until))
    source.actor_grants.append(caller.DelegationGrant(key, principal, ACTOR, key, actor_key, RUNTIME, AUDIENCE,
                              TARGET["resource"], b.ACTION, cap["currency"], cap["value"], (TOOL,), issued, until))
    return Instruction(wrapper, raw, token, proof)


def submit(shop, offer, instruction, *, hold=False, approval_context=None):
    """Issue a fixture receipt. Only the initial request and bare controls omit the approval check."""
    # The common verifier supports other modes. This shop requires a current caller grant.
    b.need(shop.verifier.caller_authorizer is not None, "CALLER_AUTHORIZER_NOT_CONFIGURED")
    # Evaluate the approval and the signed request at the same receiver-selected instant.
    now = shop.now
    if approval_context is not None:
        if "delivery_at" in offer["terms"]:
            # Only the scheduled store can establish the buyer's live cutoffs and withdrawals.
            check_current = getattr(shop, "check_current_permit", None)
            b.need(callable(check_current), "CURRENT_APPROVAL_REQUIRED")
            check_current(approval_context["permit"], now)
        b.need(review(**approval_context, at=b.core.iso(now)) == "admission_required", "APPROVAL_NOT_MATCHED")
        approval = b.decode(approval_context["permit"])
        if approval["held_receipt_ref"] is not None:
            prior = b.decode(approval_context["held"].receipt)
            b.need(prior["verifier"]["id"] == shop.verifier.verifier_id, "OTHER_ADMISSION")
        check_submission(instruction.request, instruction.original, offer=offer, approval=approval,
                         request_id=request_id, at=now)
    result = shop.verifier.admit(instruction.request, original=instruction.original, now=now,
        evidence_artifacts={"urn:example:mock-shop:runtime-proof": instruction.runtime_token},
        caller_proof=instruction.actor_proof, require_new_permit=hold)
    return Admission(result.request, result.original, result.effective, result.receipt, b.encode(offer))


def start(shop, cart="A"):
    shop.add_cart(cart, price_minor=3300)
    offer = shop.offer(cart)
    instruction = instruction_for_cap(shop, offer, {}, {"currency": "JPY", "value": "6000"}, until=SECOND + 10)
    return submit(shop, offer, instruction, hold=True)


def approve(offer, at, *, held_receipt_ref, display=None, expires_at=None):
    """Synthetic decision by the buyer, independent of the agent's signed instruction."""
    decision = {"principal": PRINCIPAL, "offer_ref": b.reference(b.encode(offer)),
                "operation": purchase(offer), "issued_at": b.core.iso(at),
                "expires_at": offer["expires_at"] if expires_at is None else expires_at,
                "held_receipt_ref": held_receipt_ref}
    if "delivery_at" in offer["terms"]:
        b.need(type(display) is bytes, "DISPLAY_REQUIRED")
        shown = b.decode(display)
        b.exact(shown, {"principal", "offer", "observed_at"})
        b.need(shown["principal"] == PRINCIPAL and shown["offer"] == offer, "OTHER_DISPLAY")
        observed = b.core.safe_parse_time(shown["observed_at"])
        b.need(observed is not None and observed <= at, "DISPLAY_AFTER_APPROVAL")
        decision.update(operation_id=offer["operation_id"], revision=offer["revision"],
                        display_ref=b.reference(display))
    return b.encode(decision)


def readmit(shop, cart, permit, instruction, *, selected, held=None, held_ref=None,
            held_statement=b"{}", require_new_permit=False):
    """The fixture operator supplies the buyer's selection separately from the signed inputs."""
    b.need(shop.cart_owner(cart) == PRINCIPAL, "OTHER_BUYER")
    offer = shop.offer(cart)
    context = dict(principal=PRINCIPAL, current_offer=b.encode(offer), request_id=request_id,
                   authorized_permit_ref=selected, permit=permit,
                   held=held, held_receipt_ref=held_ref, held_statement=held_statement)
    later = submit(shop, offer, instruction, hold=require_new_permit, approval_context=context)
    return dict(**context, at=b.core.iso(shop.now), later=later, later_receipt_ref=b.reference(later.receipt))


def example(*, independent):
    with TemporaryDirectory() as tmp:
        shop = Store(Path(tmp) / "shop")
        prior = start(shop)
        held_ref = b.reference(prior.receipt)
        shop.now = NOW + timedelta(seconds=12 if independent else 2)
        offer = shop.offer("A")
        # Only this local fixture operator supplies the buyer's selection.
        approved = approve(offer, shop.now, held_receipt_ref=None if independent else held_ref)
        selected = b.reference(approved)
        shop.now += timedelta(seconds=1)
        instruction = shop.authority.issue(offer, b.decode(approved), now=shop.now)
        history = {} if independent else {"held": prior, "held_ref": held_ref}
        records = readmit(shop, "A", approved, instruction, selected=selected, **history)
        status = shop.verifier.dispatch_status(b.decode(prior.request)["request_id"]).state
        b.need(status == "not_executable" and not shop.order_ids(), "UNEXPECTED_STORE_STATE")

    # The reader needs the selected copies, with no store connection or actor proof.
    return {"at": records["at"], "original_status": status,
            "held_until": b.decode(prior.receipt)["expires_at"],
            "purchase": b.decode(prior.effective)["payload"]["amount"],
            "without_selection": review(**{**records, "authorized_permit_ref": None}),
            "after": review(**records)}


if __name__ == "__main__":
    print(json.dumps([example(independent=mode) for mode in (False, True)], indent=2))

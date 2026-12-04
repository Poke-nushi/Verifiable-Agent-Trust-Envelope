"""Merchant-side use of the trusted budget service and the existing VATE receipts."""
from datetime import datetime
import sqlite3

from authority import AUDIENCE, PRINCIPAL, SELECTED_AT, b
from order_review import ORDER_VIEW, check_admission_inputs, order_checks, selected_purchase
from budget import POLICY, PURCHASE_POLICY, cents, ref, require


def retain(shop, cart):
    row = shop.approval(cart)
    choice = {"order_id": cart, "operation_id": shop.offer(cart)["operation_id"], "principal": PRINCIPAL,
              "request_ref": b.reference(row["selected_request"]), "source": "local-mock-merchant",
              "reason": "selected before either budget reservation", "selected_at": b.core.iso(SELECTED_AT),
              "offer": b.decode(row["offer"]), "approval": b.decode(row["approval"]), "record_contract": ORDER_VIEW}
    return {"choice": choice, "budget_policy_ref": ref(POLICY),
            **{k: row[k].decode("utf-8") for k in ("selected_request", "original", "effective", "receipt")}}


def selected_binding(selection):
    choice = selection["choice"]
    require(selection["budget_policy_ref"] == ref(POLICY), "receiver selected a different budget")
    request, original, effective, receipt = (selection[k].encode("utf-8") for k in
                                             ("selected_request", "original", "effective", "receipt"))
    operation, offer = selected_purchase(choice, request, original, policy=PURCHASE_POLICY)
    expected_policy = {k: PURCHASE_POLICY[k] for k in ("policy_id", "policy_version", "policy_ref")}
    require(b.decode(receipt)["policy"] == expected_policy, "unexpected admission policy")
    policy_refs = [item for item in b.decode(request)["evidence_refs"] if item["type"] == "local_policy"]
    require(policy_refs == [{"type": "local_policy", "uri": PURCHASE_POLICY["policy_ref"],
                             "media_type": "application/json", "digest": b.digest(b.encode(PURCHASE_POLICY))}],
            "selected request uses a different purchase policy")
    review = check_admission_inputs(receipt, choice, request, original, effective)
    require(review == {"admission_binding": "matched", "decision_allows_immediate_execution": True},
            "receipt does not authorize the selected purchase")
    payload = b.decode(effective)["payload"]
    require(payload == operation["payload"] and choice["principal"] == POLICY["principal"]
            and operation["target"]["audience"] == POLICY["merchant"] == AUDIENCE, "purchase outside budget scope")
    money = payload["amount"]
    minor = cents(money)
    require(0 < minor <= POLICY["limit_minor"], "amount outside fixture scope")
    return {"policy_ref": selection["budget_policy_ref"], "order_id": offer["terms"]["order_id"],
            "operation_id": operation["operation_id"], "currency": money["currency"], "amount_minor": minor,
            "request_ref": choice["request_ref"], "admission_ref": b.reference(receipt)}


def match_reservation(binding, reservation):
    require(b.encode(binding) == b.encode(reservation), "reservation does not match the selected purchase")


class ConditionalCheckout:
    """Both trial checkout routes share this gate. Only a newly acquired hold can submit."""

    def __init__(self, shop, ledger, selections):
        self.shop, self.ledger = shop, ledger
        self.bindings = {cart: selected_binding(selection) for cart, selection in selections.items()}
        require(all(cart == binding["order_id"] for cart, binding in self.bindings.items()),
                "receiver selection is filed under another order")

    def cart_owner(self, cart):
        return self.shop.cart_owner(cart)

    def order(self, cart):
        return self.shop.order(cart)

    def _new_order_refusal(self, binding, approval):
        if merchant_decline(self.shop, binding) is not None:
            return self.shop.decline_response()

        offer = self.shop.offer(binding["order_id"])
        try:
            self.shop.check_terms(offer, approval)
        except b.Invalid as exc:
            if exc.cause not in {"INPUT_HASH_MISMATCH", "STORE_OFFER_REVISION_MISMATCH"}:
                raise
            return 409, {"status": "terms_changed", "reason": exc.cause, "operation": offer}

        receipt = b.decode(approval["receipt"])
        issued = b.core.parse_time(receipt["issued_at"])
        expires = b.core.parse_time(receipt["expires_at"])
        now = self.shop.now
        require(isinstance(now, datetime) and now.utcoffset() is not None, "checkout clock unavailable")
        if not issued <= now <= expires:
            return 403, {"status": "not_authorized", "reason": "DISPATCH_OUTSIDE_WINDOW"}
        return None

    def confirm(self, cart, *, principal):
        if principal != PRINCIPAL or self.cart_owner(cart) != principal or cart not in self.bindings:
            return 404, {"status": "unavailable"}
        binding = self.bindings[cart]
        row = self.shop.approval(cart)
        try:
            require(row is not None and b.reference(row["receipt"]) == binding["admission_ref"]
                    and b.reference(row["selected_request"]) == binding["request_ref"], "selected approval changed")
            result = self.ledger.lookup(binding)
            if result is None:
                refusal = self._new_order_refusal(binding, row)
                if refusal is None:
                    result = self.ledger.reserve(binding, self.shop.now)
                else:
                    # A concurrent checkout may have reserved this purchase while we checked it.
                    result = self.ledger.lookup(binding)
                    if result is None:
                        return refusal
            state, reservation = result
            if state == "insufficient":
                return 403, {"status": "shared_budget_insufficient"}
            match_reservation(binding, reservation)
        except (ValueError, sqlite3.Error):
            return 503, {"status": "budget_or_selection_unconfirmed"}
        if state == "new":
            return self.shop.confirm(cart, principal=principal)
        if state == "committed":
            return 200, {"status": "already_confirmed", "reservation_ref": ref(reservation)}
        if state == "released":
            return 403, {"status": "operation_finally_declined"}
        return 202, {"status": "held_for_reconciliation"}


def merchant_decline(shop, binding):
    """Read the merchant's terminal operation fence and order absence in one DB snapshot."""
    cart = binding["order_id"]
    with shop.db() as db:
        row = db.execute("""SELECT c.declined,a.receipt,a.selected_request,o.id AS order_row
                            FROM carts c JOIN approvals a ON a.id=c.id LEFT JOIN orders o ON o.id=c.id
                            WHERE c.id=?""", (cart,)).fetchone()
    if row and row["declined"] and row["order_row"] is None:
        require(b.reference(row["receipt"]) == binding["admission_ref"]
                and b.reference(row["selected_request"]) == binding["request_ref"], "decline concerns another approval")
        return {"merchant": AUDIENCE, "operation_finally_declined": binding, "order_present": False}
    return None


def resolution(selection, reservation, evidence):
    """Interpret evidence from the preselected mock merchant and its read-only order API."""
    binding = selected_binding(selection)
    match_reservation(binding, reservation)
    readback, post, decline = (evidence[k] for k in ("readback", "post", "decline"))
    http, body = readback
    if http == 202 and body == {"status": "no_record_at_read"} and post is None:
        if decline is None:
            return "held"
        expected = {"merchant": AUDIENCE, "operation_finally_declined": binding, "order_present": False}
        require(b.encode(decline) == b.encode(expected),
                "terminal refusal concerns another purchase")
        return "released"
    require(http == 200 and decline is None and isinstance(post, dict), "outcome not established")
    receipt = b.decode(selection["receipt"].encode())
    verifier = b.core.VateVerifier(verifier_id="did:web:shop.example", policy=PURCHASE_POLICY)
    linked = verifier.validate_post_execution_linkage(receipt, post)
    operation = b.decode(selection["effective"].encode())
    checked = order_checks(b.encode(body), b.encode(post), operation, selection["choice"]["offer"],
                           received_at=None, max_store_clock_lead_seconds=None)
    require(linked["outcome"] == "success" and checked["readback_status"] == "recorded"
            and all(x == "matched" for x in checked["selected_terms"].values())
            and all(x == "matched" for x in checked["report_readback"].values()), "store result differs from selection")
    return "committed"


def reconcile(ledger, selection, evidence):
    cart = selection["choice"]["order_id"]
    row = next((r for r in ledger.snapshot()["reservations"] if r["binding"]["order_id"] == cart), None)
    require(row is not None, "no matching reservation")
    state = resolution(selection, row["binding"], evidence)
    if state != "held":
        ledger.resolve(row["binding"], state, evidence)
    return state if state != "held" else row["state"]

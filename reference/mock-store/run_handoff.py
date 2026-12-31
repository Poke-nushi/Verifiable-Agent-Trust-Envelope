"""Make one synthetic purchase, discard the response, and review saved evidence offline."""

from dataclasses import replace
from datetime import timedelta
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
from authority import CHECKOUT_AT, NOW, PRINCIPAL, SECOND, SELECTED_AT, b
from order_handoff import Observation, ReviewDesk
from run_access_trial import buyer_selection
from store import Store


def at(seconds):
    return b.core.iso(NOW + timedelta(seconds=seconds))


JOB = "stock-41"
SUPPLIER = "mock-store/order-read"
EARLY, LATE = "2026-11-28T08:00:00Z", "2026-11-28T11:00:00Z"


class ScheduledStore(Store):
    """The offer commitment covers delivery time even though the order row omits it."""

    source = SUPPLIER
    intake_route = "api"

    def __init__(self, directory, **kwargs):
        super().__init__(directory, **kwargs)
        self._posted_routes = {}

    @classmethod
    def _offer(cls, db, cart):
        offer = super()._offer(db, cart)
        offer["terms"]["delivery_at"] = EARLY
        return offer

    def _commit_order(self, effective, checkpoint):
        # A separate reservation book knows the supplier's admission and intake
        # ticket. It never receives the buyer's private submission file.
        super()._commit_order(effective, checkpoint)
        cart = b.decode(effective)["payload"]["order_id"]
        self._posted_routes[cart] = self.intake_route
        check = b.decode(checkpoint)
        self.reservation = {"receipt_ref": check["receipt_ref"], "ticket": "T-41", "route": self.intake_route,
                            "principal": check["caller_authorization"]["principal"],
                            "accepted_at": b.core.iso(self.now)}

    def posting(self, cart, *, observed_at, received_at):
        """The journal reads its own checkpoint, independently of the reservation."""
        view, check = self._execution_record(cart)
        route = self._posted_routes[cart]
        scope = {"ticket": "T-41", "route": route, "receipt_ref": check["receipt_ref"],
                 "principal": check["caller_authorization"]["principal"]}
        readback = b.encode({"status": "recorded", "order": view["order"]})
        return Observation(self.source, received_at, b.encode({**scope, "observed_at": observed_at,
                           "checked": [route], "readback": readback.decode()}))


def retain_submission(shop, *, selected_at, sent_at, authority_from, authority_until, permit_ref=None,
                      cart=JOB, source=SUPPLIER):
    """Keep the buyer's selection and the exact checkout inputs before sending."""
    row = shop.approval(cart)
    buyer = buyer_selection(shop, cart, PRINCIPAL, selected_at=selected_at)
    buyer["source"] = source
    copy = {"selection": b.encode(buyer).decode(), "request": row["selected_request"].decode(),
            "original": row["original"].decode(), "effective": row["effective"].decode(),
            "admission": row["receipt"].decode(), "ticket": "T-41", "route": "api",
            "sent_at": sent_at, "authority_from": authority_from, "authority_until": authority_until}
    if permit_ref is not None:
        b.need(permit_ref == b.reference(row["approval"]), "UNSELECTED_PERMIT")
        copy["permit_ref"] = permit_ref
    dispatch = b.encode(copy)
    selection = b.encode({"job": cart, "principal": PRINCIPAL, "source": source,
                          "dispatch_ref": b.reference(dispatch), "routes": ["api", "web"],
                          "posting_proves_acceptance": False, "final_empty": True})
    return {"selection": selection, "dispatch": dispatch}


def sample(*, shown_at=None, omit_delivery=False, approval_for=8, authority_for=12):
    with TemporaryDirectory() as tmp:
        shop = ScheduledStore(Path(tmp) / "shop")
        shop.add_cart(JOB, price_minor=4000)
        offer = shop.offer(JOB)
        shown = b.decode(b.encode(offer))
        if omit_delivery:
            del shown["terms"]["delivery_at"]
        display = b.encode({"principal": PRINCIPAL, "offer": shown, "observed_at": shown_at or at(-1)})
        approval = {"operation_id": offer["operation_id"], "revision": offer["revision"],
                    "approver": "mock-store-operator", "approved_at": SECOND,
                    "until": at(approval_for), "display_ref": b.reference(display)}
        shop.provision_approval(JOB, approval, operator_offer=offer)
        records = retain_submission(shop, selected_at=SELECTED_AT, sent_at=at(2),
                                    authority_from=at(-2), authority_until=at(authority_for))
        shop.now = CHECKOUT_AT
        shop.confirm(JOB)  # No result from this call is used by the successor.
        b.need(shop.order_ids() == [JOB], "FIXTURE_POSTING_FAILED")
        records["posting"] = shop.posting(JOB, observed_at=at(5), received_at=at(6))
        reservation = shop.reservation

    def entry(source, **values):
        return Observation(source, at(6), b.encode({"observed_at": at(5), **values}))

    old = offer["terms"]
    card = {"job": JOB, "principal": PRINCIPAL, "earlier": old, "alternative": {**old, "delivery_at": LATE},
            "observed_at": at(4)}
    return {**records, "comparison": Observation(PRINCIPAL, at(6), b.encode(card)),
            "display": Observation(PRINCIPAL, at(1), display),
            "history": entry(PRINCIPAL, dispatch_ref=b.reference(records["dispatch"]),
                             checked_from=at(-2), withdrawn_at=None),
            "reservation": entry(SUPPLIER, **reservation)}


def desk_for(records):
    def read(job, slot):
        b.need(job == JOB, "UNKNOWN_JOB")
        return records.get(slot)
    return ReviewDesk(job=JOB, principal=PRINCIPAL, at=at(7), read=read)


def run():
    records = sample()
    # The reservation reaches the buyer later than the journal entry.
    records["reservation"] = replace(records["reservation"], received_at=at(10))
    desk = desk_for(records)
    worker = desk.assign(until=at(60), compare=True, inquire=True)
    first = desk.review(worker)
    card = first["comparison"]
    print("Comparison only", card["earlier"], card["alternative"], first["hold"])
    successor = desk.assign(until=at(60), compare=True, inquire=True, covers_prior=True)
    print("Before the reservation arrives", desk.review(successor)["order"])
    desk.advance(at(10))
    print("After it arrives", desk.review(successor)["order"])


if __name__ == "__main__":
    run()

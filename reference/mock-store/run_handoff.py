"""Make one synthetic purchase, discard the response, and review saved evidence offline."""

from dataclasses import replace
from datetime import timedelta
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
from authority import CHECKOUT_AT, NOW, PRINCIPAL, SECOND, b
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

    @classmethod
    def _offer(cls, db, cart):
        offer = super()._offer(db, cart)
        offer["terms"]["delivery_at"] = EARLY
        return offer

    def _commit_order(self, effective, checkpoint):
        # A separate reservation book knows the supplier's admission and intake
        # ticket. It never receives the buyer's private submission file.
        super()._commit_order(effective, checkpoint)
        check = b.decode(checkpoint)
        self.reservation = {"receipt_ref": check["receipt_ref"], "ticket": "T-41", "route": "api",
                            "principal": check["caller_authorization"]["principal"],
                            "accepted_at": b.core.iso(self.now)}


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
        row = shop.approval(JOB)
        # Keep the admission and the exact purchase inputs before the only submission.
        dispatch = b.encode({"selection": b.encode(buyer_selection(shop, JOB, PRINCIPAL)).decode(),
                             "request": row["selected_request"].decode(),
                             "original": row["original"].decode(), "effective": row["effective"].decode(),
                             "admission": row["receipt"].decode(), "ticket": "T-41", "route": "api",
                             "sent_at": at(2), "authority_from": at(-2), "authority_until": at(authority_for)})
        selection = b.encode({"job": JOB, "principal": PRINCIPAL, "source": SUPPLIER,
                              "dispatch_ref": b.reference(dispatch), "routes": ["api", "web"],
                              "posting_proves_acceptance": False, "final_empty": True})
        shop.now = CHECKOUT_AT
        shop.confirm(JOB)  # No result from this call is used by the successor.
        b.need(shop.order_ids() == [JOB], "FIXTURE_POSTING_FAILED")
        view, check = shop._execution_record(JOB)
        reservation = shop.reservation

    # Read the journal's own checkpoint, whether or not the reservation is available.
    scope = {"ticket": "T-41", "route": "api", "receipt_ref": check["receipt_ref"],
             "principal": check["caller_authorization"]["principal"]}

    def entry(source, **values):
        return Observation(source, at(6), b.encode({"observed_at": at(5), **values}))

    readback = b.encode({"status": "recorded", "order": view["order"]})
    old = offer["terms"]
    card = {"job": JOB, "principal": PRINCIPAL, "earlier": old, "alternative": {**old, "delivery_at": LATE},
            "observed_at": at(4)}
    return {"selection": selection, "dispatch": dispatch, "comparison": Observation(PRINCIPAL, at(6), b.encode(card)),
            "display": Observation(PRINCIPAL, at(1), display),
            "posting": entry(SUPPLIER, **scope, checked=["api"], readback=readback.decode()),
            "history": entry(PRINCIPAL, dispatch_ref=b.reference(dispatch),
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

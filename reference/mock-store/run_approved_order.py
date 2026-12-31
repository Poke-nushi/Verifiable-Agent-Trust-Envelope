"""Resolve a held purchase, submit the selected admission once and lose the reply."""

from datetime import timedelta
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
from authority import NOW, PRINCIPAL, SECOND, b
from lookup_desk import assess
from order_handoff import Observation, instant
from run_handoff import JOB, LATE, SUPPLIER, ScheduledStore, at, retain_submission
from run_lookup_handoff import buyer
from run_reauthorization import Admission, approve, instruction_for_cap, readmit, review, start


class ApprovedStore(ScheduledStore):
    """One fixture job. Only the trusted buyer can select or withdraw its permit."""

    permit = None
    withdrawn_at = None

    @classmethod
    def _offer(cls, db, cart):
        offer = super()._offer(db, cart)
        # The second revision is the only offer for 08:00 delivery.
        if offer["revision"] != "2":
            offer["terms"]["delivery_at"] = LATE
        return offer

    def select(self, display, *, held_ref, until=at(8), authority_from=at(-2), authority_until=at(12)):
        """The buyer selects a displayed revision before the agent signs the new request."""
        with self.boundary.update():
            b.need(self.permit is None and self.cart_owner(JOB) == PRINCIPAL, "BUYER_SELECTION_REQUIRED")
            b.need(type(display) is Observation and display.source == PRINCIPAL
                   and instant(display.received_at) <= self.now, "OTHER_DISPLAY")
            offer = self.offer(JOB)
            permit = approve(offer, self.now, held_receipt_ref=held_ref, display=display.raw, expires_at=until)
            b.need(instant(b.decode(display.raw)["observed_at"]) <= instant(display.received_at),
                   "OBSERVATION_AFTER_RECEIPT")
            b.need(instant(authority_from) <= self.now < min(instant(until), instant(authority_until)),
                   "BUYER_APPROVAL_INACTIVE")
            self.authority_from, self.authority_until = authority_from, authority_until
            self.permit = permit
            return permit

    def withdraw(self):
        with self.boundary.update():
            b.need(self.permit is not None and self.withdrawn_at is None, "NO_ACTIVE_SELECTION")
            self.withdrawn_at = b.core.iso(self.now)

    def check_current_permit(self, permit, when):
        b.need(self.permit is not None and self.permit == permit, "UNSELECTED_PERMIT")
        b.need(self.withdrawn_at is None, "BUYER_APPROVAL_WITHDRAWN")
        decision = b.decode(permit)
        cutoff = min(instant(decision["expires_at"]), instant(self.authority_until))
        b.need(instant(decision["issued_at"]) <= when < cutoff, "BUYER_APPROVAL_INACTIVE")
        return decision

    def admit_selected(self, permit, *, held=None):
        """Install the exact admission issued by readmit in the store's checkout slot."""
        with self._approval_slot(JOB) as (db, offer, owner, proofs):
            decision = self.check_current_permit(permit, self.now)
            b.need(owner == decision["principal"], "OTHER_BUYER")
            ref = decision["held_receipt_ref"]
            if ref is not None:
                b.need(type(held) is Admission and type(held.receipt) is bytes
                       and b.reference(held.receipt) == ref, "OTHER_HOLD")
                request = b.decode(held.request)
                b.need(type(request) is dict and type(request.get("request_id")) is str, "OTHER_HOLD")
                status = self.verifier.dispatch_status(request["request_id"])
                b.need(status.state == "not_executable" and b.decode(status.record)["receipt_ref"] == ref,
                       "OTHER_HOLD")
            cap = decision["operation"]["constraints"]["max_amount"]
            # This checkout and its reader reconstruct the same fixed buyer ceiling.
            # The verifier may independently reduce the effective ceiling.
            b.need(cap == self.purchase_policy["max_amount"], "UNSUPPORTED_BUYER_CAP")
            signed = instruction_for_cap(self, offer, decision, cap, until=SECOND + 80)
            records = readmit(self, JOB, permit, signed, selected=b.reference(self.permit),
                              held=held, held_ref=ref)
            b.need(review(**records) in ("hold_resolved_with_revision", "hold_resolved", "independent_admission"),
                   "STORE_NOT_ADMITTED")
            later = records["later"]
            self._save_approval(db, proofs, offer, permit, later, signed.actor_proof)
            return later

    def check_terms(self, quote, approval):
        # Store.confirm checks before dispatch. The merchant checks again inside the insert transaction.
        super().check_terms(quote, approval)
        self.check_current_permit(approval["approval"], self.now)
        b.need(self.now <= instant(b.decode(approval["receipt"])["expires_at"]), "DISPATCH_OUTSIDE_WINDOW")


def prepare(shop):
    held = start(shop, JOB)
    shop.now += timedelta(seconds=1)
    shop.revise(JOB, sku="pen-set", yen=4000)
    display = Observation(PRINCIPAL, at(1), b.encode({"principal": PRINCIPAL, "offer": shop.offer(JOB),
                                                     "observed_at": at(1)}))
    return held, display


def capture():
    """Keep the supplier's reservation separate from the buyer's records."""
    with TemporaryDirectory() as tmp:
        shop = ApprovedStore(Path(tmp) / "shop")
        held, display = prepare(shop)
        shop.now = NOW + timedelta(seconds=2)
        permit = shop.select(display, held_ref=b.reference(held.receipt))
        records = {"held": held, "display": display, "permit": permit}
        selected = b.reference(permit)
        shop.now = NOW + timedelta(seconds=3)
        later = shop.admit_selected(permit, held=held)
        expected = b.reference(later.receipt)
        shop.now = NOW + timedelta(seconds=4)
        records.update(retain_submission(shop, selected_at=shop.now, sent_at=b.core.iso(shop.now),
                                         authority_from=shop.authority_from, authority_until=shop.authority_until,
                                         permit_ref=selected))
        b.need(b.decode(records["dispatch"])["admission"].encode() == later.receipt, "OTHER_ADMISSION")
        shop.confirm(JOB, expected_receipt_ref=expected)  # Discard the response.

        # Fixture checks. The next agent sees neither the store nor this count.
        orders = shop.order_ids()
        b.need(orders == [JOB], "FIXTURE_POSTING_FAILED")
        prior = shop.verifier.dispatch_status(b.decode(held.request)["request_id"])
        b.need(prior.state == "operation_already_attempted"
               and b.decode(prior.record)["attempt_request_id"] == b.decode(later.request)["request_id"],
               "OTHER_ATTEMPT")
        shop.now += timedelta(seconds=1)
        records["posting"] = shop.posting(JOB, observed_at=at(5), received_at=at(6))
        records["history"] = Observation(PRINCIPAL, at(6), b.encode({
            "dispatch_ref": b.reference(records["dispatch"]), "checked_from": shop.authority_from,
            "observed_at": at(5), "withdrawn_at": shop.withdrawn_at}))
        shop.revise(JOB, sku="pen-set", yen=4000)
        records["comparison"] = Observation(PRINCIPAL, at(6), b.encode({
            "job": JOB, "principal": PRINCIPAL, "observed_at": at(5),
            "earlier": b.decode(display.raw)["offer"]["terms"], "alternative": shop.offer(JOB)["terms"]}))
        return records, shop.reservation, orders


def delivery_note(view):
    """Prepare a private scheduling note from the comparison alone."""
    card = view["comparison"]
    if not card:
        return None
    old, new = card["earlier"], card["alternative"]
    return {"sku": new["sku"], "alternative_delivery": new["delivery_at"],
            "shift": str(instant(new["delivery_at"]) - instant(old["delivery_at"])),
            "same_price": card["same_price"]}


def run():
    records, reservation, orders = capture()
    desk = buyer(records)
    first = desk.assign(until=at(60), compare=True, inquire=True)
    note = delivery_note(desk.snapshot(first))
    successor = desk.assign(until=at(60), compare=True, inquire=True, covers_prior=True, max_yen=30)
    before = desk.snapshot(successor)
    request = assess(before)["request"]
    if request is not None:
        desk.send(successor, request)
        desk.process(Observation(SUPPLIER, at(7), b.encode({**reservation, "observed_at": at(7)})))
        desk.advance(at(10))
        desk.deliver(copy=True, outcome=True, bill=True)
    after = desk.snapshot(successor)
    return {"store_order_ids": orders, "delivery_note": note, "before": before["order"],
            "lookup_sends": sum(event["event"] == "send" for event in desk.audit()),
            "spent_yen": after["lookup"]["attempt"]["spent_yen"] if after["lookup"]["attempt"] else 0,
            "after": after["order"], "new_order": after["new_order"]}


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))

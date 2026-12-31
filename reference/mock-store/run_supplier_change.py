"""Switch a print job between two local shops and lose the new checkout reply."""

from dataclasses import replace
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import RLock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from authority import PRINCIPAL, SECOND, b, request_id
from order_handoff import Observation, instant
from purchase_reauthorization import Admission
from run_handoff import EARLY, LATE, ScheduledStore, at, retain_submission
from run_reauthorization import approve, instruction_for_cap, readmit, review, submit
from supplier_change import (A, B, ROUTES, Change, check_reply, decide, operation, reconcile, retained_basis,
                             review_job, ticket, ticket_reply)


CART = "batch-41"
START, END = at(-1), at(35)


def display(shop, cart):
    now = b.core.iso(shop.now)
    return Observation(PRINCIPAL, now, b.encode({
        "principal": PRINCIPAL, "observed_at": now, "offer": shop.offer(cart)}))


def compare(left, right):
    """This private note uses only two released quotes."""
    old, new = (b.decode(screen.raw)["offer"]["terms"] for screen in (left, right))
    b.need(old["sku"] == new["sku"] and old["amount"]["currency"] == new["amount"]["currency"] == "JPY",
           "OTHER_ITEM")
    return {"sku": new["sku"], "saving_yen": int(old["amount"]["value"]) - int(new["amount"]["value"]),
            "prepare_by": new["delivery_at"], "previous_delivery": old["delivery_at"]}


class AdmissionRefused(b.Invalid):
    """The local printer reported a failed application with no checkout approval."""


class Printer(ScheduledStore):
    """Each printer runs its own admission, checkout, reservation book and intake lock."""

    def __init__(self, path, source):
        self.source = source
        self.intake = RLock()
        self.stopped, self.reservations, self.withdrawals = {}, {}, {}
        super().__init__(path, verifier_id=source)

    def _offer(self, db, cart):
        offer = super()._offer(db, cart)
        offer["operation_id"] = operation(self.source, cart)
        if self.source == A or offer["revision"] != "1":
            offer["terms"]["delivery_at"] = LATE
        return offer

    def admit(self, cart, permit, selected):
        """This buyer selects a fresh independent permit, never a cross-shop hold resolution."""
        with self.intake:
            try:
                b.need(self.stopped.get(cart) != set(ROUTES), "INTAKE_CLOSED")
                return self._admit(cart, permit, selected)
            except b.Invalid as exc:
                if self.approval(cart) is None:
                    raise AdmissionRefused(exc.cause) from exc
                raise

    def _admit(self, cart, permit, selected):
        with self._approval_slot(cart) as (db, offer, owner, proofs):
            b.need(selected == b.reference(permit), "UNSELECTED_PERMIT")
            decision = self.check_current_permit(permit, self.now)
            b.need(owner == PRINCIPAL and decision["held_receipt_ref"] is None, "OTHER_PURCHASE")
            cap = decision["operation"]["constraints"]["max_amount"]
            signed = instruction_for_cap(self, offer, decision, cap, until=SECOND + 80)
            records = readmit(self, cart, permit, signed, selected=selected)
            b.need(review(**records) == "independent_admission", "STORE_NOT_ADMITTED")
            admission = records["later"]
            self._save_approval(db, proofs, offer, permit, admission, signed.actor_proof)
            return admission

    def lookup(self, cart, permit_ref, *, stop=False):
        """Return the matching admission without applying again, or close an unanswered request."""
        with self.intake:
            b.need(self.cart_owner(cart) == PRINCIPAL, "OTHER_BUYER")
            row = self.approval(cart)
            if row is not None:
                b.need(b.reference(row["approval"]) == permit_ref, "OTHER_APPLICATION")
                admission = Admission(row["selected_request"], row["original"], row["effective"],
                                      row["receipt"], row["offer"])
                return admission, self.inquire(cart, stop=stop)
            if not stop:
                return None, None
            # No approval yet. Close intake for this cart before a delayed application can arrive.
            self.decline(cart)
            self.stopped[cart] = set(ROUTES)
            now = b.core.iso(self.now)
            return None, Observation(self.source, now, b.encode({
                "principal": PRINCIPAL, "operation_id": operation(self.source, cart),
                "permit_ref": permit_ref, "checked": list(ROUTES), "observed_at": now,
                "state": "sealed", "ledger": "final_empty"}))

    def withdraw(self, cart):
        with self.boundary.update():
            self.withdrawals.setdefault(cart, b.core.iso(self.now))

    def check_current_permit(self, permit, when):
        # readmit also checks the selected reference at this same instant.
        decision = b.decode(permit)
        cart = decision["operation"]["payload"]["order_id"]
        b.need(decision["operation_id"] == operation(self.source, cart), "OTHER_PRINTER")
        b.need(cart not in self.withdrawals, "BUYER_APPROVAL_WITHDRAWN")
        b.need(instant(START) <= instant(decision["issued_at"]) <= when
               < min(instant(END), instant(decision["expires_at"])), "BUYER_APPROVAL_INACTIVE")
        return decision

    def check_terms(self, quote, approval):
        super().check_terms(quote, approval)
        self.check_current_permit(approval["approval"], self.now)
        b.need(self.now <= instant(b.decode(approval["receipt"])["expires_at"]), "DISPATCH_OUTSIDE_WINDOW")

    def confirm(self, cart, *, route="api", **kwargs):
        with self.intake:
            b.need(route in ROUTES, "UNKNOWN_ROUTE")
            # A complete stop reaches Store.confirm's durable merchant refusal.
            stopped = self.stopped.get(cart, set())
            if route in stopped and stopped != set(ROUTES):
                return 403, {"status": "route_closed", "scope": route}
            # Intake is serialized. Only a new commit records the route in the journal.
            self.intake_route = route
            try:
                result = super().confirm(cart, **kwargs)
            finally:
                self.intake_route = "api"
            if result[0] == 201:
                self.reservations[cart] = dict(self.reservation)
            return result

    def inquire(self, cart, *, stop=False, routes=ROUTES, report_ledger=True):
        """One supplier answer. Full refusal and insertion also serialize in Store.decline."""
        with self.intake:
            row = self.approval(cart)
            b.need(row is not None and routes and set(routes) <= set(ROUTES), "UNKNOWN_INTAKE")
            closed = self.stopped.setdefault(cart, set())
            accepted = self.reservations.get(cart)
            posted = self.order(cart) is not None
            if stop and not (accepted or posted):
                if closed.union(routes) == set(ROUTES):
                    self.decline(cart)
                closed.update(routes)
            sealed = closed.issuperset(routes)
            ledger = "final_empty" if sealed else "empty_at_read"
            if (accepted and accepted["route"] in routes) or (posted and not accepted):
                # Here a committed order entails acceptance, even if its ticket was lost.
                ledger = "accepted" if accepted or set(routes) == set(ROUTES) else "unknown"
            now = b.core.iso(self.now)
            return Observation(self.source, now, b.encode({
                "principal": self.cart_owner(cart), "receipt_ref": b.reference(row["receipt"]),
                "operation_id": b.decode(row["offer"])["operation_id"], "checked": list(routes),
                "state": "sealed" if sealed else "open", "observed_at": now,
                "ledger": ledger if report_ledger else "unknown"}))

    def readback(self, cart, dispatch):
        """Authenticated fixture channels. Missing answers remain absent."""
        with self.intake:
            now = b.core.iso(self.now)
            history = Observation(PRINCIPAL, now, b.encode({
                "dispatch_ref": b.reference(dispatch), "checked_from": START,
                "observed_at": now, "withdrawn_at": self.withdrawals.get(cart)}))
            result = {"history": history}
            if cart in self.reservations:
                result["reservation"] = Observation(self.source, now, b.encode({
                    **self.reservations[cart], "observed_at": now}))
            if self.order(cart) is not None:
                result["posting"] = self.posting(cart, observed_at=now, received_at=now)
            return result


class PrintRun:
    """Trusted buyer controller. Register every issued attempt under the chosen job."""

    def __init__(self, job):
        self.job = job
        self._lock = RLock()
        self._attempts, self._replies = [], []
        self._selection = None
        self._pending = self._ready = None
        self.submissions = {}

    def register(self, source, cart, admission, *, sent_at=None):
        with self._lock:
            pin = {"source": source, "cart": cart, "sent_at": sent_at,
                   "receipt_ref": b.reference(admission.receipt)}
            self._attempts.append((pin, admission))

    def choose(self, shop, cart, *, until=at(25)):
        with self._lock:
            screen = display(shop, cart)
            permit = approve(b.decode(screen.raw)["offer"], shop.now, held_receipt_ref=None,
                             display=screen.raw, expires_at=until)
            if self._ready is not None:
                choice = self._selection[0]
                self.register(choice["source"], choice["cart"], self._ready)
                self._ready = None
            self._selection = ({"job": self.job, "principal": PRINCIPAL, "source": shop.source,
                                "cart": cart, "selected_at": b.core.iso(shop.now),
                                "permit_ref": b.reference(permit)}, screen, permit)

    def receive(self, reply):
        with self._lock:
            op = b.decode(reply.raw)["operation_id"]
            pins = [p for p, _ in self._attempts]
            if self._pending:
                pins.append(self._pending[1])
            if self._ready:
                pins.append(self._selection[0])
            if not any(operation(p["source"], p["cart"]) == op for p in pins):
                return False
            self._replies.append(reply)
            return True

    def _answers(self, at):
        replies = list(self._replies)
        for archive in self.submissions.values():
            try:
                answer = ticket_reply(*archive, at)
            except (KeyError, AttributeError, TypeError) as exc:
                raise b.Invalid("INCOMPLETE_SUBMISSION") from exc
            if answer is not None and answer not in replies:
                replies.append(answer)
        return tuple(replies)

    def snapshot(self, *, at=None):
        with self._lock:
            b.need(self._selection is not None, "NEW_SELECTION_REQUIRED")
            choice, screen, permit = self._selection
            attempts = list(self._attempts)
            if self._pending is not None:
                attempts.append((self._pending[1], None))
            if self._ready is not None:
                choice = {**choice, "ready": ticket(self._ready.receipt)}
            selection = b.encode({**choice, "attempts": [pin for pin, _ in attempts]})
            return Change(selection, tuple(a for _, a in attempts), self._answers(at), screen, permit)

    def _match(self, admission, shop):
        (choice, screen, permit), pin = self._pending
        b.need(type(admission) is Admission, "ADMISSION_UNKNOWN")
        receipt = b.decode(admission.receipt)
        b.need(receipt["verifier"]["id"] == choice["source"]
               and instant(pin["requested_at"]) <= instant(receipt["issued_at"]), "OTHER_APPLICATION")
        offer = b.encode(b.decode(screen.raw)["offer"])
        b.need(review(principal=PRINCIPAL, current_offer=offer, permit=permit,
                      authorized_permit_ref=choice["permit_ref"], request_id=request_id,
                      later=admission, later_receipt_ref=b.reference(admission.receipt),
                      at=b.core.iso(shop.now)) == "independent_admission", "OTHER_APPLICATION")
        return instant(receipt["issued_at"])

    def recover(self, shop, *, stop=False):
        """Resolve a missing admission reply. Never submit an application or order here."""
        with self._lock:
            b.need(self._pending is not None, "NO_PENDING_APPLICATION")
            original, pin = self._pending
            b.need(shop.source == pin["source"], "OTHER_PRINTER")
            try:
                admission, reply = shop.lookup(pin["cart"], pin["permit_ref"], stop=stop)
            except OSError:
                return "admission_unknown"
            if reply is None or instant(reply.received_at) > shop.now:
                return "admission_unknown"
            issued = instant(pin["requested_at"])
            if admission is not None:
                issued = self._match(admission, shop)
                pin = {**pin, "receipt_ref": b.reference(admission.receipt)}
            ledger, state, routes, _ = check_reply(reply, b.decode(reply.raw), pin, issued)
            if admission is None:
                b.need(ledger == "final_empty" and set(routes) == set(ROUTES), "INCOMPLETE_STOP")
                self._attempts.append((pin, None))
            else:
                # Only the original, still selected, unsent checkout can resume.
                if original is self._selection and not stop and state == "open" and ledger == "empty_at_read":
                    self._ready = admission
                    self._pending = None
                    return "ready"
                self.register(shop.source, pin["cart"], admission)
            self.receive(reply)
            self._pending = None
            return "recorded"

    def _other_order_evidence(self, at, *, exclude=None):
        """An inbox stop cannot clear a reservation or order in the buyer's other archives."""
        now = instant(at)
        for op, (_, rows, _) in self.submissions.items():
            if op == exclude:
                continue
            for slot in ("reservation", "posting"):
                record = rows.get(slot)
                if record is None:
                    continue
                try:
                    if instant(record.received_at) > now:
                        continue
                    if slot == "posting":
                        view = b.decode(b.decode(record.raw)["readback"].encode())
                        if view == {"status": "no_record_at_read"}:
                            continue
                except (b.Invalid, KeyError, TypeError, AttributeError):
                    return "UNRESOLVED_ORDER_RECORD"
                # These records can block release. Only the order reader can confirm an order.
                return "CONFLICTING_ACCEPTANCE"
        return None

    def _gate(self, change, at):
        gate = decide(change, at=at)
        if gate["action"] == "try_checkout":
            conflict = self._other_order_evidence(at)
            if conflict:
                return {"action": "hold", "reason": conflict}
        return gate

    def send(self, shop, *, queue=False):
        """Only this controller releases a new checkout. A previous view is never a send token."""
        with self._lock:
            now = b.core.iso(shop.now)
            b.need(self._selection is not None, "NEW_SELECTION_REQUIRED")
            try:
                change = self.snapshot(at=now)
            except b.Invalid as exc:
                return {"action": "hold", "reason": exc.cause}, None
            gate = self._gate(change, now)
            if gate["action"] != "try_checkout":
                return gate, None
            choice = b.decode(change.selection)
            cart = choice["cart"]
            if shop.source != choice["source"]:
                return {"action": "hold", "reason": "OTHER_PRINTER"}, None
            if self._pending is not None:
                return {"action": "hold", "reason": "ADMISSION_UNKNOWN"}, None
            admission = self._ready
            if admission is None:
                self._pending = (self._selection, {"source": shop.source, "cart": cart,
                                                  "permit_ref": choice["permit_ref"], "requested_at": now})
                try:
                    admission = shop.admit(cart, change.permit, choice["permit_ref"])
                    self._match(admission, shop)
                except AdmissionRefused as exc:
                    self._pending = None
                    return {"action": "hold", "reason": exc.cause}, None
                except (OSError, b.Invalid):
                    return {"action": "hold", "reason": "ADMISSION_UNKNOWN"}, None
                self._pending = None
            sent_at = None
            # A reply in the same inbox may have become visible during admission.
            try:
                when = shop.now
                current = self.snapshot(at=b.core.iso(when))
                b.need(replace(change, replies=current.replies) == current, "SELECTION_CHANGED")
                # Retain all evidence seen at either check, including updates during admission.
                added = tuple(item for item in current.replies if item not in change.replies)
                change = replace(change, replies=change.replies + added)
                self._selection = None
                shop.check_current_permit(change.permit, when)
                gate = self._gate(change, b.core.iso(when))
                if gate["action"] != "try_checkout":
                    return gate, None
                receipt = b.decode(admission.receipt)
                b.need(instant(receipt["issued_at"]) <= when <= instant(receipt["expires_at"]),
                       "DISPATCH_OUTSIDE_WINDOW")
                records = retain_submission(shop, cart=cart, source=shop.source, selected_at=when,
                                            sent_at=b.core.iso(when), authority_from=START, authority_until=END,
                                            permit_ref=choice["permit_ref"])
                b.need(b.decode(records["dispatch"])["admission"].encode() == admission.receipt, "OTHER_ADMISSION")
                archive = (change, records, retained_basis(change, records))
                self.submissions[operation(shop.source, cart)] = archive
                sent_at = b.core.iso(when)
            except b.Invalid as exc:
                return {"action": "hold", "reason": exc.cause}, None
            finally:
                self._ready = None
                self.register(shop.source, cart, admission, sent_at=sent_at)
            if not queue:
                shop.confirm(cart, expected_receipt_ref=b.reference(admission.receipt))  # Lose the reply.
            return gate, archive

    def review(self, source, cart, *, at, until):
        """Check the original submission and the other attempts currently known to the buyer."""
        with self._lock:
            change, records, basis = self.submissions[operation(source, cart)]
            # The original checkout follows the frozen list of earlier attempts in the append-only log.
            extra = self._attempts[len(change.earlier) + 1:]
            if self._pending:
                extra.append((self._pending[1], None))
            if self._ready:
                choice = self._selection[0]
                extra.append(({"source": choice["source"], "cart": choice["cart"], "sent_at": None,
                               "receipt_ref": b.reference(self._ready.receipt)}, self._ready))
            try:
                later = [r for r in self._answers(at) if r not in change.replies]
            except b.Invalid as exc:
                return {"confirmed": False, "reason": exc.cause}
            result = review_job(change, records, basis, at=at, until=until, later=later, extra=extra)
            if result["confirmed"]:
                conflict = self._other_order_evidence(at, exclude=operation(source, cart))
                if conflict:
                    result.update(confirmed=False, reason=conflict)
            return result


def earlier(shop, cart=CART, *, held=False):
    """Issue either a genuinely non-executable hold or a live, delayed checkout."""
    shop.add_cart(cart, sku="flyer", price_minor=4000)
    shown = display(shop, cart)
    offer = b.decode(shown.raw)["offer"]
    if held:
        signed = instruction_for_cap(shop, offer, {}, {"currency": "JPY", "value": "6000"}, until=SECOND + 40)
        return submit(shop, offer, signed, hold=True)
    permit = approve(offer, shop.now, held_receipt_ref=None, display=shown.raw, expires_at=at(25))
    return shop.admit(cart, permit, b.reference(permit))


def capture():
    with TemporaryDirectory() as tmp:
        a, b_shop = Printer(Path(tmp) / "a", A), Printer(Path(tmp) / "b", B)
        job = PrintRun("spring-flyers")
        old = earlier(a)
        job.register(A, CART, old, sent_at=at(1))
        a.now = b_shop.now = instant(at(2))
        b_shop.add_cart(CART, sku="flyer", price_minor=3800)
        job.choose(b_shop, CART)
        note = compare(display(a, CART), display(b_shop, CART))
        job.receive(a.inquire(CART))
        before, pending = job.send(b_shop)
        b.need(pending is None, "PREMATURE_SEND")
        a.now = b_shop.now = instant(at(3))
        job.receive(a.inquire(CART, stop=True))
        gate, archive = job.send(b_shop)
        _, records, _ = archive
        a.now = b_shop.now = instant(at(4))
        status, _ = a.confirm(CART, route="web", expected_receipt_ref=b.reference(old.receipt))
        records.update(b_shop.readback(CART, records["dispatch"]))
        # Control observations never enter the buyer's file.
        controls = {"late_a": status, "orders": {"A": a.order_ids(), "B": b_shop.order_ids()}}
        return archive, {"comparison": note, "before": before, "at_send": gate, "controls": controls}


def run():
    archive, results = capture()
    return {**results, "buyer": reconcile(*archive, at=at(30), until=at(60))}


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))

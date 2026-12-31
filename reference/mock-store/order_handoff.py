"""Review one interrupted submission using the buyer's own record sources."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import Lock

from authority import request_id
from order_review import b, check_admission_inputs, compare_order, selected_purchase
from purchase_reauthorization import Admission, review


@dataclass(frozen=True)
class Observation:
    """The host records the authenticated source and receipt time separately from the reply."""
    source: str
    received_at: str
    raw: bytes


def instant(value):
    parsed = b.core.safe_parse_time(value)
    b.need(parsed is not None, "INVALID_TIME")
    try:
        return parsed.astimezone(timezone.utc)
    except OverflowError as exc:
        raise b.Invalid("INVALID_TIME") from exc


def _names(routes):
    b.need(type(routes) is list and routes, "MISSING_ROUTES")
    for route in routes:
        b.text(route)
    b.need(len(set(routes)) == len(routes), "DUPLICATE_ROUTE")
    return set(routes)


def _terms(terms):
    b.exact(terms, {"order_id", "sku", "amount", "delivery_at"})
    b.text(terms["order_id"])
    b.text(terms["sku"])
    b.money(terms["amount"])
    instant(terms["delivery_at"])


def _same_price(left, right):
    return (left["currency"] == right["currency"]
            and b.amount(left["value"]) == b.amount(right["value"]))


def _comparison(read, job, principal, now):
    """A separately released pair of prices and delivery terms. No archive access."""
    evidence = {}
    card = _observe(read, job, "comparison", principal, now, evidence)
    if card is None:
        return None
    b.exact(card, {"job", "principal", "observed_at", "earlier", "alternative"})
    b.need(card["job"] == job and card["principal"] == principal, "OTHER_CARD")
    for side in ("earlier", "alternative"):
        _terms(card[side])
    old, new = card["earlier"], card["alternative"]
    b.need(old["order_id"] == new["order_id"] == job and old["sku"] == new["sku"], "OTHER_ITEM")
    return {"shown_at": card["observed_at"], "earlier": old, "alternative": new,
            "same_price": _same_price(old["amount"], new["amount"]), "evidence": evidence["comparison"]}


class ReviewDesk:
    """Host-owned clock, current session and local reads for a single immutable buyer job."""

    def __init__(self, *, job, principal, at, read):
        b.text(job)
        b.text(principal)
        self._job, self._principal = job, principal
        self._at, self._read = at, read
        instant(at)
        self._lock = Lock()
        self._worker = None

    def advance(self, at):
        with self._lock:
            b.need(instant(at) >= instant(self._at), "CLOCK_ROLLBACK")
            self._at = at

    def assign(self, *, until, compare=False, inquire=False, covers_prior=False):
        """Controller only. Replace the session even for a change of rights."""
        with self._lock:
            b.need(all(type(x) is bool for x in (compare, inquire, covers_prior)), "INVALID_RIGHTS")
            b.need(instant(self._at) < instant(until), "INVALID_ASSIGNMENT")
            self._until = until
            self._compare, self._inquire, self._prior = compare, inquire, covers_prior
            self._worker = object()
            return self._worker

    def retire(self):
        with self._lock:
            self._worker = None

    def review(self, worker):
        with self._lock:
            now = instant(self._at)
            b.need(worker is not None and worker is self._worker and now < instant(self._until),
                   "RETIRED_WORKER")
            result = {"at": self._at, "comparison": None, "order": None,
                      "allowed": [], "new_order": False}
            if self._compare:
                result["allowed"].append("compare_terms")
                try:
                    result["comparison"] = _comparison(self._read, self._job, self._principal, now)
                except b.Invalid as exc:
                    result["comparison_error"] = exc.cause
            if not self._inquire or not self._prior:
                result["hold"] = "NO_READ_AUTHORITY" if not self._inquire else "PRIOR_ACCESS_REQUIRED"
                return result

            result["allowed"].append("read_prior")
            # No protected record, reference or supplier state is read before this point.
            evidence, order = {}, {}
            result.update(evidence=evidence, order=order)
            try:
                status, needs = _assess(self._job, self._principal, now, self._read, evidence, order)
                order.update(status=status, needs=needs)
            except b.Invalid as exc:
                order.update(status="conflict", reason=exc.cause, needs=["reconcile"])
            card, terms = result["comparison"], order.get("submitted_terms")
            if card and terms:
                old = card["earlier"]
                card["earlier_matches_submission"] = (
                    old["sku"] == terms["sku"] and _same_price(old["amount"], terms["amount"])
                    and instant(old["delivery_at"]) == instant(terms["delivery_at"]))
            return result


def _selection(raw, job, principal):
    """Buyer-owned pins and business guarantees. A supplier cannot select these."""
    choice = b.decode(raw)
    b.exact(choice, {"job", "principal", "source", "dispatch_ref", "routes",
                     "posting_proves_acceptance", "final_empty"})
    b.need(choice["job"] == job and choice["principal"] == principal, "OTHER_JOB")
    b.text(choice["source"])
    b.need(choice["source"] != principal, "SOURCE_COLLISION")
    b.validate_reference(choice["dispatch_ref"])
    _names(choice["routes"])
    b.need(all(type(choice[key]) is bool for key in ("posting_proves_acceptance", "final_empty")),
           "INVALID_GUARANTEE")
    return choice


@dataclass(frozen=True)
class _AcceptanceEnd:
    at: datetime
    inclusive: bool

    def covers(self, when):
        return when < self.at or (self.inclusive and when == self.at)


def _dispatch(raw, choice, now):
    """Restore the exact pre-send copy and check each role against the original admission."""
    b.need(b.reference(raw) == choice["dispatch_ref"], "OTHER_SUBMISSION")
    copy = b.decode(raw)
    fields = ("selection", "request", "original", "effective", "admission")
    b.exact(copy, {*fields, "ticket", "route", "sent_at", "authority_from", "authority_until"}, {"permit_ref"})
    b.text(copy["ticket"])
    b.need(copy["route"] in choice["routes"], "OTHER_ROUTE")
    for field in fields:
        b.text(copy[field])
    selected, request, original, effective, admission = (copy[k].encode() for k in fields)
    buyer = b.decode(selected)
    b.need(type(buyer) is dict and buyer.get("principal") == choice["principal"]
           and buyer.get("order_id") == choice["job"] and buyer.get("source") == choice["source"],
           "OTHER_BUYER_OR_STORE")
    try:
        purchase, offer = selected_purchase(buyer, request, original)
        binding = check_admission_inputs(admission, buyer, request, original, effective)
    except (KeyError, TypeError, ValueError, OverflowError, AttributeError) as exc:
        raise b.Invalid("INVALID_PURCHASE") from exc
    b.need(binding["admission_binding"] == "matched"
           and binding["decision_allows_immediate_execution"] is True, "NOT_ADMITTED")
    b.need(buyer.get("max_store_clock_lead_seconds", 0) == 0, "UNSUPPORTED_CLOCK_ALLOWANCE")
    b.exact(offer, {"operation_id", "revision", "expires_at", "terms"})
    b.text(offer["revision"])
    _terms(offer["terms"])
    approval = buyer["approval"]
    if "permit_ref" in copy:
        b.need(copy["permit_ref"] == b.reference(b.encode(approval))
               and "held_receipt_ref" in approval, "UNSELECTED_PERMIT")
        approved = instant(approval.get("issued_at"))
        until = instant(approval.get("expires_at"))
    else:
        b.exact(approval, {"operation_id", "revision", "approver", "approved_at", "until", "display_ref"})
        b.need(approval["approver"] == "mock-store-operator", "OTHER_APPROVER")
        try:
            approved = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=approval["approved_at"])
        except OverflowError as exc:
            raise b.Invalid("INVALID_APPROVAL_TIME") from exc
        until = instant(approval["until"])
    b.validate_reference(approval.get("display_ref"))
    receipt = b.decode(admission)
    sent = instant(copy["sent_at"])
    b.need(instant(copy["authority_from"]) <= approved <= instant(receipt["issued_at"])
           and instant(receipt["issued_at"]) <= instant(buyer.get("selected_at")) <= sent <= now,
           "DISPATCH_CLOCK_CONFLICT")
    # A buyer cutoff wins a tie with the merchant's last valid instant.
    cutoff = min(until, instant(copy["authority_until"]))
    last = min(instant(receipt["expires_at"]), instant(offer["expires_at"]))
    end = _AcceptanceEnd(min(cutoff, last), inclusive=last < cutoff)
    return copy, purchase, offer, approval, approved, receipt["issued_at"], end


def _read_permit(copy, offer, approval, choice, now, read, evidence):
    """Recheck the selected permit against the admission actually sent."""
    permit = read(choice["job"], "permit")
    if permit is None:
        return "approval_unconfirmed"
    b.need(type(permit) is bytes and b.reference(permit) == copy["permit_ref"], "UNSELECTED_PERMIT")
    prior_ref = approval["held_receipt_ref"]
    prior = read(choice["job"], "held") if prior_ref is not None else None
    later = Admission(copy["request"].encode(), copy["original"].encode(), copy["effective"].encode(),
                      copy["admission"].encode(), b.encode(offer))
    evidence["permit"] = copy["permit_ref"]
    try:
        status = review(principal=choice["principal"], current_offer=later.offer,
                        permit=permit, authorized_permit_ref=copy["permit_ref"],
                        request_id=request_id, at=b.core.iso(now), held=prior, held_receipt_ref=prior_ref,
                        later=later, later_receipt_ref=b.reference(later.receipt))
    except b.Invalid as exc:
        if exc.cause == "OTHER_HOLD" and prior is None:
            return "hold_unconfirmed"
        raise
    b.need(status in ("hold_resolved_with_revision", "hold_resolved", "independent_admission"),
           "NOT_ADMITTED")
    if prior is not None:
        evidence["held"] = prior_ref
    return status


def _observe(read, job, slot, source, now, evidence):
    item = read(job, slot)
    if item is None:
        return None
    b.need(isinstance(item, Observation), "INVALID_OBSERVATION")
    received = instant(item.received_at)
    if received > now:
        return None
    b.need(item.source == source, "OTHER_SOURCE")
    data = b.decode(item.raw)
    b.need(type(data) is dict, "INVALID_RECORD")
    evidence[slot] = {"source": source, "received_at": item.received_at, "ref": b.reference(item.raw)}
    b.need(instant(data.get("observed_at")) <= received, "OBSERVATION_AFTER_RECEIPT")
    return data


def _posting(data, routes, route, purchase, offer, sent):
    if data is None:
        return set(), "missing", None
    checked = _names(data["checked"])
    b.need(checked <= routes, "UNKNOWN_ROUTE")
    b.text(data["readback"])
    view = compare_order(data["readback"].encode(), None, purchase, offer,
                         received_at=data["observed_at"], max_store_clock_lead_seconds=0)
    if view["readback_status"] == "not_recorded":
        return checked, ("empty_at_read" if route in checked else "other_routes_empty"), None
    b.need(view["readback_status"] == "recorded", "INVALID_POSTING")
    # The lookup endpoint can differ from the intake route bound to the ticket.
    if set(view["selected_terms"].values()) != {"matched"}:
        return checked, "mismatch", None
    posted = instant(view["order_timing"]["recorded_at"])
    b.need(sent <= posted <= instant(data["observed_at"]), "POSTING_CLOCK_CONFLICT")
    return checked, "matched", posted


def _disposition(data, choice, route, positive):
    """Require a single settled record. Never join a stop signal to an earlier empty read."""
    scope = _names(data["checked"])
    routes = set(choice["routes"])
    state, ledger = data["state"], data["ledger"]
    b.need(scope <= routes and state in ("open", "sealed", "refused")
           and ledger in ("unknown", "empty_at_read", "final_empty"), "BAD_DISPOSITION")
    b.need(state != "open" or ledger != "final_empty", "BAD_DISPOSITION")
    final = ledger == "final_empty" and choice["final_empty"]
    if route in scope and (final or state == "refused"):
        b.need(not positive, "CONTRADICTORY_DISPOSITION")
    if final and scope == routes:
        return "refused" if state == "refused" else "closed_without_order"
    return None


def _authority_history(history, start):
    """An observed withdrawal matters even if coverage is otherwise incomplete."""
    if history is None:
        return None, None
    first, last = instant(history["checked_from"]), instant(history["observed_at"])
    b.need(first <= last, "INVALID_HISTORY")
    withdrawn = None
    if history["withdrawn_at"] is not None:
        withdrawn = instant(history["withdrawn_at"])
        b.need(start <= withdrawn <= last, "INVALID_WITHDRAWAL")
    return (last if first <= start else None), withdrawn


def _authority_failure(when, end, withdrawn):
    if withdrawn and withdrawn <= when:
        return "withdrawn"
    if not end.covers(when):
        return "outside_authority"
    return None


def _assess(job, principal, now, read, evidence, result):
    raw = read(job, "selection")
    if raw is None:
        return "incomplete", ["selection"]
    choice = _selection(raw, job, principal)
    evidence["selection"] = b.reference(raw)
    raw = read(job, "dispatch")
    if raw is None:
        return "incomplete", ["dispatch"]
    b.need(type(raw) is bytes, "INVALID_DISPATCH")
    copy, purchase, offer, approval, approved, admitted_at, end = _dispatch(raw, choice, now)
    evidence["dispatch"] = choice["dispatch_ref"]
    sent = instant(copy["sent_at"])
    routes = set(choice["routes"])
    identity = {"receipt_ref": b.reference(copy["admission"].encode()), "ticket": copy["ticket"],
                "principal": principal, "route": copy["route"]}

    def record(slot, fields):
        source = principal if slot == "history" else choice["source"]
        data = _observe(read, job, slot, source, now, evidence)
        if data is not None:
            scope = {"dispatch_ref": choice["dispatch_ref"]} if slot == "history" else identity
            b.exact(data, set(scope) | {"observed_at"} | fields)
            b.need(all(data[key] == val for key, val in scope.items()), "OTHER_" + slot.upper())
            if slot != "history":
                b.need(sent <= instant(data["observed_at"]), "BEFORE_DISPATCH")
        return data

    result.update(ticket=copy["ticket"], route=copy["route"], submitted_terms=offer["terms"],
                  dispatch_in_window=end.covers(sent), valid_until=b.core.iso(end.at),
                  valid_until_inclusive=end.inclusive,
                  acceptance=None, authority="unconfirmed")
    if "permit_ref" in copy:
        result["approval_scope"] = "independent" if approval["held_receipt_ref"] is None else "linked_hold"
        result["admitted_at"] = admitted_at
    # The pinned submission identifies the supplier records even if a buyer copy conflicts.
    posting = record("posting", {"checked", "readback"})
    checked, state, posted = _posting(posting, routes, copy["route"], purchase, offer, sent)
    result.update(posting=state, checked=sorted(checked), unchecked=sorted(routes - checked))

    reservation = record("reservation", {"accepted_at"})
    # A reservation must precede or coincide with posting at this supplier.
    # Only a separate buyer-selected guarantee lets the row alone prove acceptance.
    lo = hi = sent
    if reservation:
        lo = hi = instant(reservation["accepted_at"])
        b.need(sent <= lo <= instant(reservation["observed_at"]) and (not posted or hi <= posted),
               "RESERVATION_CLOCK_CONFLICT")
        result["acceptance"] = {"basis": "reservation", "at": reservation["accepted_at"]}
    elif posted and choice["posting_proves_acceptance"]:
        hi = posted
        result["acceptance"] = {"basis": "posting_bounds", "from": copy["sent_at"], "to": b.core.iso(hi)}

    disposition = record("disposition", {"checked", "state", "ledger"})
    if disposition:
        result["disposition"] = {k: disposition[k] for k in ("state", "ledger", "checked")}
        positive = reservation is not None or state in ("matched", "mismatch")
        final = _disposition(disposition, choice, copy["route"], positive)
        if final:
            return final, []

    history = record("history", {"checked_from", "withdrawn_at"})
    through, withdrawn = _authority_history(history, instant(copy["authority_from"]))
    if withdrawn:
        result["withdrawn_at"] = b.core.iso(withdrawn)
    result["authority"] = _authority_failure(lo, end, withdrawn) or "unconfirmed"
    if "permit_ref" in copy:
        # Permission at admission and permission at supplier acceptance are separate questions.
        admitted = instant(admitted_at)
        failure = _authority_failure(admitted, end, withdrawn)
        result["reauthorization"] = failure or "conflict"
        relation = _read_permit(copy, offer, approval, choice, now, read, evidence)
        if relation not in ("approval_unconfirmed", "hold_unconfirmed") and (through is None or through < admitted):
            relation = "history_unconfirmed"
        result["reauthorization"] = failure or relation

    result["display"] = "conflict"
    display = _observe(read, job, "display", principal, now, evidence)
    if display is not None:
        b.exact(display, {"principal", "offer", "observed_at"})
        b.need(evidence["display"]["ref"] == approval["display_ref"]
               and display["principal"] == principal and display["offer"] == offer, "OTHER_DISPLAY")
        b.need(instant(display["observed_at"]) <= approved, "DISPLAY_AFTER_APPROVAL")
    result["display"] = "matched" if display else "missing"

    b.need(state != "mismatch", "OTHER_POSTING")
    if not posted and not reservation:
        return "unresolved", ["order_or_final_disposition"]
    if result["authority"] != "unconfirmed":
        return result["authority"], ["reconcile"]
    needs = []
    narrow = not result["acceptance"] or not end.covers(hi) or (withdrawn is not None and hi >= withdrawn)
    if narrow:
        needs.append("reservation")
    if not display:
        needs.append("display")
    if result.get("reauthorization") == "hold_unconfirmed":
        needs.append("held")
    if result.get("reauthorization") == "approval_unconfirmed":
        needs.append("permit")
        # The retained submission already identifies a named hold, if any.
        if approval["held_receipt_ref"] is not None and read(job, "held") is None:
            needs.append("held")
    # A narrower time may already be covered. Check again once it arrives.
    if through is None or through < (lo if narrow else hi):
        needs.append("history")
    if not needs:
        result["authority"] = "confirmed"
    if not posted:
        return "accepted_awaiting_posting", [*needs, "posting"]
    if needs:
        return "posted_unconfirmed", needs
    result["recovered"] = {"order_id": job, "revision": offer["revision"], "ticket": copy["ticket"],
                           "delivery_at": offer["terms"]["delivery_at"], "posted_at": b.core.iso(posted)}
    return "recovered", []

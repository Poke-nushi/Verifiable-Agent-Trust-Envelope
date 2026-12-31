"""The buyer's decision for one print run. No merchant access or checkout."""

from dataclasses import dataclass, replace

from authority import PRINCIPAL, b, purchase, request_id
from order_handoff import Observation, ReviewDesk, instant
from order_review import check_admission_inputs
from purchase_reauthorization import Admission, review


A, B = "did:web:press-a.example", "did:web:press-b.example"
ROUTES = ("api", "web")
INERT = ("held", "denied")


def operation(source, cart):
    """Both printers use the same checkout tool and may give out the same local ID."""
    b.text(cart)
    b.need(source in (A, B), "UNKNOWN_PRINTER")
    return source + ":purchase-" + cart


@dataclass(frozen=True)
class Change:
    """The host selects the job, destination, permit and complete list of earlier attempts."""
    selection: bytes
    earlier: tuple[Admission | None, ...]
    replies: tuple[Observation, ...]
    display: Observation
    permit: bytes


def _earlier(pin, admission, now):
    """A permit request without a result may already have produced a live ticket."""
    op = operation(pin["source"], pin["cart"])
    if admission is None:
        b.exact(pin, {"source", "cart", "permit_ref", "requested_at"})
        b.validate_reference(pin["permit_ref"])
        requested = instant(pin["requested_at"])
        b.need(requested <= now, "NOT_YET_REQUESTED")
        return op, "admission_unknown", requested
    b.exact(pin, {"source", "cart", "receipt_ref", "sent_at"})
    b.need(type(admission) is Admission, "MISSING_PRIOR_ADMISSION")
    inputs = (admission.request, admission.original, admission.effective)
    b.need(all(type(raw) is bytes for raw in (admission.request, admission.original, admission.receipt))
           and (admission.effective is None or type(admission.effective) is bytes)
           and b.reference(admission.receipt) == pin["receipt_ref"], "OTHER_PRIOR_ADMISSION")
    try:
        result = check_admission_inputs(admission.receipt, {"request_ref": b.reference(admission.request)}, *inputs)
    except ValueError as exc:
        raise b.Invalid("UNBOUND_PRIOR") from exc
    b.need(result["admission_binding"] == "matched", "UNBOUND_PRIOR")
    receipt, request = b.decode(admission.receipt), b.decode(admission.request)
    b.need(receipt["verifier"]["id"] == pin["source"] and request["principal"] == PRINCIPAL
           and request["transaction_id"] == op
           and b.decode(admission.original)["payload"]["order_id"] == pin["cart"], "OTHER_PRIOR")
    issued = instant(receipt["issued_at"])
    b.need(issued <= now, "NOT_YET_ISSUED")
    if pin["sent_at"] is not None:
        b.need(issued <= instant(pin["sent_at"]) <= now, "OTHER_SEND_TIME")
    if not result["decision_allows_immediate_execution"]:
        if receipt["decision"]["outcome"] == "deny":
            b.need(admission.effective is None, "UNBOUND_PRIOR")
            return op, "denied", issued
        b.need(receipt["decision"]["outcome"] == "attenuate"
               and receipt["attenuation"]["require_new_permit"] is True, "NOT_A_HOLD")
        return op, "held", issued
    return op, "sent_unknown" if pin["sent_at"] else "executable_unsent", issued


def check_reply(reply, data, pin, issued):
    """Validate the supplier's answer for one application or issued ticket."""
    ref = "receipt_ref" if "receipt_ref" in pin else "permit_ref"
    b.exact(data, {"principal", "operation_id", ref, "checked", "observed_at", "state", "ledger"})
    b.need(reply.source == pin["source"] and data["principal"] == PRINCIPAL
           and data["operation_id"] == operation(pin["source"], pin["cart"])
           and data[ref] == pin[ref], "OTHER_PRIOR_REPLY")
    observed = instant(data["observed_at"])
    b.need(issued <= observed <= instant(reply.received_at), "INVALID_REPLY_TIME")
    routes = data["checked"]
    b.need(type(routes) is list and routes and all(r in ROUTES for r in routes)
           and len(set(routes)) == len(routes), "INVALID_ROUTE_SCOPE")
    ledger, intake = data["ledger"], data["state"]
    b.need(ledger in ("accepted", "unknown", "empty_at_read", "final_empty")
           and intake in ("open", "sealed") and (ledger != "final_empty" or intake == "sealed"),
           "INVALID_DISPOSITION")
    return ledger, intake, routes, observed


def ticket(receipt):
    return {"receipt_ref": b.reference(receipt), "issued_at": b.decode(receipt)["issued_at"]}


def _states(choice, change, now, selected):
    pins = choice["attempts"]
    b.need(type(pins) is list and pins and len(pins) == len(change.earlier), "PRIOR_INVENTORY_REQUIRED")
    old = {}
    for pin, admission in zip(pins, change.earlier):
        op, state, issued = _earlier(pin, admission, now)
        # This store has one approval slot per cart. An inert receipt cannot
        # replace the live one or prevent a fresh approval on the same cart.
        if op in old and state in INERT:
            continue
        b.need(op not in old or old[op][2] in INERT, "REUSED_OPERATION")
        old[op] = (pin, issued, state)

    final_at, last_open, updates = {}, {}, []
    if selected is not None:
        b.exact(selected, {"receipt_ref", "issued_at"})
        b.validate_reference(selected["receipt_ref"])
        b.need(instant(selected["issued_at"]) <= now, "NOT_YET_ISSUED")
    for reply in change.replies:
        b.need(type(reply) is Observation, "INVALID_REPLY")
        received = instant(reply.received_at)
        if received > now:
            continue
        data = b.decode(reply.raw)
        op = data["operation_id"]
        b.text(op)
        if selected is not None and data.get("receipt_ref") == selected["receipt_ref"]:
            updates.append(check_reply(reply, data, {**choice, **selected}, instant(selected["issued_at"])))
            continue
        b.need(op in old, "UNSELECTED_OPERATION")
        pin, issued, state = old[op]
        # A ticket report cannot establish which unanswered application produced it.
        if "permit_ref" in pin and "receipt_ref" in data:
            b.validate_reference(data["receipt_ref"])
            check_reply(reply, data, {**pin, "receipt_ref": data["receipt_ref"]}, issued)
            b.need(state == "admission_unknown", "CONFLICTING_ADMISSION")
            raise b.Invalid("ADMISSION_UNKNOWN")
        ledger, intake, routes, observed = check_reply(reply, data, pin, issued)
        # Never union partial answers or combine two observations into a guarantee.
        if intake == "open":
            last_open[op] = max(observed, last_open.get(op, observed))
        if ledger == "accepted":
            b.need(state not in (*INERT, "closed"), "CONFLICTING_ACCEPTANCE")
            state = "accepted"
        elif ledger == "final_empty" and set(routes) == set(ROUTES):
            b.need(state != "accepted", "CONFLICTING_ACCEPTANCE")
            final_at[op] = min(observed, final_at.get(op, observed))
            if state not in INERT:
                state = "closed"
        old[op] = (pin, issued, state)
    b.need(all(last_open.get(op, end) <= end for op, end in final_at.items()), "INTAKE_REOPENED")
    return {op: state for op, (_, _, state) in old.items()}, updates


def _checkout_state(updates, accepted_at=None):
    """An update on the selected ticket cannot stand in for the supplier's order records."""
    taken = closed = final = False
    for ledger, state, routes, when in updates:
        taken |= ledger == "accepted"
        closed |= state == "sealed" and "api" in routes
        final |= ledger == "final_empty" and set(routes) == set(ROUTES)
        if accepted_at is None:
            continue
        if ledger == "accepted":
            b.need("api" in routes and accepted_at <= when, "CONFLICTING_ACCEPTANCE")
        if "api" in routes:
            b.need(ledger != "final_empty" and not (ledger == "empty_at_read" and when > accepted_at)
                   and not (state == "sealed" and when < accepted_at), "CONFLICTING_ACCEPTANCE")
    if taken:
        b.need(not final, "CONFLICTING_ACCEPTANCE")
        return "accepted"
    return "closed" if closed else "open"


def _approval(choice, change, at):
    b.need(change.permit is not None and choice["permit_ref"] is not None, "APPROVAL_REQUIRED")
    b.need(type(change.display) is Observation and change.display.source == PRINCIPAL, "DISPLAY_REQUIRED")
    shown, permit = b.decode(change.display.raw), b.decode(change.permit)
    b.exact(shown, {"principal", "observed_at", "offer"})
    offer = shown["offer"]
    b.need(review(principal=PRINCIPAL, current_offer=b.encode(offer), permit=change.permit,
                  authorized_permit_ref=choice["permit_ref"], request_id=request_id, at=at)
           == "admission_required", "OTHER_PERMIT")
    b.need(shown["principal"] == PRINCIPAL and permit["held_receipt_ref"] is None
           and permit.get("display_ref") == b.reference(change.display.raw)
           and permit["operation"] == purchase(offer)
           and offer["operation_id"] == operation(choice["source"], choice["cart"])
           and offer["terms"]["order_id"] == choice["cart"], "OTHER_OFFER")
    approved = instant(permit["issued_at"])
    b.need(instant(shown["observed_at"]) <= instant(change.display.received_at) <= approved
           and instant(choice["selected_at"]) <= approved <= instant(at) < instant(permit["expires_at"]),
           "APPROVAL_INACTIVE")


def decide(change, *, at):
    """A positive result permits the buyer to try its current checkout checks once."""
    try:
        choice = b.decode(change.selection)
        b.exact(choice, {"job", "principal", "source", "cart", "attempts", "selected_at", "permit_ref"},
                {"ready"})
        b.text(choice["job"])
        b.need(choice["principal"] == PRINCIPAL and instant(choice["selected_at"]) <= instant(at),
               "OTHER_SELECTION")
        prior, updates = _states(choice, change, instant(at), choice.get("ready"))
        current = _checkout_state(updates)
        if current == "accepted" or "accepted" in prior.values():
            return {"action": "review_or_cancel", "prior": prior}
        b.need(current != "closed", "CURRENT_INTAKE_CLOSED")
        if set(prior.values()) - {"closed", *INERT}:
            return {"action": "check_prior", "prior": prior}
        b.need(prior.get(operation(choice["source"], choice["cart"])) != "closed", "REUSED_OPERATION")
        _approval(choice, change, at)
        return {"action": "try_checkout", "prior": prior}
    except b.Invalid as exc:
        return {"action": "hold", "reason": exc.cause}
    except (KeyError, TypeError, AttributeError):
        return {"action": "hold", "reason": "INCOMPLETE_CHANGE"}


def retained_basis(change, records):
    """Keep this buyer-owned reference separately, before releasing the checkout."""
    return b.reference(b.encode({
        "choice": b.reference(change.selection), "submission": b.reference(records["selection"]),
        "observations": [{"source": r.source, "received_at": r.received_at, "ref": b.reference(r.raw)}
                         for r in (change.display, *change.replies)]}))


def ticket_reply(change, records, basis, at):
    """Read a ticket-specific supplier answer in the same scope as an inbox answer."""
    item = records.get("disposition")
    if item is None or (at is not None and instant(item.received_at) > instant(at)):
        return None
    b.need(type(item) is Observation and basis == retained_basis(change, records), "SWITCH_BASIS_REQUIRED")
    choice, submission = b.decode(change.selection), b.decode(records["selection"])
    dispatch = b.decode(records["dispatch"])
    source, cart = choice["source"], choice["cart"]
    b.need(submission["dispatch_ref"] == b.reference(records["dispatch"])
           and submission["source"] == source == item.source and submission["job"] == cart
           and submission["principal"] == PRINCIPAL and submission["final_empty"] is True
           and set(submission["routes"]) == set(ROUTES), "OTHER_CHECKOUT")
    data = b.decode(item.raw)
    b.exact(data, {"principal", "receipt_ref", "ticket", "route", "observed_at", "checked", "state", "ledger"})
    b.need(data.pop("ticket") == dispatch["ticket"] and data.pop("route") == dispatch["route"]
           and data["ledger"] in ("unknown", "empty_at_read", "final_empty"), "OTHER_DISPOSITION")
    # This fixture's refusal covers the named intake paths. The ledger is a separate fact.
    if data["state"] == "refused":
        data["state"] = "sealed"
    data["operation_id"] = operation(source, cart)
    pin = {"source": source, "cart": cart, "receipt_ref": b.reference(dispatch["admission"].encode())}
    check_reply(item, data, pin, instant(dispatch["sent_at"]))
    return replace(item, raw=b.encode(data))


def _apply_updates(order, updates, submission, sent):
    """Reconcile printer replies with any available order records, including negative results."""
    acceptance = order.get("acceptance")
    accepted_at = instant(acceptance["at"]) if acceptance and acceptance["basis"] == "reservation" else None
    intake = _checkout_state(updates, accepted_at)
    if order["status"] in ("closed_without_order", "refused"):
        b.need(intake != "accepted", "CONFLICTING_ACCEPTANCE")

    # An API posting contradicts an API denial even if the reservation is missing.
    if order.get("posting") == "matched":
        b.need(not any(ledger == "final_empty" and "api" in routes for ledger, _, routes, _ in updates),
               "CONFLICTING_ACCEPTANCE")

    # One authenticated answer must cover the entire intake. Never union partial stops.
    final = [when for ledger, _, routes, when in updates
             if ledger == "final_empty" and set(routes) == set(ROUTES)]
    if not final:
        return
    b.need(not acceptance, "CONFLICTING_ACCEPTANCE")
    b.need(not any(state == "open" and when > min(final) for _, state, _, when in updates), "INTAKE_REOPENED")
    if (order["status"] == "unresolved" and submission["final_empty"] and set(submission["routes"]) == set(ROUTES)
            and max(final) >= instant(sent)):
        order.update(status="closed_without_order", needs=[])


def reconcile(change, records, basis, *, at, until, later=()):
    """Read the original switch decision and the selected new order separately."""
    try:
        b.need(basis is not None and retained_basis(change, records) == basis, "SWITCH_BASIS_REQUIRED")
        choice = b.decode(change.selection)
        submission, copy = b.decode(records["selection"]), b.decode(records["dispatch"])
        sent = copy["sent_at"]
        gate = decide(change, at=sent)
        b.need(gate["action"] == "try_checkout", gate.get("reason", "SWITCH_UNCONFIRMED"))
        selected = ticket(copy["admission"].encode())
        b.need(choice.get("ready", selected) == selected, "OTHER_CHECKOUT")
        b.need(type(later) in (tuple, list), "INVALID_REPLIES")
        replies = (*change.replies, *later)
        answer = ticket_reply(change, records, basis, at)
        if answer is not None and answer not in replies:
            replies += (answer,)
        updated = replace(change, replies=replies)
        current, updates = _states(choice, updated, instant(at), selected)
        b.need(current == gate["prior"], "PRIOR_CHANGED")
        source, cart = choice["source"], choice["cart"]
        b.need(submission["source"] == source and submission["job"] == cart
               and submission["posting_proves_acceptance"] is False
               and b.decode(copy["admission"].encode())["verifier"]["id"] == source
               and copy["permit_ref"] == choice["permit_ref"], "OTHER_CHECKOUT")
        copies = {**records, "display": change.display, "permit": change.permit}
        desk = ReviewDesk(job=cart, principal=PRINCIPAL, at=at, read=lambda job, key: copies.get(key))
        worker = desk.assign(until=until, inquire=True, covers_prior=True)
        order = desk.review(worker)["order"]
        _apply_updates(order, updates, submission, sent)
        fields = ("status", "needs", "reason", "admitted_at", "reauthorization", "authority",
                  "submitted_terms", "acceptance", "recovered")
        return {"confirmed": order["status"] == "recovered", "prior": gate["prior"],
                "order": {key: order[key] for key in fields if key in order}}
    except b.Invalid as exc:
        return {"confirmed": False, "reason": exc.cause}
    except (KeyError, TypeError, AttributeError):
        return {"confirmed": False, "reason": "INCOMPLETE_SUBMISSION"}


def review_job(change, records, basis, *, at, until, later, extra):
    """Keep a submission readable without clearing other attempts that could still execute."""
    if not extra:
        return reconcile(change, records, basis, at=at, until=until, later=later)
    try:
        pins, attempts = zip(*extra)
        choice = b.decode(change.selection)
        selected = ticket(b.decode(records["dispatch"])["admission"].encode())
        original_refs = [selected["receipt_ref"], *(p["receipt_ref"] for p in choice["attempts"]
                                                    if "receipt_ref" in p)]

        def about_extra(reply):
            data = b.decode(reply.raw)
            # A pending application may share a cart with a hold. Never hide the old ticket's updates.
            if data.get("receipt_ref") in original_refs:
                return False
            for pin in pins:
                if reply.source != pin["source"] or data["operation_id"] != operation(reply.source, pin["cart"]):
                    continue
                if "permit_ref" in pin and "receipt_ref" in data:
                    # Keep the update for recovery. It cannot clear the application by itself.
                    return True
                key = "receipt_ref" if "receipt_ref" in pin else "permit_ref"
                if data.get(key) == pin[key]:
                    return True
            return False

        original = [reply for reply in later if not about_extra(reply)]
        result = reconcile(change, records, basis, at=at, until=until, later=original)
        if not result["confirmed"]:
            return result

        # The selected order is real. Check the rest of the job before confirming the whole run.
        choice["attempts"].extend(pins)
        current = replace(change, earlier=(*change.earlier, *attempts), replies=(*change.replies, *later))
        try:
            states, _ = _states(choice, current, instant(at), selected)
        except b.Invalid as exc:
            if exc.cause != "ADMISSION_UNKNOWN":
                raise
            # The later ticket cannot settle its application or erase the selected order.
            return {**result, "confirmed": False, "reason": "OTHER_ATTEMPT_UNRESOLVED"}
        if set(states.values()) - {"closed", *INERT}:
            result.update(confirmed=False, reason="OTHER_ATTEMPT_ACCEPTED" if "accepted" in states.values()
                          else "OTHER_ATTEMPT_UNRESOLVED")
        return result
    except b.Invalid as exc:
        return {"confirmed": False, "reason": exc.cause}
    except (KeyError, TypeError, AttributeError):
        return {"confirmed": False, "reason": "INCOMPLETE_SUBMISSION"}

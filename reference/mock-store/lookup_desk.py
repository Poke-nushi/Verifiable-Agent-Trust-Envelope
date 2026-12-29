"""One buyer, one reservation lookup across all agents and cooperating channels."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict, dataclass, replace
from threading import Lock

from order_handoff import Observation, ReviewDesk, b, instant


# The buyer's lookup channels. Order journal searches have their own scope.
CHANNELS = frozenset({"api", "web"})


def _yen(value):
    b.need(type(value) is int and 0 <= value <= b.MAX_SAFE_INTEGER, "INVALID_PRICE")


@dataclass(frozen=True)
class Window:
    """The buyer's original terms or the supplier's current offer for this ticket."""
    selection_uri: str
    ticket: str
    intake: str
    channel: str
    yen: int
    until: str

    def __post_init__(self):
        for field in (self.selection_uri, self.ticket, self.intake, self.channel, self.until):
            b.need(type(field) is str, "INVALID_WINDOW")
            b.text(field)
        b.need(self.channel in CHANNELS, "UNKNOWN_CHANNEL")
        instant(self.until)
        _yen(self.yen)
        b.need(len(b.encode(asdict(self))) <= 4096, "WINDOW_TOO_LARGE")


def _reservation(item):
    """Two copies may have different observation times. Check both before choosing one."""
    data = b.decode(item.raw)
    b.need(type(data) is dict, "INVALID_RECORD")
    observed = instant(data.pop("observed_at", None))
    accepted = instant(data.pop("accepted_at", None))
    b.need(accepted <= observed <= instant(item.received_at), "RESERVATION_CLOCK_CONFLICT")
    return item.source, accepted, data


def assess(view):
    """Read an authorized snapshot. A proposal cannot send a request or reserve a slot."""
    lookup = view.get("lookup")
    if not lookup or "original" not in lookup:
        return {"reason": view.get("hold", "TARGET_UNCONFIRMED"), "request": None}
    order = view["order"]
    original, quote = lookup["original"], lookup["quote"]
    if order["status"] in ("unresolved", "accepted_awaiting_posting"):
        reason = "CHECK_ORDER_STATUS"
    elif order["status"] != "posted_unconfirmed" or "reservation" not in order["needs"]:
        reason = "NO_RESERVATION_LOOKUP"
    elif order["needs"] != ["reservation"]:
        reason = "CHECK_BUYER_RECORDS"
    elif lookup["usage"] == "claimed":
        reason = "ALREADY_CLAIMED"
    elif lookup["usage"] != "unused":
        reason = "HISTORY_UNKNOWN"
    elif not lookup["exclusive"]:
        reason = "NO_EXCLUSION"
    elif lookup["max_yen"] is None:
        reason = "NO_LOOKUP_AUTHORITY"
    elif quote is None:
        reason = "NO_MATCHING_QUOTE"
    elif instant(view["at"]) >= min(instant(q["until"]) for q in (original, quote)):
        reason = "LOOKUP_CLOSED"
    elif quote["yen"] > min(original["yen"], lookup["max_yen"]):
        reason = "OVER_LIMIT"
    else:
        return {"reason": "PROPOSE_LOOKUP",
                "request": {"generation": lookup["generation"], **quote}}
    return {"reason": reason, "request": None}


class LookupDesk:
    """A surviving, trusted desk. Only snapshot and send are agent operations."""

    def __init__(self, *, job, principal, at, read, original):
        b.need(type(original) is Window, "INVALID_WINDOW")
        self._lock = Lock()
        self._at, self._read, self._original = at, read, replace(original)
        self._review = ReviewDesk(job=job, principal=principal, at=at, read=self._record)
        self._generation = 0
        self._quote = self._max_yen = None
        self._clear, self._exclusive = (), False
        self._attempt = self._pending = self._delivered = None
        # Supplier-side facts are private until the corresponding message arrives.
        self._processed = None
        self._events = []

    def assign(self, *, until, compare=False, inquire=False, covers_prior=False, max_yen=None):
        """A new assignment always retires the previous one. None forbids even a free call."""
        with self._lock:
            if max_yen is not None:
                _yen(max_yen)
            worker = self._review.assign(until=until, compare=compare, inquire=inquire,
                                         covers_prior=covers_prior)
            self._generation += 1
            self._max_yen = max_yen
            self._assignment = {"from": self._at, "until": until, "inquire": inquire,
                                "covers_prior": covers_prior}
            return worker

    def retire(self):
        with self._lock:
            self._review.retire()

    def advance(self, at):
        with self._lock:
            self._review.advance(at)
            self._at = at

    def quote(self, window):
        with self._lock:
            b.need(window is None or type(window) is Window, "INVALID_WINDOW")
            self._quote = replace(window) if window else None

    def coverage(self, *, clear, exclusive):
        """Controller confirms which channels rule out any other attempt since the start."""
        with self._lock:
            b.need(type(clear) in (tuple, list) and type(exclusive) is bool, "INVALID_COVERAGE")
            b.need(all(type(c) is str and c in CHANNELS for c in clear)
                   and len(set(clear)) == len(clear), "INVALID_COVERAGE")
            self._clear, self._exclusive = tuple(sorted(clear)), exclusive

    def _record(self, job, slot):
        item = self._read(job, slot)
        if slot != "reservation" or self._delivered is None:
            return item
        if item is None:
            return self._delivered
        b.need(isinstance(item, Observation), "INVALID_OBSERVATION")
        if instant(item.received_at) > instant(self._at):
            return self._delivered
        b.need(_reservation(item) == _reservation(self._delivered), "CONFLICTING_RESERVATIONS")
        return min((item, self._delivered), key=lambda x: instant(x.received_at))

    def _snapshot(self, worker):
        # ReviewDesk checks the session and both archive permissions before any prior read.
        view = self._review.review(worker)
        order = view["order"]
        original = self._original
        if order is None:
            return view
        # A known expense for this job survives loss of the original order files.
        if self._attempt:
            view["lookup"] = {"usage": "claimed", "attempt": deepcopy(self._attempt)}
        if (view["evidence"].get("selection", {}).get("uri") != original.selection_uri
                or order.get("ticket") != original.ticket or order.get("route") != original.intake):
            return view
        quote = self._quote
        match = (quote and quote.selection_uri == original.selection_uri and quote.ticket == original.ticket
                 and quote.intake == original.intake and quote.channel == original.channel)
        usage = "unused" if set(self._clear) == CHANNELS else "unknown"
        lookup = view.setdefault("lookup", {"usage": usage, "attempt": None})
        lookup.update(original=asdict(original), quote=asdict(quote) if match else None,
                      generation=self._generation, max_yen=self._max_yen,
                      clear=list(self._clear), exclusive=self._exclusive)
        return view

    def snapshot(self, worker):
        with self._lock:
            return self._snapshot(worker)

    def send(self, worker, request):
        """Recheck, consume the single slot and enqueue at the agreed price under one lock."""
        with self._lock:
            view = self._snapshot(worker)
            b.need(self._attempt is None, "RECHECK_REQUIRED")
            current = assess(view)["request"]
            b.need(current is not None and b.encode(request) == b.encode(current), "RECHECK_REQUIRED")
            self._attempt = {"request": current, "claimed_at": self._at, "sent_at": None,
                             "outcome": None, "spent_yen": None}
            self._events.append({"event": "claim", "at": self._at, "request": current,
                                 "assignment": self._assignment, "lookup": view["lookup"],
                                 "evidence": view["evidence"], "needs": view["order"]["needs"]})
            self._enqueue(current)
            return "sent"

    def _enqueue(self, request):
        self._attempt["sent_at"] = self._at
        self._pending = request
        self._events.append({"event": "send", "at": self._at})

    def process(self, reservation):
        """Mock supplier processes a previously sent message once. None simulates a paid failure."""
        with self._lock:
            if self._pending is None:
                return False
            if reservation is not None:
                b.need(type(reservation) is Observation and type(reservation.raw) is bytes
                       and type(reservation.source) is str, "INVALID_OBSERVATION")
            self._processed = (self._pending["yen"], reservation)
            self._events.append({"event": "process", "at": self._at, "yen": self._pending["yen"],
                                 "success": reservation is not None})
            self._pending = None
            return True

    def deliver(self, *, bill=False, outcome=False, copy=False):
        """Simulate separate deliveries to the buyer. This never contacts the supplier."""
        with self._lock:
            b.need(all(type(v) is bool for v in (bill, outcome, copy)), "INVALID_DELIVERY")
            if self._processed is None:
                return False
            price, record = self._processed
            received = {}
            if bill and self._attempt["spent_yen"] is None:
                received["spent_yen"] = price
            if outcome and self._attempt["outcome"] is None:
                received["outcome"] = "succeeded" if record else "failed"
            self._attempt.update(received)
            if copy and record and self._delivered is None:
                self._delivered = replace(record, received_at=self._at)
                received["reservation"] = {"ref": b.reference(record.raw), "source": record.source}
            if received:
                self._events.append({"event": "receive", "at": self._at, **received})
            return bool(received)

    def audit(self):
        """Fixture operator only. The agent cannot inspect undelivered outcomes."""
        with self._lock:
            return deepcopy(self._events)

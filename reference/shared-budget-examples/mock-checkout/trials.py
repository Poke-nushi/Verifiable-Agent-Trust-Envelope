"""Drive fresh authenticated loopback checkouts and retain the observations."""
from concurrent.futures import ThreadPoolExecutor
from http.client import RemoteDisconnected
from threading import Barrier, Event, Lock

from authority import CHECKOUT_AT, PRINCIPAL, REF, b
from checkout import Handler, Session, approved_statement, listeners
from run_access_trial import exchange
from store import Store
from budget import PURCHASE_POLICY, Ledger, require
from checkout_gate import ConditionalCheckout, merchant_decline, reconcile, retain, selected_binding


EXAMPLE = b.decode((REF / "shared-budget-examples/inputs.json").read_bytes())
CARTS = tuple(row["order_id"] for row in EXAMPLE["orders"])


class ObservedShop(Store):
    purchase_policy = PURCHASE_POLICY

    @staticmethod
    def _offer_amount(price_minor):
        dollars, cents = divmod(price_minor, 100)
        return {"currency": "USD", "value": f"{dollars}.{cents:02d}"}

    def __init__(self, root, *, no_row=None):
        self.no_row, self.entries, self.callbacks = no_row, [], []
        self.trace_lock = Lock()
        super().__init__(root)

    def confirm(self, cart, *, principal):
        with self.trace_lock:
            self.entries.append(cart)
        return super().confirm(cart, principal=principal)

    def _commit_order(self, effective, checkpoint):
        cart = b.decode(effective)["payload"]["order_id"]
        with self.trace_lock:
            self.callbacks.append(cart)
        if self.no_row == cart:
            raise RuntimeError("fixture interruption before merchant insertion")
        return super()._commit_order(effective, checkpoint)

    def observations(self):
        return {"checkout_entries": list(self.entries), "execution_callbacks": list(self.callbacks),
                "stored_orders": self.order_ids()}


class SimultaneousReservations:
    """Test timing only: let both HTTP handlers arrive; observe refusal before the winner proceeds."""
    def __init__(self, ledger, shop):
        self.ledger, self.shop = ledger, shop
        self.arrived, self.refusal_recorded = Barrier(2), Event()
        self.at_refusal = None

    def lookup(self, binding):
        return self.ledger.lookup(binding)

    def reserve(self, binding, now):
        self.arrived.wait(timeout=12)
        result = self.ledger.reserve(binding, now)
        if result[0] == "insufficient":
            self.at_refusal = {"order_id": binding["order_id"], "ledger": self.ledger.snapshot(),
                               "merchant": self.shop.observations()}
            self.refusal_recorded.set()
        elif result[0] == "new":
            require(self.refusal_recorded.wait(timeout=12), "missing concurrent refusal")
        return result


def handler_for(drop_status, dropped):
    class TrialHandler(Handler):
        def do_POST(self):
            if self.path != "/api/checkout":
                return self.send_error(404)
            return super().do_POST()

        def do_GET(self):
            if not self.path.startswith("/api/orders/"):
                return self.send_error(404)
            return super().do_GET()

        def send(self, status, raw, kind="application/json", **options):
            result = b.decode(raw)
            if self.command == "POST" and result["status"] == drop_status and not dropped:
                dropped.append([status, result["status"]])
                self.close_connection = True
                return
            super().send(status, raw, kind, **options)
    return TrialHandler


def post(url, buyer, cart):
    try:
        return list(exchange(url, buyer, "POST", "/api/checkout", {"cart": cart}))
    except RemoteDisconnected:
        return [None, {"status": "connection_closed_without_response"}]


def parallel_posts(urls, buyer):
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = {cart: pool.submit(post, url, buyer, cart) for cart, url in zip(CARTS, urls, strict=True)}
        return {cart: job.result(timeout=25) for cart, job in jobs.items()}


def prepare(shop, *, price_minor=None):
    for row in EXAMPLE["orders"]:
        cart = row["order_id"]
        shop.add_cart(cart, price_minor=row["amount_minor"] if price_minor is None else price_minor)
        shop.provision_approval(cart, approved_statement(shop.offer(cart)))
    shop.now = CHECKOUT_AT
    return {cart: retain(shop, cart) for cart in CARTS}


def baseline(root):
    shop = ObservedShop(root / "store")
    prepare(shop)
    buyer = Session(PRINCIPAL)
    with listeners(shop, sessions=[buyer], handler=handler_for(None, [])) as urls:
        responses = parallel_posts(list(urls.values()), buyer)
    return {"responses": responses, "merchant": shop.observations()}


def observation(shop, read_url, observer, cart, binding):
    readback = list(exchange(read_url, observer, "GET", "/api/orders/" + cart))
    return {"readback": readback, "post": shop.post_receipt(cart), "decline": merchant_decline(shop, binding)}


def capture_case(mode, root, capture, save):
    shop = ObservedShop(root / "store", no_row=CARTS[0] if mode == "no-row" else None)
    selections = prepare(shop)
    save(capture / "selection.json", selections)
    ledger = Ledger.create(root / "budget.sqlite")
    gate = ConditionalCheckout(shop, ledger, selections)
    buyer, reader = Session(PRINCIPAL), Session(PRINCIPAL, read_only=True)
    dropped = []
    lost = "created" if mode == "parallel" else "reconcile_before_retry"
    data = {"before": ledger.snapshot()}
    with listeners(gate, sessions=[buyer, reader], handler=handler_for(lost, dropped)) as urls:
        first, second = urls.values()
        if mode == "parallel":
            missing = root / "missing-budget.sqlite"
            gate.ledger = Ledger(missing)
            data["unavailable_authority"] = {"response": post(first, buyer, CARTS[0]),
                                              "merchant": shop.observations(), "created_file": missing.exists()}
            race = SimultaneousReservations(ledger, shop)
            gate.ledger = race
            data["initial"] = parallel_posts([first, second], buyer)
            require(race.at_refusal is not None, "two reservations did not contend")
            data["at_refusal"] = race.at_refusal
            other = race.at_refusal["order_id"]
            winner, = (cart for cart in CARTS if cart != other)
        else:
            winner, other = CARTS
            data["initial"] = {winner: post(first, buyer, winner), other: post(second, buyer, other)}
        data.update(winner=winner, dropped=dropped, after_loss=ledger.snapshot(), after_first_submit=shop.observations())
        # Discard the gate and ledger handle. The new listeners use the retained choices and existing ledger.
        ledger = Ledger(root / "budget.sqlite")
        recovered = ConditionalCheckout(shop, ledger, selections)
    with listeners(recovered, sessions=[buyer, reader], handler=handler_for(None, [])) as urls:
        first, second = urls.values()
        data["retry"] = {winner: post(second, buyer, winner), other: post(first, buyer, other)}
        data["after_retry"] = ledger.snapshot()
        data["after_retry_store"] = shop.observations()
        binding = selected_binding(selections[winner])
        evidence = observation(shop, second, reader, winner, binding)
        data["first_observation"] = evidence
        data["observed_state"] = reconcile(ledger, selections[winner], evidence)
        data["after_observation"] = ledger.snapshot()
        if mode == "no-row":
            data["retry_after_empty_read"] = post(first, buyer, other)
            shop.decline(winner)
            evidence = observation(shop, second, reader, winner, binding)
            data["terminal_observation"] = evidence
            reconcile(ledger, selections[winner], evidence)
        reconcile(ledger, selections[winner], evidence)
        data["after_repeat_resolution"] = ledger.snapshot()
        data["repeat_original"] = post(first, buyer, winner)
        data["other_after_resolution"] = post(second, buyer, other)
        if mode == "no-row":
            other_evidence = observation(shop, second, reader, other, selected_binding(selections[other]))
            data["other_observation"] = other_evidence
            reconcile(ledger, selections[other], other_evidence)
        data["final_ledger"] = ledger.snapshot()
        data["final_store"] = shop.observations()
    save(capture / "observations.json", data)

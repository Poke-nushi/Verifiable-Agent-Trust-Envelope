#!/usr/bin/env python3
"""Exercise two loopback checkout paths and inspect actual merchant order rows."""
from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from html.parser import HTMLParser
from http.cookiejar import CookieJar
import json
import sys
from pathlib import Path
from threading import Event
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

# -I excludes the script directory; trust only this resolved repository sibling.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from authority import CHECKOUT_AT, TRUST_CONTEXT, b, purchase
from checkout import approved_statement, listeners, prepare
from store import Store


class CheckoutPage(HTMLParser):
    def __init__(self, raw):
        super().__init__()
        self.csrf = self.status = None
        self.feed(raw.decode())

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag == "input" and attributes.get("name") == "csrf":
            self.csrf = attributes["value"]
        if attributes.get("role") == "status":
            self.status = attributes.get("data-status")


class Buyer:
    def __init__(self, urls):
        self.urls = urls
        self.client = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
        with self.client.open(urls["listener-1"], timeout=15) as page:
            self.csrf = CheckoutPage(page.read()).csrf
        if not self.csrf:
            raise RuntimeError("store did not issue a checkout form")

    def submit(self, cart, route, interface):
        if interface == "form":
            path = "/checkout"
            body = urlencode({"cart": cart, "csrf": self.csrf}).encode()
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
        else:
            path = "/api/checkout"
            body = b.encode({"cart": cart})
            headers = {"Content-Type": "application/json", "X-Shop-CSRF": self.csrf}
        try:
            response = self.client.open(Request(self.urls[route] + path, data=body, headers=headers), timeout=30)
        except HTTPError as exc:
            response = exc
        with response:
            raw = response.read()
            data = {"status": CheckoutPage(raw).status} if interface == "form" else b.decode(raw)
            return {"route": route, "interface": interface, "http": response.status, **data}


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def save(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def trial(store, urls):
    buyer = Buyer(urls)
    cases = {}
    missing = [buyer.submit("pending", "listener-2", "form"), buyer.submit("pending", "listener-2", "api"),
               buyer.submit("pending", "listener-1", "api")]
    require(all(r["http"] == 403 and r["status"] == "approval_required" for r in missing)
            and store.pending_offer("pending") == missing[1]["operation"] and store.order_ids() == [], "an order without approval must remain unconfirmed on both interfaces")
    cases["1_no_approval"] = {"attempts": missing, "order_ids": store.order_ids()}

    repeat = [buyer.submit("A", "listener-1", "form"), buyer.submit("A", "listener-2", "form"),
              buyer.submit("A", "listener-2", "api")]
    require([r["http"] for r in repeat] == [201, 200, 200]
            and [r["status"] for r in repeat] == ["created", "already_recorded", "already_recorded"]
            and repeat[-1]["reason"] == "DURABLE_OPERATION_ALREADY_ATTEMPTED"
            and store.order_ids() == ["A"], "route switch must leave one committed A")
    cases["2_route_change"] = {"attempts": repeat, "order_ids": store.order_ids()}

    changed = [buyer.submit("changed", "listener-1", "api"), buyer.submit("changed", "listener-2", "form")]
    require(all(r["http"] == 409 and r["status"] == "terms_changed" for r in changed)
            and changed[0]["reason"] == "INPUT_HASH_MISMATCH" and store.order_ids() == ["A"],
            "neither entry point may commit the changed price")
    cases["3_price_change"] = {"approved_offer": b.decode(store.approval("changed")["offer"]),
                               "attempts": changed, "order_ids": store.order_ids()}

    # Concurrent first submissions are an additional control for the positive B order.
    buyers = [Buyer(urls), Buyer(urls)]
    start = Event()
    def submit_b(client, route, interface):
        start.wait()
        return client.submit("B", route, interface)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(submit_b, buyers[0], "listener-2", "api"),
                   pool.submit(submit_b, buyers[1], "listener-1", "form")]
        start.set()
        concurrent = [f.result() for f in futures]
    require(sum(r["http"] == 201 for r in concurrent) == 1 and
            all(r["http"] in (200, 201, 202) for r in concurrent) and store.order_ids() == ["A", "B"],
            "concurrent requests must commit B once")
    require(buyer.submit("B", "listener-2", "api")["status"] == "already_recorded", "B must resolve to its saved order")
    post_a, post_b = store.post_receipt("A"), store.post_receipt("B")
    require(store.order("A")["amount"] == store.order("B")["amount"] == {"value": "5000", "currency": "JPY"},
            "the two distinct orders must cost the same")
    before = store.audit("A", None)
    wrong = store.audit("A", post_b)
    right = store.audit("A", post_a)
    require(all(r["saved_request_matches"] for r in (before, wrong, right)) and
            (before["receipt_linkage"], before["merchant_order_matches"]) == ("not_assessed", None)
            and (wrong["receipt_linkage"], wrong["merchant_order_matches"]) == ("failed", False)
            and "POST_EXEC_TRANSACTION_MISMATCH" in wrong["linkage_reasons"]
            and (right["receipt_linkage"], right["merchant_order_matches"]) == ("success", True),
            "late delivery must distinguish A from B while preserving the selected A")
    cases["4_late_result"] = {"selected_order": "A", "before_delivery": before, "receive_B": wrong,
                              "receive_A": right, "order_ids": store.order_ids()}

    # Keep the permission unchanged and vary a field absent from the purchase-cap payload.
    store.add_cart("sku-control")
    store.provision_approval("sku-control", approved_statement(store.offer("sku-control"), approved_at=int(store.now.timestamp())))
    store.revise("sku-control", yen=5000, sku="different-notebook")
    approved = store.approval("sku-control")
    b.validate_admission(b.decode(approved["selected_request"]), purchase(store.offer("sku-control")))
    code, same_price = store.confirm("sku-control")
    require(code == 409 and same_price["reason"] == "STORE_OFFER_REVISION_MISMATCH"
            and store.order("sku-control") is None, "the store must enforce changed item terms")

    changed_hash = deepcopy(post_a)
    changed_hash["result"]["output_hash"] = post_b["result"]["output_hash"]
    hash_check = store.audit("A", changed_hash)
    require(hash_check["receipt_linkage"] == "success" and hash_check["merchant_order_matches"] is False,
            "separate native receipt linkage from merchant effect readback")
    missing_order = store.audit("changed", post_a)
    require(missing_order["merchant_order_matches"] is None and missing_order["receipt_linkage"] == "failed",
            "an absent merchant row must be distinguishable from a compared mismatch")
    for cart, receipt in (("A", post_a), ("B", post_b)):
        folder = store.directory / cart
        folder.mkdir()
        selected = store.approval(cart)
        for field in ("offer", "approval", "selected_request", "original", "effective", "receipt"):
            (folder / (field + ".json")).write_bytes(selected[field])
        (folder / "order.json").write_bytes(b.encode(store.order(cart)))
        (folder / "post-execution.json").write_bytes(b.encode(receipt))
    return {"test_clock": b.core.iso(store.now),
            "network": "two loopback listeners; no public IP measurement",
            "trust_context": TRUST_CONTEXT,
            "cases": cases, "controls": {"simultaneous_B": concurrent, "same_price_different_sku":
                {"purchase_profile_check": "passed", "store": same_price}, "replaced_output_hash": hash_check,
                "no_merchant_row": missing_order},
            "final_order_ids": store.order_ids()}


def operator_console(store):
    print("店舗確認を開くには注文IDを入力してください。終了は Ctrl+C です。", flush=True)
    while True:
        try:
            cart = input("注文ID > ").strip()
            offer = store.pending_offer(cart)
            if offer is None:
                print("この注文に未処理の確認依頼はありません。")
                continue
            print(json.dumps(offer, ensure_ascii=False, indent=2))
            if input("この内容で承認する場合は yes > ").strip() == "yes":
                try:
                    store.operator_approve(offer)
                except b.Invalid as exc:
                    if exc.cause in {"NO_MATCHING_CONFIRMATION_REQUEST", "STORE_OFFER_REVISION_MISMATCH", "STORE_ALREADY_APPROVED"}:
                        print("確認中に注文条件または承認状態が変わりました。購入者が再送した条件を確認してください。")
                    else:
                        print(f"承認を記録できませんでした（{exc.cause}）。")
                    continue
                print("承認を記録しました。購入者が再度確定できます。")
        except EOFError:
            break


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("run", "serve"))
    parser.add_argument("--output", required=True, type=Path, help="A new private directory for this run")
    args = parser.parse_args()
    store = Store(args.output)
    prepare(store)
    store.now = CHECKOUT_AT
    with listeners(store) as urls:
        if args.mode == "serve":
            print(json.dumps(urls), flush=True)
            try:
                if sys.stdin.isatty():
                    operator_console(store)
                else:
                    Event().wait()
            except KeyboardInterrupt:
                pass
        else:
            report = trial(store, urls)
            save(store.directory / "SUMMARY.json", report)
            print(f"4 checkout cases passed. Saved orders: {', '.join(store.order_ids())}.")
            print(store.directory / "SUMMARY.json")


if __name__ == "__main__":
    main()

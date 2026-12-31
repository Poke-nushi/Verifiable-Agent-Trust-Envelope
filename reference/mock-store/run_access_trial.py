"""Run the shared-exit, merchant-decision and read-only reconciliation cases locally."""
import argparse
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from http.client import HTTPConnection, RemoteDisconnected
import json
import sys
from threading import Event
from pathlib import Path
from urllib.parse import urlsplit

# -I excludes the script directory; trust only this resolved repository sibling.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from authority import ACTOR, CHECKOUT_AT, PRINCIPAL, SELECTED_AT, TRUST_CONTEXT, b
from checkout import Handler, Session, approved_statement, listeners
from run_trial import require, save
from store import Store, admission_link


class FaultTrialStore(Store):
    """Fixed local test faults; no fault controls are exposed by the checkout API."""
    def __init__(self, directory):
        self.callback_entries = {}
        self.commit_gates = {cart: (Event(), Event()) for cart in ("concurrent-decline", "concurrent-sku")}
        super().__init__(directory)

    def admitted_transactions(self):
        with self.db() as db:
            return {b.decode(row["selected_request"])["transaction_id"]
                    for row in db.execute("SELECT selected_request FROM approvals")}

    def _commit_order(self, effective, checkpoint):
        cart = b.decode(effective)["payload"]["order_id"]
        self.callback_entries[cart] = self.callback_entries.get(cart, 0) + 1
        if cart == "claim-no-row":
            # DispatchBoundary has durably claimed this attempt before callback entry.
            raise RuntimeError("fixture failure after durable claim, before merchant insert")
        if cart in self.commit_gates:
            entered, resume = self.commit_gates[cart]
            entered.set()
            if not resume.wait(timeout=10):
                raise RuntimeError("fixture did not release merchant commit")
        return super()._commit_order(effective, checkpoint)


def exchange(url, session, method, path, body=None):
    connection = HTTPConnection(urlsplit(url).netloc, timeout=15)
    try:
        headers = {"Cookie": "mock_session=" + session.token, "X-Shop-CSRF": session.csrf}
        if body is not None:
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=b.encode(body) if body is not None else None, headers=headers)
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def order_report(admission_raw, order, *, issuer, receipt_id, issued_at, started_at, finished_at):
    """Describe the reported order and its execution interval under this admission."""
    admission = b.decode(admission_raw)
    return {"version": admission["version"], "profile": admission["profile"], "receipt_type": "post_execution",
            "receipt_id": receipt_id, "issued_at": issued_at, "issuer": issuer, "proof": {"format": "none"},
            "admission": {**admission_link(admission, b.reference(admission_raw)["uri"]), "media_type": "application/json"},
            "execution": {"transaction_id": order["operation_id"], "runtime": admission["subject"]["runtime"],
                          "started_at": started_at, "finished_at": finished_at,
                          "effective_request_hash": "sha-256:" + admission["request"]["action_binding"]["digest"]["value"]},
            "result": {"outcome": "success", "output_hash": b.object_hash(order), "policy_violations": [],
                       "side_effects": [{"type": b.ACTION, "tool": order["tool"], "amount": order["amount"]}]}}


def agent_report(admission_raw, order, *, submitted_at):
    """Fixture agent's statement from its granted admission and returned checkout JSON."""
    timestamp = b.core.iso(submitted_at)
    return order_report(admission_raw, order, issuer={"id": ACTOR, "role": "agent"},
                        receipt_id="agent-result-" + order["order_id"], issued_at=timestamp,
                        started_at=timestamp, finished_at=timestamp)


def buyer_selection(store, cart, principal, *, selected_at=SELECTED_AT):
    saved = store.approval(cart)
    return {"order_id": cart, "principal": principal, "source": "mock-store/order-read",
            "selected_at": b.core.iso(selected_at), "operation_id": store.offer(cart)["operation_id"],
            "request_ref": b.reference(saved["selected_request"]),
            "reason": f"Buyer selected its approved purchase {cart} before checkout.",
            "offer": b.decode(saved["offer"]), "approval": b.decode(saved["approval"]),
            "record_contract": "mock-store-order-readback-v1", "max_store_clock_lead_seconds": 0}


def trial(store, selection_path=None):
    buyer_a, buyer_b = Session(PRINCIPAL), Session("did:web:buyer-b.example")
    observer = Session(PRINCIPAL, read_only=True)
    for cart in ("A", "declined", "response-loss", "claim-no-row", "wrong-authority-owner", *store.commit_gates):
        store.add_cart(cart)
        store.provision_approval(cart, approved_statement(store.offer(cart)))
    store.add_cart("B", owner=buyer_b.principal)
    store.decline("declined")
    events = []

    class TrialHandler(Handler):
        def send(self, status, raw, kind="application/json", **options):
            result = json.loads(raw)
            dropped = status == 201 and result.get("order", {}).get("order_id") == "response-loss"
            events.append({"method": self.command, "path": self.path, "peer": self.client_address[0],
                           "listener": self.server.server_port, "principal": self.session().principal,
                           "status_at_store": status, "at": b.core.iso(store.now), "response_dropped": dropped})
            if dropped:
                self.close_connection = True
                return
            super().send(status, raw, kind, **options)

    selection = buyer_selection(store, "A", buyer_a.principal)
    if selection_path is None:  # Standalone runs using the original output layout.
        selection_path = store.directory / "selection.json"
    selection_path.parent.mkdir(parents=True, exist_ok=True)
    with selection_path.open("x", encoding="utf-8") as retained:
        json.dump(selection, retained, indent=2)
        retained.write("\n")
    store.now = CHECKOUT_AT
    with listeners(store, sessions=[buyer_a, buyer_b, observer], handler=TrialHandler) as urls:
        shared = urls["listener-2"]
        def submit(url, session, cart):
            return exchange(url, session, "POST", "/api/checkout", {"cart": cart})

        def read(url, session, cart):
            return exchange(url, session, "GET", "/api/orders/" + cart)

        pre = read(shared, observer, "A")
        missing = submit(shared, buyer_b, "B")
        missing_at = b.core.parse_time(events[-1]["at"])
        other = submit(shared, buyer_b, "A")
        submitted_a = store.now
        a_status, a = submit(shared, buyer_a, "A")
        other_read = read(shared, buyer_b, "A")
        check_read_only = submit(shared, observer, "A")
        require(pre == (202, {"status": "no_record_at_read"}) and missing[0] == 403
                and missing[1]["status"] == "approval_required" and other == other_read == (404, {"status": "unavailable"})
                and a_status == 201 and check_read_only == (403, {"status": "read_only_session"})
                and store.order_ids() == ["A"], "shared exit must not mix principals or grants")
        shared_rows = store.order_ids()
        shared_peers = {(event["peer"], event["listener"]) for event in events}
        require(len(shared_peers) == 1 and {e["principal"] for e in events} == {buyer_a.principal, buyer_b.principal},
                "expected two principals on the same observed peer and listener")
        # Positive control after the unapproved-B measurement.
        store.now += timedelta(seconds=1)
        store.provision_approval("B", approved_statement(store.offer("B"), approved_at=int(store.now.timestamp())))
        store.now += timedelta(seconds=1)
        submitted_b = store.now
        b_status, order_b = submit(shared, buyer_b, "B")
        require(b_status == 201 and a["order"]["amount"] == order_b["order"]["amount"], "distinct authorized B")
        saved_b = store.approval("B")
        b_approval = b.decode(saved_b["approval"])
        requested_b = b.core.parse_time(b.decode(saved_b["selected_request"])["issued_at"])
        admitted_b = b.core.parse_time(b.decode(saved_b["receipt"])["issued_at"])
        require(missing_at.timestamp() < b_approval["approved_at"] <= requested_b.timestamp()
                and requested_b <= admitted_b < b.core.parse_time(order_b["order"]["recorded_at"]),
                "B's later approval and admission must precede its purchase")
        approved = b.decode(store.approval("declined")["receipt"])
        require(approved["decision"]["outcome"] == "allow", "denial must be after buyer authorization")
        denials = [submit(url, buyer_a, "declined") for url in urls.values()]
        require(all(r == (403, {"status": "merchant_declined", "scope": "operation"}) for r in denials)
                and store.order("declined") is None, "merchant declined operation must have zero effects")
        count = len(events)
        try:
            submit(urls["listener-1"], buyer_a, "response-loss")
        except RemoteDisconnected:
            pass
        else:
            raise RuntimeError("expected loss before HTTP response")
        lookup = read(shared, observer, "response-loss")
        tail = events[count:]
        require([e["method"] for e in tail] == ["POST", "GET"] and tail[0]["response_dropped"]
                and lookup[0] == 200 and lookup[1]["order"]["order_id"] == "response-loss"
                and store.order_ids() == ["A", "B", "response-loss"], "lost acknowledgement must resolve by reading")
        store.revise("response-loss", yen=6000, sku="replacement")
        recovered = submit(urls["listener-1"], buyer_a, "response-loss")
        other_retry = submit(shared, buyer_b, "response-loss")
        require(recovered[0] == 200 and recovered[1]["status"] == "already_recorded"
                and recovered[1]["order"] == lookup[1]["order"] and other_retry[0] == 404
                and store.callback_entries["response-loss"] == 1, "retry must recover only the owner's original order")
        # The same consumed attempt has no merchant row. Neither repeat submission
        # nor a GET can authorize or create a replacement transaction.
        no_row_events = len(events)
        orders_before_failure = set(store.order_ids())
        admissions_before_failure = store.admitted_transactions()
        no_row = [submit(urls["listener-1"], buyer_a, "claim-no-row"),
                  read(shared, observer, "claim-no-row"),
                  submit(shared, buyer_a, "claim-no-row"),
                  read(shared, observer, "claim-no-row")]
        require([r[0] for r in no_row] == [202, 202, 202, 202]
                and no_row[0][1] == {"status": "reconcile_before_retry", "reason": "DISPATCH_OUTCOME_UNCERTAIN"}
                and no_row[2][1] == {"status": "reconcile_before_retry", "reason": "DURABLE_OPERATION_ALREADY_ATTEMPTED"}
                and no_row[1][1] == no_row[3][1] == {"status": "no_record_at_read"}
                and store.callback_entries["claim-no-row"] == 1 and store.order("claim-no-row") is None,
                "consumed claim without row must remain unresolved without automatic replacement")
        no_row_sequence = [e["method"] for e in events[no_row_events:]]
        new_transactions = store.admitted_transactions() - admissions_before_failure
        require(not new_transactions and set(store.order_ids()) == orders_before_failure,
                "failed attempt must not admit a replacement transaction or create an order")

        # Reauthentication must use the principal in the current authority grant,
        # not merely a matching browser session or the earlier admitted receipt.
        approval = store.approval("wrong-authority-owner")
        grant_id = b.decode(approval["selected_request"])["request_id"]
        original_grants = list(store.authority.actor_grants)
        with store.boundary.update():
            store.authority.actor_grants[:] = [replace(g, principal=buyer_b.principal) if g.grant_id == grant_id else g
                                               for g in original_grants]
        try:
            wrong_owner = submit(shared, buyer_a, "wrong-authority-owner")
        finally:
            with store.boundary.update():
                store.authority.actor_grants[:] = original_grants
        require(wrong_owner == (403, {"status": "not_authorized", "reason": "CALLER_AUTHORIZATION_FAILED"})
                and store.callback_entries.get("wrong-authority-owner", 0) == 0,
                "dispatch must reject authority belonging to a different principal")

        def change_before_insert(cart, update):
            entered, resume = store.commit_gates[cart]
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(submit, shared, buyer_a, cart)
                try:
                    require(entered.wait(timeout=10), "dispatch did not reach the fixture barrier")
                    update(cart)
                finally:
                    resume.set()
                return pending.result()

        raced_decline = change_before_insert("concurrent-decline", store.decline)
        repeated_decline = submit(urls["listener-1"], buyer_a, "concurrent-decline")
        require(raced_decline == repeated_decline == (403, {"status": "merchant_declined", "scope": "operation"})
                and store.order("concurrent-decline") is None
                and store.callback_entries["concurrent-decline"] == 1,
                "merchant refusal committed before insertion must prevent the order")
        raced_sku = change_before_insert("concurrent-sku", lambda cart: store.revise(cart, yen=5000, sku="replacement"))
        retried_sku = submit(urls["listener-1"], buyer_a, "concurrent-sku")
        sku_read = read(shared, observer, "concurrent-sku")
        require(raced_sku == (202, {"status": "reconcile_before_retry", "reason": "DISPATCH_OUTCOME_UNCERTAIN"})
                and retried_sku == (202, {"status": "reconcile_before_retry", "reason": "DURABLE_OPERATION_ALREADY_ATTEMPTED"})
                and sku_read == (202, {"status": "no_record_at_read"}) and store.callback_entries["concurrent-sku"] == 1,
                "changed SKU after durable claim must leave no order and no second attempt")
        _, observed = read(shared, observer, selection["order_id"])
        _, observed_b = read(shared, buyer_b, "B")

    receipts = {}
    purchases = (("A", a, observed, submitted_a), ("B", order_b, observed_b, submitted_b))
    for cart, confirmed, readback, submitted_at in purchases:
        folder = store.directory / cart
        folder.mkdir()
        saved = store.approval(cart)
        for key in ("selected_request", "original", "effective", "receipt"):
            (folder / (key + ".json")).write_bytes(saved[key])
        receipts[cart] = agent_report(saved["receipt"], confirmed["order"], submitted_at=submitted_at)
        for key, value in (("agent-report", receipts[cart]), ("checkout", confirmed), ("readback", readback)):
            (folder / (key + ".json")).write_bytes(b.encode(value))
    before = store.audit("A", None)
    right = store.audit("A", receipts["A"])
    wrong = store.audit("A", receipts["B"])
    substituted = deepcopy(receipts["A"])
    substituted["result"]["output_hash"] = receipts["B"]["result"]["output_hash"]
    changed = store.audit("A", substituted)
    runtime = deepcopy(receipts["A"])
    runtime["execution"]["runtime"] = "urn:example:mock-shop:other-runtime"
    runtime_check = store.audit("A", runtime)
    violations = deepcopy(receipts["A"])
    violations["result"]["policy_violations"] = ["fixture-reported-policy-violation"]
    violation_check = store.audit("A", violations)
    require(violation_check["receipt_linkage"] == "failed" and violation_check["merchant_order_matches"] is False,
            "reported policy violations cannot be agreement with the successful merchant row")
    require(before["merchant_order_matches"] is None and right["receipt_linkage"] == "success"
            and right["merchant_order_matches"] and wrong["receipt_linkage"] == "failed"
            and wrong["merchant_order_matches"] is False and changed["receipt_linkage"] == "success"
            and changed["merchant_order_matches"] is False
            and "POST_EXEC_RUNTIME_MISMATCH" in runtime_check["linkage_reasons"], "unexpected recipient control")
    orders = store.order_ids()
    return {"scope": "Synthetic sessions and times, two loopback listeners; no observation of real egress or network consent.",
            "trust_context": TRUST_CONTEXT,
            "shared_exit": {"before_B_approval": shared_rows, "B_own": missing[1]["status"],
                            "B_other": other, "B_other_read": other_read, "A_read_only_post": check_read_only,
                            "B_approval": b_approval, "distinct_B_after_own_approval": b_status},
            "denied_operation": {"admission": approved["decision"]["outcome"], "responses": denials,
                                 "orders": orders.count("declined")},
            "lost_response": {"client": "disconnected_before_status", "reconciliation": lookup,
                              "sequence": [e["method"] for e in tail]},
            "retry_after_catalog_change": {"retry": recovered, "other_buyer": other_retry,
                                           "callback_entries": store.callback_entries["response-loss"]},
            "consumed_without_row": {"attempts_and_reads": no_row, "sequence": no_row_sequence,
                                     "callback_entries": store.callback_entries["claim-no-row"],
                                     "orders": orders.count("claim-no-row"), "new_transaction_created": bool(new_transactions)},
            "authority_owner_at_dispatch": {"response": wrong_owner,
                                            "callback_entries": store.callback_entries.get("wrong-authority-owner", 0)},
            "concurrent_merchant_decline": {"response": raced_decline, "repeated": repeated_decline,
                                            "callback_entries": store.callback_entries["concurrent-decline"],
                                            "orders": orders.count("concurrent-decline")},
            "concurrent_sku_change": {"response": raced_sku, "repeated": retried_sku, "read": sku_read,
                                      "callback_entries": store.callback_entries["concurrent-sku"]},
            "receipt_checks": {"not_arrived": before, "correct": right, "other_order": wrong,
                               "different_output": changed, "different_reported_runtime": runtime_check,
                               "reported_policy_violation": violation_check},
            "orders": orders, "http_events": events}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--selection", type=Path, help="new file for the buyer's pre-checkout selection")
    args = parser.parse_args()
    directory = args.output
    save_path = directory / "SUMMARY.json"
    save(save_path, trial(FaultTrialStore(directory), args.selection))
    print(save_path)

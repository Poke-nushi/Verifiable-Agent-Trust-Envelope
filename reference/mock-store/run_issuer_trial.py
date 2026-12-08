"""Capture one mock order or replay signed reports against the buyer's saved evidence."""
import argparse
import base64
from datetime import timedelta
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from order_report_issuer import OBSERVER_CLAIM, STORE_CLAIM, assess_order, jcs, order_binding
from jcs_trial_fixtures import fixture_canonical, p1363, url
from order_replay import local_path
from authority import CHECKOUT_AT, PRINCIPAL, SELECTED_AT, b
from checkout import Session, approved_statement, listeners
from run_access_trial import buyer_selection, exchange, order_report
from store import Store

MERCHANT = {"id": "did:web:shop.example", "role": "verifier"}
OBSERVER = {"id": "did:web:order-observer.example", "role": "agent"}
READ_AT = CHECKOUT_AT + timedelta(seconds=1)
EVALUATE_AT = READ_AT + timedelta(seconds=1)


def save(path, value):
    path.write_bytes(b.encode(value))


def signing_tool():
    selected = os.environ.get("VATE_TRIAL_OPENSSL") or shutil.which("openssl")
    if not selected or not Path(selected).is_absolute():
        raise ValueError("Select an absolute VATE_TRIAL_OPENSSL or put openssl on PATH")
    path = Path(selected).resolve(strict=True)
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError("Selected OpenSSL is not executable")
    expected = os.environ.get("VATE_TRIAL_OPENSSL_SHA256")
    if expected is not None and jcs.file_sha(path) != expected:
        raise ValueError("Selected OpenSSL does not match VATE_TRIAL_OPENSSL_SHA256")
    return path


class ReportSigningKey:
    """One ephemeral signer for the fixture's named-curve ES256 contract."""
    def __init__(self, openssl, directory, name):
        self.openssl = openssl
        self.private = directory / (name + ".pem")
        self.run(["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                  "-pkeyopt", "ec_param_enc:named_curve", "-out", str(self.private)])
        der = self.run(["pkey", "-in", str(self.private), "-pubout", "-outform", "DER"])
        self.public = {"key_sha256": jcs.sha(der), "spki_der_base64": base64.b64encode(der).decode("ascii")}

    def run(self, args, payload=b""):
        result = subprocess.run([self.openssl, *args], input=payload, capture_output=True, timeout=10,
                                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "OPENSSL_CONF": os.devnull})
        if result.returncode:
            raise ValueError(f"Selected OpenSSL failed during {args[0]}")
        return result.stdout


def sign_report(directory, name, report, key, key_id):
    raw = b.encode(report)
    protected = url(b.encode({"alg": "ES256", "kid": key_id, "typ": "urn:vate:local:jcs-es256:post_execution:v1"}))
    der = key.run(["dgst", "-sha256", "-sign", str(key.private)], protected + b"." + url(fixture_canonical(raw)))
    (directory / (name + ".json")).write_bytes(raw)
    (directory / (name + ".jws")).write_bytes(protected + b".." + url(p1363(der)))


def select(buyer, store, cart, keys):
    saved = store.approval(cart)
    purchase = buyer_selection(store, cart, PRINCIPAL)
    for name in ("selected_request", "original", "effective"):
        (buyer / (name + ".json")).write_bytes(saved[name])
    context = b.decode(saved["receipt"])
    scope = {"receipt_kind": "post_execution", "transaction_id": purchase["operation_id"],
             "runtime": context["subject"]["runtime"], "action_binding": order_binding(saved["effective"]),
             "valid_from": b.core.iso(SELECTED_AT), "valid_until": purchase["offer"]["expires_at"]}
    grants, issuers = {}, {}
    for name, actor, claim in (("merchant", MERCHANT, STORE_CLAIM), ("observer", OBSERVER, OBSERVER_CLAIM)):
        issuers[actor["id"]] = {"role": actor["role"], "key": keys[name]}
        grants[claim] = [{**scope, "issuer_id": actor["id"], "issuer_role": actor["role"],
                          "key_sha256": keys[name]["key_sha256"]}]
    policy = {"contract": "mock-store-order-report-grants-v1", "purchase": purchase,
              "admission_ref": b.reference(saved["receipt"]), "grants": grants,
              "issuers": issuers, "evaluation_time": b.core.iso(EVALUATE_AT)}
    save(buyer / "selection.json", policy)
    save(buyer / "selection-without-merchant.json", {**policy, "grants": {**grants, STORE_CLAIM: []}})


def capture(output):
    output = local_path(output)
    if output.exists():
        raise FileExistsError(f"Capture destination already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as staging:
        staged = Path(staging) / "order"
        staged.mkdir()
        capture_order(staged)
        output.mkdir()  # Reserve the new name without replacing another capture.
        try:
            staged.replace(output)
        except OSError:
            output.rmdir()
            raise
    return output / "buyer", output / "delivery"


def capture_order(output):
    buyer, delivery = output / "buyer", output / "delivery"
    buyer.mkdir()
    delivery.mkdir()
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        store = Store(root / "store")
        cart = "A"
        store.add_cart(cart)
        store.provision_approval(cart, approved_statement(store.offer(cart)))
        tool = signing_tool()
        keys = {name: ReportSigningKey(tool, root, name) for name in ("merchant", "observer")}
        public = {name: key.public for name, key in keys.items()}
        select(buyer, store, cart, public)
        saved = store.approval(cart)
        purchase_binding = b.decode(saved["receipt"])["request"]["action_binding"]
        (delivery / "admission.json").write_bytes(saved["receipt"])
        checkout = Session(PRINCIPAL)
        witness, buyer_read = Session(PRINCIPAL, read_only=True), Session(PRINCIPAL, read_only=True)
        store.now = CHECKOUT_AT
        with listeners(store, sessions=[checkout, witness, buyer_read]) as urls:
            endpoint = urls["listener-1"]
            status, reply = exchange(endpoint, checkout, "POST", "/api/checkout", {"cart": cart})
            if status != 201 or reply["status"] != "created" or store.order_ids() != [cart]:
                raise ValueError("Expected one newly committed order")
            merchant = store.post_receipt(cart)
            merchant["execution"]["action_binding"] = purchase_binding
            merchant["result"]["mock_store_claim"] = STORE_CLAIM
            sign_report(delivery, "merchant", merchant, keys["merchant"], public["merchant"]["key_sha256"])

            store.now = READ_AT
            status, seen = exchange(endpoint, witness, "GET", "/api/order-executions/" + cart)
            if status != 200 or seen["status"] != "recorded":
                raise ValueError("Observer did not receive an order record")
            observer_admission = (delivery / "admission.json").read_bytes()
            observation = order_report(observer_admission, seen["order"], issuer=OBSERVER,
                                       receipt_id="observation-" + cart, issued_at=b.core.iso(READ_AT),
                                       started_at=seen["execution"]["started_at"], finished_at=seen["execution"]["finished_at"])
            observation["execution"]["action_binding"] = b.decode(observer_admission)["request"]["action_binding"]
            observation["result"]["mock_store_claim"] = OBSERVER_CLAIM
            sign_report(delivery, "observer", observation, keys["observer"], public["observer"]["key_sha256"])

            status, view = exchange(endpoint, buyer_read, "GET", "/api/orders/" + cart)
            if status != 200:
                raise ValueError("Buyer's readback unavailable")
            save(buyer / "readback.json", {"source": "mock-store/order-read", "principal": buyer_read.principal,
                                          "received_at": b.core.iso(READ_AT), "view": view})


def assessor():
    node = shutil.which("node")
    if node is None:
        raise ValueError("Node.js 22 or later is required")
    node = Path(node).resolve(strict=True)
    return jcs.JcsRecipientTrial(expected_contract=jcs.CONTRACT, node=node, node_sha256=jcs.file_sha(node))


def replay(buyer, delivery):
    trial = assessor()
    return {case: assess_order(trial, buyer, delivery, issuer=issuer, selection=selection)
            for case, issuer, selection in (("merchant", "merchant", "selection.json"),
                                           ("observer", "observer", "selection.json"),
                                           ("merchant_without_grant", "merchant", "selection-without-merchant.json"))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("capture").add_argument("output", type=Path)
    offline = sub.add_parser("replay")
    offline.add_argument("buyer", type=Path)
    offline.add_argument("delivery", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "capture":
            buyer, delivery = capture(args.output)
        else:
            buyer, delivery = args.buyer, args.delivery
        print(json.dumps(replay(buyer, delivery), indent=2))
    except (OSError, ValueError, jcs.TrialError, subprocess.TimeoutExpired) as exc:
        parser.exit(2, f"Order report {args.command}: {exc}\n")


if __name__ == "__main__":
    main()

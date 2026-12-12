"""Read one synthetic manual capture in the receiver's selected account (JPY minor units)."""
import base64
import hmac
from pathlib import Path
import re
import sys

from authority import b
from order_replay import ROOT, need

sys.path.insert(0, str(ROOT / "reference/required-records"))
from required_records import capture_loaded_source

LOADED_SOURCE_SHA256, _ = capture_loaded_source(Path(__file__), sys._getframe().f_code)

ACCOUNT = "VateTestMerchant"
# Public fixture material. The receiver selects this test endpoint; the notice cannot choose a key.
FIXTURE_KEY = bytes(range(32))
TOKEN = re.compile(r"[A-Za-z0-9._-]{1,100}", re.ASCII)
REQUEST_ID = "req-c3fd63ea800584ef1b9e04e2389be04a0679ca9ef6a7cd8288812d12777eaea1"
PURCHASE = {"order_id": "A", "operation_id": "purchase-A", "request_id": REQUEST_ID,
            "sku": "notebook-set", "revision": "1", "currency": "JPY", "total_minor": 5000}
CHANNELS = {"bridge": "mock-merchant/payment-journal",
            "authorisation": "mock-processor/standard-webhook", "capture": "mock-processor/standard-webhook"}


def selected_scope():
    return {"purchase": dict(PURCHASE), "processor_account": ACCOUNT,
            "processor_endpoint": CHANNELS["capture"], "merchant_journal": CHANNELS["bridge"],
            "capture_mode": "multiple_partial", "selected_at": "2026-11-27T09:00:05Z",
            "buyer_permission": {"purchase": dict(PURCHASE), "allows_partial_capture": True}}


def notification(raw, account, code):
    """Return only HMAC-covered fields from a single Standard webhook test item."""
    try:
        envelope = b.decode(raw)
        need(envelope["live"] == "false", "expected a synthetic test envelope")
        item, = envelope["notificationItems"]
        event = item["NotificationRequestItem"]
        ref, original = event["pspReference"], event.get("originalReference", "")
        merchant, merchant_ref = event["merchantAccountCode"], event["merchantReference"]
        amount, currency = event["amount"]["value"], event["amount"]["currency"]
        success = event["success"]
        fields = [ref, merchant, merchant_ref, currency]
        if code == "CAPTURE":
            fields.append(original)
        need(all(isinstance(value, str) and TOKEN.fullmatch(value) for value in fields),
             "unsupported notification identifier")
        need(event["eventCode"] == code and code in ("AUTHORISATION", "CAPTURE")
             and merchant == account and success in ("true", "false"), "notification account or event differs")
        need((original == "" if code == "AUTHORISATION" else original != ref), "wrong reference type")
        need(type(amount) is int and 0 < amount <= 999999999999 and re.fullmatch("[A-Z]{3}", currency),
             "unsupported notification amount")
        message = ":".join((ref, original, merchant, merchant_ref, str(amount), currency, code, success))
        tag = base64.b64encode(hmac.digest(FIXTURE_KEY, message.encode("ascii"), "sha256"))
        supplied = event["additionalData"]["hmacSignature"]
        need(isinstance(supplied, str) and hmac.compare_digest(supplied.encode("ascii"), tag), "wrong HMAC")
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError) as exc:
        raise ValueError("invalid " + code + " test notification") from exc
    return {"reference": ref, "original_reference": original, "merchant_account": merchant,
            "merchant_reference": merchant_ref, "amount_minor": amount,
            "currency": currency, "success": success == "true"}


def reconcile(scope, originals, store_accepted, *, supplemented):
    """Common payment rules. The ordinary journal and Inbox supply their own cutoff inputs."""
    purchase = scope["purchase"]
    account = scope["processor_account"]
    permission = scope.get("buyer_permission") if supplemented else None
    grant = "not_established"
    if (isinstance(permission, dict) and set(permission) == {"purchase", "allows_partial_capture"}
            and permission["purchase"] == purchase):
        if permission["allows_partial_capture"] is True:
            grant = "allowed"
        elif permission["allows_partial_capture"] is False:
            grant = "declined"

    bridge_ref = None
    if supplemented and "bridge" in originals:
        try:
            row = b.decode(originals["bridge"])
        except ValueError as exc:
            raise ValueError(f"merchant-link.json: {exc}") from exc
        if (isinstance(row, dict)
                and set(row) == {"order_id", "operation_id", "request_id", "merchant_account", "authorisation_reference"}
                and row["order_id"] == purchase["order_id"]
                and row["operation_id"] == purchase["operation_id"] and row["request_id"] == purchase["request_id"]
                and row["merchant_account"] == account and isinstance(row["authorisation_reference"], str)
                and TOKEN.fullmatch(row["authorisation_reference"])):
            bridge_ref = row["authorisation_reference"]

    auth = notification(originals["authorisation"], account, "AUTHORISATION") if "authorisation" in originals else None
    capture = notification(originals["capture"], account, "CAPTURE") if "capture" in originals else None
    matched_auth = bool(auth and auth["success"] and auth["reference"] == bridge_ref
                        and auth["currency"] == purchase["currency"] and auth["amount_minor"] == purchase["total_minor"])
    amount_under_permission = None
    if capture is None:
        finding = "awaiting_capture"
    elif bridge_ref is None:
        finding = "order_link_unavailable"
    elif capture["original_reference"] != bridge_ref:
        finding = "different_authorisation"
    elif not matched_auth:
        finding = "selected_authorisation_unconfirmed"
    elif not capture["success"]:
        finding = "processor_reported_unsuccessful"
    elif capture["currency"] != purchase["currency"] or not 0 < capture["amount_minor"] < auth["amount_minor"]:
        finding = "outside_selected_partial_terms"
    else:
        finding = "processor_reported_partial_submission"
        if grant == "allowed" and store_accepted:
            amount_under_permission = capture["amount_minor"]
    return {"merchant_order": "accepted" if store_accepted else "unconfirmed",
            "authorisation_report": auth, "order_authorisation_confirmed": matched_auth,
            "buyer_partial_permission": grant, "capture_report": capture,
            "order_capture": finding, "submitted_minor_with_buyer_permission": amount_under_permission,
            "settlement": "unconfirmed", "remaining_amount_disposition": "unconfirmed"}

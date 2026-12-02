"""Wire rules for the unsigned adc-action-binding/1 and adc-outcome-receipt/1 records."""
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
import math

from adc_bundle import MappingError, need, sha

BINDING_PROFILE = "adc-action-binding/1"
RECEIPT_SCHEMA = "adc-outcome-receipt/1"
ISSUER = "the simulated command service of Agentic-Datacenter"
TIME_ANCHOR_UTC = "2026-01-01T00:00:00Z"
ANCHOR = datetime(2026, 1, 1, tzinfo=timezone.utc)


def time_utc(milliseconds):
    need(type(milliseconds) is int, "expected integer milliseconds")
    moment = ANCHOR + timedelta(milliseconds=milliseconds)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def number_text(value):
    """Format the shortest binary64 decimal with the ECMAScript exponent thresholds."""
    binary = float(value)
    need(math.isfinite(binary), "number is outside the finite binary64 range")
    if binary == 0:
        return "0"
    decimal = Decimal(repr(binary))
    exponent = decimal.adjusted()
    if -6 <= exponent < 21:
        whole = format(decimal, "f")
        return whole.rstrip("0").rstrip(".") if "." in whole else whole
    digits = "".join(str(d) for d in decimal.as_tuple().digits).rstrip("0")
    mantissa = digits[0] + ("." + digits[1:] if digits[1:] else "")
    return ("-" if binary < 0 else "") + mantissa + "e" + format(exponent, "+d")


def jcs(value):
    """Serialize an I-JSON value for the advertised RFC 8785 step binding."""
    if value is None or type(value) is bool:
        return json.dumps(value)
    if type(value) in (int, float):
        return number_text(value)
    if isinstance(value, str):
        value.encode("utf-8")  # I-JSON strings contain Unicode scalar values.
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        ordered = sorted(value, key=lambda key: key.encode("utf-16-be"))
        return "{" + ",".join(jcs(key) + ":" + jcs(value[key]) for key in ordered) + "}"
    raise MappingError("unsupported action-binding value")


def record_binding(decision):
    contract = decision.get("contract_id")
    arguments = decision.get("arguments")
    writes = decision.get("writes")
    need(isinstance(contract, str) and contract and isinstance(arguments, dict)
         and isinstance(writes, list), "invalid step inputs for the action binding")
    need(all(isinstance(row, list) and len(row) >= 2 and isinstance(row[0], str)
             for row in writes), "authorized writes must contain a tag and a value")
    step = {"profile": BINDING_PROFILE, "contract_id": contract, "arguments": arguments,
            "writes": [row[:2] for row in writes]}
    return "sha256:" + sha(jcs(step).encode("utf-8"))

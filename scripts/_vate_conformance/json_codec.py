"""Strict JSON, canonical descriptors, comparisons, timestamps and exact amounts."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
from datetime import datetime
from decimal import Context, Decimal, Inexact, InvalidOperation, MAX_EMAX, MIN_EMIN, ROUND_HALF_EVEN
from typing import Any

__all__ = (
    "MAX_JSON_DEPTH", "SHA256_HEX_RE", "PROFILE_HASH_RE", "CANONICAL_MONEY_VALUE_RE",
    "RFC3339_TIMESTAMP_RE", "reject_non_finite_json_constant", "parse_finite_json_float",
    "JsonDepthError", "strict_json_loads", "parse_time", "try_parse_time", "canonical_bytes",
    "b64url_encode_bytes", "b64url_decode_text", "sha256_value", "digest_descriptor",
    "is_profile_hash", "profile_hash_failures", "get_path", "has_path", "decimal_amount_failures",
    "add_decimal_amounts_exact", "digest_descriptor_failures", "digest_descriptors_match",
    "json_semantic_equal", "semantic_projection_failures", "json_value_equal",
)


# Leave stack space for the standard JSON encoder and receipt comparisons.
MAX_JSON_DEPTH = 800
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
PROFILE_HASH_RE = re.compile(r"^sha-256:[0-9a-f]{64}$")
CANONICAL_MONEY_VALUE_RE = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]+)?$")
RFC3339_TIMESTAMP_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt]"
    r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
    r"(?:\.[0-9]{1,6})?"
    r"(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$"
)


def reject_non_finite_json_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number {value} is not allowed")


def parse_finite_json_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError(f"non-finite JSON number {value} is not allowed")
    # Keep the existing fixture serialization basis, but never compare a
    # rounded input token as if it were the submitted numeric value. Ordinary
    # decimals such as 0.1 and equivalent exponent/trailing-zero forms remain
    # supported. Decimal construction and equality do not use context precision.
    try:
        exact = Decimal(value, context=Context(traps=[InvalidOperation]))
    except InvalidOperation:
        raise ValueError("JSON number exceeds the supported decimal range") from None
    if exact != Decimal(str(parsed)):
        raise ValueError(f"JSON number {value} loses decimal precision; use a decimal string where supported")
    return parsed


class JsonDepthError(ValueError):
    """The reference runner cannot process this document at a portable depth."""


def strict_json_loads(value: str | bytes | bytearray, *, limit: int = MAX_JSON_DEPTH) -> Any:
    if not isinstance(value, str):
        value = value.decode(json.detect_encoding(value), "surrogatepass")
    if value.count("{") + value.count("[") > limit:
        # Check before decoding. CPython versions have different parser
        # recursion limits. Leave JSON syntax and number validation to loads.
        quoted = False
        depth = 0
        for token in re.finditer(r'\\.|["{}\[\]]', value):
            char = token.group()
            if char == '"':
                quoted = not quoted
            elif not quoted and len(char) == 1:
                depth += 1 if char in "[{" else -1
                if depth > limit:
                    raise JsonDepthError(f"JSON nesting exceeds {limit} levels")
    try:
        return json.loads(
            value,
            parse_constant=reject_non_finite_json_constant,
            parse_float=parse_finite_json_float,
        )
    except RecursionError as exc:
        raise JsonDepthError("JSON nesting exceeds the available parser stack") from exc


def parse_time(value: str) -> datetime:
    if RFC3339_TIMESTAMP_RE.fullmatch(value) is None:
        raise ValueError("timestamp must use the supported RFC3339 date-time form")
    normalized = value
    if normalized[10] == "t":
        normalized = normalized[:10] + "T" + normalized[11:]
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    # Python 3.10 accepts only 3 or 6 fractional digits. Pad the parser input
    # without changing the instant or the receipt's original timestamp text.
    normalized = re.sub(r"\.([0-9]{1,6})", lambda part: "." + part.group(1).ljust(6, "0"), normalized)
    return datetime.fromisoformat(normalized)


def try_parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = parse_time(value)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def b64url_encode_bytes(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def b64url_decode_text(value: Any) -> bytes | None:
    if not isinstance(value, str) or not value:
        return None
    if len(value) % 4 == 1:
        return None
    if any(char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for char in value):
        return None
    padding = "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(value + padding)
    except (binascii.Error, ValueError):
        return None


def sha256_bytes(raw: bytes) -> str:
    """Hash the supplied bytes without applying JSON canonicalization."""
    return hashlib.sha256(raw).hexdigest()


def sha256_value(value: Any) -> str:
    return sha256_bytes(canonical_bytes(value))


def digest_descriptor(value: Any) -> dict[str, str]:
    return {"alg": "sha-256", "value": sha256_value(value)}


def is_profile_hash(value: Any) -> bool:
    return isinstance(value, str) and PROFILE_HASH_RE.fullmatch(value) is not None


def profile_hash_failures(value: Any, *, label: str) -> list[str]:
    if is_profile_hash(value):
        return []
    return [f"{label} must be sha-256 followed by a lowercase 64-character hex digest"]


def get_path(value: Any, dotted_path: str) -> Any:
    current = value
    for raw_part in dotted_path.split("."):
        part = raw_part
        if "[" in part and part.endswith("]"):
            name, index = part[:-1].split("[", 1)
            if name:
                current = current[name]
            current = current[int(index)]
            continue
        current = current[part]
    return current


def has_path(value: Any, dotted_path: str) -> bool:
    try:
        get_path(value, dotted_path)
        return True
    except (KeyError, IndexError, TypeError, ValueError):
        return False


def decimal_amount_failures(value: Any, *, label: str) -> list[str]:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return [f"{label} must be a string or number"]
    if isinstance(value, str) and not CANONICAL_MONEY_VALUE_RE.fullmatch(value):
        return [f"{label} must be a canonical non-negative decimal string"]
    try:
        amount = Decimal(str(value))
    except (InvalidOperation, ValueError):
        return [f"{label} must be a finite non-negative decimal"]
    if not amount.is_finite() or amount < 0:
        return [f"{label} must be a finite non-negative decimal"]
    return []


def add_decimal_amounts_exact(left: Decimal, right: Decimal) -> Decimal:
    """Add validated non-negative amounts without inheriting decimal settings."""
    # Retain the finest decimal place and every integer digit, plus a carry.
    # Explicit settings also isolate this operation from mutated DefaultContext.
    scale = min(left.as_tuple().exponent, right.as_tuple().exponent)
    precision = max(left.adjusted(), right.adjusted(), 0) - scale + 2
    context = Context(prec=precision, rounding=ROUND_HALF_EVEN,
                      Emin=MIN_EMIN, Emax=MAX_EMAX, capitals=1, clamp=0,
                      flags=[], traps=[InvalidOperation, Inexact])
    return context.add(left, right)


def digest_descriptor_failures(value: Any, label: str) -> list[str]:
    failures: list[str] = []
    if not isinstance(value, dict):
        return [f"{label}: expected digest object"]
    if value.get("alg") != "sha-256":
        failures.append(f"{label}.alg: expected sha-256 actual {value.get('alg')}")
    digest_value = value.get("value")
    if not isinstance(digest_value, str) or not SHA256_HEX_RE.fullmatch(digest_value):
        failures.append(f"{label}.value: expected lowercase sha-256 hex digest")
    return failures


def digest_descriptors_match(actual: Any, expected: Any) -> bool:
    """Compare valid SHA-256 fields while permitting descriptor annotations."""
    if digest_descriptor_failures(actual, "actual") or digest_descriptor_failures(expected, "expected"):
        return False
    return actual["alg"] == expected["alg"] and actual["value"] == expected["value"]


def json_semantic_equal(left: Any, right: Any) -> bool:
    """Compare JSON values, allowing equivalent number representations only."""
    return json_value_equal(left, right, equivalent_numbers=True)


def semantic_projection_failures(
    expected: Any,
    actual: Any,
    label: str,
    *,
    limit: int = 8,
) -> list[str]:
    failures: list[str] = []

    def visit(expected_value: Any, actual_value: Any, path: str) -> None:
        if len(failures) >= limit:
            return
        if isinstance(expected_value, dict):
            if not isinstance(actual_value, dict):
                failures.append(f"{path}: expected object actual {type(actual_value).__name__}")
                return
            for key in sorted(set(expected_value) | set(actual_value)):
                if key not in expected_value:
                    failures.append(f"{path}.{key}: unexpected semantic field")
                elif key not in actual_value:
                    failures.append(f"{path}.{key}: required semantic field missing")
                else:
                    visit(expected_value[key], actual_value[key], f"{path}.{key}")
                if len(failures) >= limit:
                    return
            return
        if isinstance(expected_value, list):
            if not isinstance(actual_value, list):
                failures.append(f"{path}: expected array actual {type(actual_value).__name__}")
                return
            if len(expected_value) != len(actual_value):
                failures.append(f"{path}: expected {len(expected_value)} items actual {len(actual_value)}")
                return
            for index, (expected_item, actual_item) in enumerate(zip(expected_value, actual_value)):
                visit(expected_item, actual_item, f"{path}[{index}]")
                if len(failures) >= limit:
                    return
            return
        if not json_semantic_equal(expected_value, actual_value):
            failures.append(f"{path}: expected {expected_value!r} actual {actual_value!r}")

    visit(expected, actual, label)
    return failures


def json_value_equal(left: Any, right: Any, *, equivalent_numbers: bool = False) -> bool:
    """Compare JSON structure without Python's boolean/number coercion."""
    if equivalent_numbers and type(left) in (int, float) and type(right) in (int, float):
        if type(left) is int and type(right) is int:
            return left == right
        if type(left) is float and type(right) is float:
            return math.isfinite(left) and math.isfinite(right) and left == right
        # Compare the decimal spelling emitted for JSON, without rounding the
        # integer to binary64 or applying the ambient Decimal precision.
        floating, integer = (left, right) if type(left) is float else (right, left)
        return math.isfinite(floating) and Decimal(str(floating)) == integer
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        if left.keys() != right.keys():
            return False
        pairs = ((left[k], right[k]) for k in left)
    elif isinstance(left, list):
        if len(left) != len(right):
            return False
        pairs = zip(left, right)
    else:
        return left == right
    # Keep a single active call frame per container, including on Python 3.11.
    for a, b in pairs:
        if not json_value_equal(a, b, equivalent_numbers=equivalent_numbers):
            return False
    return True

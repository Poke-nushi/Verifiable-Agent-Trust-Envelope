"""Local detached ES256 verification on the safe-integer subset of JCS."""

import base64
from functools import lru_cache
from hashlib import sha256
import json
import math
import re

PROFILE = "vate-local-jcs-es256-detached-v1"
SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
SAFE = (1 << 53) - 1
HEX = re.compile("[a-f0-9]{64}")


def sha(raw):
    return sha256(raw).hexdigest()


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def _segment(value):
    if not re.fullmatch(rb"[A-Za-z0-9_-]+", value):
        raise ValueError
    raw = base64.urlsafe_b64decode(value + b"=" * (-len(value) % 4))
    if b64url(raw) != value:
        raise ValueError
    return raw


def _members(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("DUPLICATE_KEY")
    return obj


def _reject(_):
    raise ValueError("INVALID_JSON")


def domain(value, depth=0, *, jcs=False, header=False):
    if depth > 64 or (jcs and depth == 64 and type(value) in (dict, list)):
        raise ValueError("NESTING_TOO_DEEP")
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("INVALID_JSON")
            domain(key, depth + 1, jcs=jcs, header=header)
            domain(item, depth + 1, jcs=jcs, header=header)
    elif type(value) is list:
        for item in value:
            domain(item, depth + 1, jcs=jcs, header=header)
    elif type(value) is str:
        for char in value:
            n = ord(char)
            if 0xd800 <= n <= 0xdfff or (jcs and (0xfdd0 <= n <= 0xfdef or n & 65535 >= 65534)):
                raise ValueError("INVALID_UNICODE")
    elif header and type(value) is float:
        if not math.isfinite(value):
            raise ValueError("NON_FINITE_NUMBER")
    elif value is not None and type(value) is not bool and not (type(value) is int and abs(value) <= SAFE):
        raise ValueError("INVALID_JSON")


def parse(raw, *, jcs=False):
    try:
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_members,
                         parse_constant=_reject, parse_float=_reject)
    except UnicodeDecodeError as exc:
        raise ValueError("INVALID_UTF8") from exc
    except RecursionError as exc:
        raise ValueError("NESTING_TOO_DEEP") from exc
    except ValueError as exc:
        if str(exc) == "DUPLICATE_KEY":
            raise
        raise ValueError("INVALID_JSON") from exc
    domain(obj, jcs=jcs)
    return obj


def canonicalize_jcs_json(raw):
    def ordered(value):
        if type(value) is dict:
            return {k: ordered(value[k])
                    for k in sorted(value, key=lambda s: s.encode("utf-16-be"))}
        if type(value) is list:
            return [ordered(v) for v in value]
        return value

    if len(raw) > 1048576:
        raise ValueError("INPUT_TOO_LARGE")
    return json.dumps(ordered(parse(raw, jcs=True)), ensure_ascii=False, separators=(",", ":")).encode()


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    x, y = a
    u, v = b
    if x == u:
        if (y + v) % P == 0:
            return None
        slope = (3 * x * x - 3) * pow(2 * y, -1, P)
    else:
        slope = (v - y) * pow(u - x, -1, P)
    slope %= P
    z = (slope * slope - x - u) % P
    return z, (slope * (x - z) - y) % P


def multiply(k, point=G):
    result = None
    for bit in bin(k)[2:]:
        result = _add(result, result)
        if bit == "1":
            result = _add(result, point)
    return result


@lru_cache(maxsize=512)
def _verify(digest, sig, point):
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not (1 <= r < N and 1 <= s < N):
        return False
    inverse = pow(s, -1, N)
    result = _add(multiply(int.from_bytes(digest, "big") * inverse % N),
                  multiply(r * inverse % N, point))
    return result is not None and result[0] % N == r


def validate_keys(entries):
    keys = {}
    if type(entries) is not list or not 1 <= len(entries) <= 16:
        raise ValueError("SCHEMA_INVALID")
    for entry in entries:
        if type(entry) is not dict or set(entry) != {"key_sha256", "spki_der_base64"}:
            raise ValueError("SCHEMA_INVALID")
        text = entry["spki_der_base64"]
        if type(text) is not str or len(text) != 124:
            raise ValueError("SCHEMA_INVALID")
        try:
            raw = base64.b64decode(text, validate=True)
        except ValueError as exc:
            raise ValueError("SCHEMA_INVALID") from exc
        kid = sha(raw)
        x, y = int.from_bytes(raw[-64:-32], "big"), int.from_bytes(raw[-32:], "big")
        if (len(raw) != 91 or not raw.startswith(SPKI_PREFIX) or base64.b64encode(raw).decode() != text
                or kid != entry["key_sha256"] or kid in keys or x >= P or y >= P
                or (y*y - x*x*x + 3*x - B) % P):
            raise ValueError("SCHEMA_INVALID")
        keys[kid] = (x, y)
    return keys


def verify_jcs_es256(source, proof, expected_type, verification_keys):
    """Mirror JcsEs256Verifier on the contract's safe-integer receipt domain, including the digests available at each exit."""
    keys = validate_keys(verification_keys)
    if type(expected_type) is not str or not re.fullmatch(r"[!-~]{1,128}", expected_type):
        raise ValueError("SCHEMA_INVALID")
    result = dict(profile=PROFILE, key_sha256=None, source_sha256=None, proof_sha256=None,
                  canonical_sha256=None, signing_input_sha256=None)

    def finish(status, reason):
        return dict(result, status=status, reason=reason)

    for raw, limit in ((source, 1048576), (proof, 4096)):
        if raw is not None and type(raw) is not bytes:
            return finish("invalid", "INVALID_BYTES")
        if raw is not None and len(raw) > limit:
            return finish("invalid", "INPUT_TOO_LARGE")
    result.update(source_sha256=None if source is None else sha(source),
                  proof_sha256=None if proof is None else sha(proof))
    if source is None:
        return finish("not_assessed", "MISSING_RECEIPT")
    if proof is None:
        return finish("not_assessed", "MISSING_PROOF")
    try:
        protected, empty, signature = proof.split(b".")
        sig = _segment(signature)
        # The safe-integer restriction applies to receipts. A well-formed numeric
        # header extension still reaches UNSUPPORTED_PROTECTED_HEADER.
        header = json.loads(_segment(protected).decode("utf-8"), object_pairs_hook=_members,
                            parse_constant=_reject, parse_int=float, parse_float=float)
        domain(header, jcs=True, header=True)
        if (empty or len(sig) != 64 or type(header) is not dict
                or any(type(header.get(k)) is not str for k in ("alg", "kid", "typ"))
                or not re.fullmatch("[!-~]+", header["alg"]) or not HEX.fullmatch(header["kid"])):
            raise ValueError
    except (ValueError, RecursionError):
        return finish("invalid", "INVALID_DETACHED_JWS")
    if len(header) != 3:
        return finish("not_assessed", "UNSUPPORTED_PROTECTED_HEADER")
    if header["alg"] != "ES256":
        return finish("not_assessed", "UNSUPPORTED_ALGORITHM")
    if header["typ"] != expected_type:
        return finish("invalid", "RECEIPT_TYPE_MISMATCH")
    kid = result["key_sha256"] = header["kid"]
    if kid not in keys:
        return finish("not_assessed", "UNKNOWN_KEY")
    try:
        canonical = canonicalize_jcs_json(source)
    except ValueError as exc:
        return finish("invalid", "JCS_" + str(exc))
    message = protected + b"." + b64url(canonical)
    result.update(canonical_sha256=sha(canonical), signing_input_sha256=sha(message))
    if _verify(sha256(message).digest(), sig, keys[kid]):
        return finish("verified", "SIGNATURE_VERIFIED")
    return finish("invalid", "SIGNATURE_MISMATCH")

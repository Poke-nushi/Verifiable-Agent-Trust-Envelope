"""VATE detached proofs. Verification only, on public inputs."""

import base64
from functools import lru_cache
from hashlib import sha256, shake_128, shake_256
import json
import re

PROFILE = "vate-jcs-detached-proof-v2"
ALGORITHMS = ("ES256", "ML-DSA-65")
SOURCE_LIMIT = 1 << 20
PROOF_LIMIT = 1 << 14
ML_PREFIX = bytes.fromhex("308207b2300b0609608648016503040312038207a100")
# Same P-256 group and affine arithmetic as receiver-authority-selection.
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


def domain(obj, depth=0):
    if type(obj) in (dict, list) and depth >= 64:
        raise ValueError("EXCEEDS_MAX_DEPTH")
    if type(obj) is dict:
        for key, value in obj.items():
            if type(key) is not str:
                raise ValueError("INVALID_JSON")
            domain(key, depth + 1)
            domain(value, depth + 1)
    elif type(obj) is list:
        for item in obj:
            domain(item, depth + 1)
    elif type(obj) is str:
        for c in map(ord, obj):
            if 0xd800 <= c <= 0xdfff or 0xfdd0 <= c <= 0xfdef or c & 65535 >= 65534:
                raise ValueError("INVALID_JSON")
    elif obj is not None and type(obj) is not bool and not (type(obj) is int and abs(obj) <= SAFE):
        raise ValueError("UNSAFE_NUMBER")


def parse(raw):
    """Read each token once. Syntax and decoded strings outrank depth and numbers."""
    unsafe = deep = False

    def number(token):
        nonlocal unsafe
        if len(token) <= 17 and token.lstrip("-").isdigit() and abs(int(token)) <= SAFE:
            return int(token)
        unsafe = True
        return 0  # Continue checking structure without converting unbounded tokens.

    decoder = json.JSONDecoder(parse_int=number, parse_float=number, parse_constant=number)

    def invalid():
        raise ValueError("INVALID_JSON")

    def space(pos):
        return json.decoder.WHITESPACE.match(text, pos).end()

    # Decode only scalars with the stdlib. A stack lets us finish checking
    # malformed documents even far beyond the interpreter recursion limit.
    try:
        text = raw.decode("utf-8")
        root, stack = [], []
        pos = space(0)
        while stack or not root:
            parent = stack[-1] if stack else root
            key = None
            if stack:
                close = "}" if type(parent) is dict else "]"
                if text[pos:pos + 1] == close:
                    stack.pop()
                    pos = space(pos + 1)
                    continue
                if parent:
                    if text[pos:pos + 1] != ",":
                        invalid()
                    pos = space(pos + 1)
                if type(parent) is dict:
                    if text[pos:pos + 1] != '"':
                        invalid()
                    key, pos = decoder.raw_decode(text, pos)
                    domain(key)
                    pos = space(pos)
                    if key in parent or text[pos:pos + 1] != ":":
                        invalid()
                    pos = space(pos + 1)
            char = text[pos:pos + 1]
            if char in ("[", "{"):
                value = [] if char == "[" else {}
                stack.append(value)
                deep |= len(stack) > 64
                pos += 1
            else:
                value, pos = decoder.raw_decode(text, pos)
                if type(value) is str:
                    domain(value)
            if key is None:
                parent.append(value)
            else:
                parent[key] = value
            pos = space(pos)
        if pos != len(text):
            invalid()
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("INVALID_JSON") from exc
    if deep:
        raise ValueError("EXCEEDS_MAX_DEPTH")
    if unsafe:
        raise ValueError("UNSAFE_NUMBER")
    return root[0]


def canonicalize_jcs_json(raw):
    def ordered(value):
        if type(value) is dict:
            return {k: ordered(value[k]) for k in sorted(value, key=lambda s: s.encode("utf-16-be"))}
        if type(value) is list:
            return [ordered(v) for v in value]
        return value

    if len(raw) > SOURCE_LIMIT:
        raise ValueError("INPUT_TOO_LARGE")
    return json.dumps(ordered(parse(raw)), ensure_ascii=False, separators=(",", ":")).encode()


# FIPS 204, Table 1 (ML-DSA-65). Coefficients are ordinary residues, so
# inverse NTT scales by 256^-1 without a Montgomery conversion.
Q, D, K, L, TAU, BETA, OMEGA = 8380417, 13, 6, 5, 49, 196, 55
GAMMA1, GAMMA2 = 1 << 19, (Q - 1) // 32
ZETAS = tuple(pow(1753, int(f"{i:08b}"[::-1], 2), Q) for i in range(256))


def _ntt(vector, inverse=False):
    a = list(vector)
    index = 256 if inverse else 0
    for stage in range(8):
        width = 1 << (stage if inverse else 7 - stage)
        for start in range(0, 256, 2 * width):
            index += -1 if inverse else 1
            w = ZETAS[index]
            for j in range(start, start + width):
                u, v = a[j], a[j + width]
                if inverse:
                    a[j], a[j + width] = (u + v) % Q, (v - u) * w % Q
                else:
                    t = v * w
                    a[j], a[j + width] = (u + t) % Q, (u - t) % Q
    if inverse:
        return [x * 8347681 % Q for x in a]
    return a


def _unpack(data, bits):
    # The 10- and 20-bit fields span at most three bytes.
    return [(int.from_bytes(data[i // 8:i // 8 + 3], "little") >> (i % 8)) & ((1 << bits) - 1)
            for i in range(0, len(data) * 8, bits)]


def _sample(seed, strength):
    # hashlib's digest(n) always starts at offset zero.
    size, offset = 1024, 0
    xof = strength(seed)
    while True:
        data = xof.digest(size)
        yield from data[offset:]
        offset, size = size, size * 2


@lru_cache(maxsize=96)
def _expand(rho, row, column):
    stream = _sample(rho + bytes((column, row)), shake_128)
    values = []
    while len(values) < 256:
        value = next(stream) | next(stream) << 8 | (next(stream) & 127) << 16
        if value < Q:
            values.append(value)
    return values


def _challenge(seed):
    stream = _sample(seed, shake_256)
    signs = int.from_bytes(bytes(next(stream) for _ in range(8)), "little")
    c = [0] * 256
    for i in range(256 - TAU, 256):
        j = next(stream)
        while j > i:
            j = next(stream)
        c[i] = c[j]
        c[j] = 1 - 2 * (signs & 1)
        signs >>= 1
    return _ntt(c)


def _use_hint(value, hint):
    # Decompose for gamma2=(q-1)/32, including the wrap at q-1.
    high = ((value + GAMMA2 - 1) // (2 * GAMMA2)) % 16
    if not hint:
        return high
    low = value - high * 2 * GAMMA2
    return (high + (1 if 0 < low <= (Q - 1) // 2 else -1)) % 16


def _decode_response(sig):
    """Reject noncanonical z and hints before computing the challenge."""
    if len(sig) != 3309:
        return None
    packed, hints = sig[48:-61], sig[-61:]
    z = [GAMMA1 - v for v in _unpack(packed, 20)]
    if any(abs(x) >= GAMMA1 - BETA for x in z):
        return None
    pos, rows = 0, []
    for end in hints[OMEGA:]:
        if not pos <= end <= OMEGA or any(hints[i - 1] >= hints[i] for i in range(pos + 1, end)):
            return None
        rows.append(set(hints[pos:end]))
        pos = end
    if any(hints[pos:OMEGA]):
        return None
    return z, rows


@lru_cache(maxsize=128)
def _verify_ml(pk, mu, sig):
    decoded = _decode_response(sig)
    if decoded is None:
        return False
    z, rows = decoded
    seed = sig[:48]
    z_hat = [_ntt(z[i:i + 256]) for i in range(0, L * 256, 256)]
    c_hat = _challenge(seed)
    w1 = bytearray()
    for row in range(K):
        start = 32 + 320 * row
        t = _ntt(x << D for x in _unpack(pk[start:start + 320], 10))
        w = [-x * y for x, y in zip(c_hat, t)]
        for column, vector in enumerate(z_hat):
            a = _expand(pk[:32], row, column)
            w = [v + x * y for v, x, y in zip(w, a, vector)]
        high = [_use_hint(v, i in rows[row]) for i, v in enumerate(_ntt(w, True))]
        w1.extend(high[i] | high[i + 1] << 4 for i in range(0, 256, 2))
    return shake_256(mu + w1).digest(48) == seed


def verify_ml_dsa_65(public_key, message, signature):
    """FIPS 204 Algorithms 3 and 8, pure ML-DSA with the empty context."""
    if len(public_key) != 1952 or len(signature) != 3309:
        return False
    tr = shake_256(public_key).digest(64)
    mu = shake_256(tr + b"\x00\x00" + message).digest(64)
    return _verify_ml(public_key, mu, signature)


def validate_keys(entries):
    keys = {}
    if type(entries) is not list or not 1 <= len(entries) <= 16:
        raise ValueError("SCHEMA_INVALID")
    for entry in entries:
        required = {"alg", "key_sha256", "spki_der_base64"}
        if type(entry) is not dict or not required <= entry.keys() <= required | {"jwk_akp_pub"}:
            raise ValueError("SCHEMA_INVALID")
        alg, text = entry["alg"], entry["spki_der_base64"]
        if alg not in ALGORITHMS or type(text) is not str or len(text) not in (124, 2632):
            raise ValueError("SCHEMA_INVALID")
        try:
            der = base64.b64decode(text, validate=True)
        except ValueError as exc:
            raise ValueError("SCHEMA_INVALID") from exc
        kid = sha(der)
        if kid in keys or kid != entry["key_sha256"] or base64.b64encode(der).decode() != text:
            raise ValueError("SCHEMA_INVALID")
        if alg == "ES256":
            x, y = int.from_bytes(der[-64:-32], "big"), int.from_bytes(der[-32:], "big")
            if (len(der) != 91 or not der.startswith(SPKI_PREFIX) or "jwk_akp_pub" in entry
                    or x >= P or y >= P or (y*y - x*x*x + 3*x - B) % P):
                raise ValueError("SCHEMA_INVALID")
            keys[kid] = alg, (x, y)
        else:
            pk = der[len(ML_PREFIX):]
            if (not der.startswith(ML_PREFIX) or len(pk) != 1952
                    or ("jwk_akp_pub" in entry and entry["jwk_akp_pub"] != b64url(pk).decode())):
                raise ValueError("SCHEMA_INVALID")
            keys[kid] = alg, pk
    return keys


def verify_jcs_agile(source, proof, expected_type, verification_keys, enabled_algorithms=ALGORITHMS):
    keys = validate_keys(verification_keys)
    if (type(enabled_algorithms) not in (list, tuple) or not all(a in ALGORITHMS for a in enabled_algorithms)
            or len(set(enabled_algorithms)) != len(enabled_algorithms)):
        raise ValueError("SCHEMA_INVALID")
    result = dict(profile=PROFILE, claimed_alg=None, key_sha256=None, source_sha256=None,
                  proof_sha256=None, canonical_sha256=None, signing_input_sha256=None)

    def finish(status, reason):
        return dict(result, status=status, reason=reason)

    if source is None:
        return finish("not_assessed", "MISSING_RECEIPT")
    for raw, limit in ((source, SOURCE_LIMIT), (proof, PROOF_LIMIT)):
        if raw is not None and type(raw) is not bytes:
            return finish("invalid", "INVALID_BYTES")
        if raw is not None and len(raw) > limit:
            return finish("invalid", "INPUT_TOO_LARGE")
    result["source_sha256"] = sha(source)
    if proof is None:
        return finish("not_assessed", "MISSING_PROOF")
    result["proof_sha256"] = sha(proof)
    try:
        protected, empty, signature = proof.split(b".")
        sig = _segment(signature)
        header = parse(_segment(protected))
        if (empty or type(header) is not dict or any(type(header.get(k)) is not str for k in ("alg", "kid", "typ"))
                or not re.fullmatch("[ -~]+", header["alg"]) or not HEX.fullmatch(header["kid"])):
            raise ValueError
    except ValueError:
        return finish("invalid", "INVALID_DETACHED_JWS")
    alg, kid = header["alg"], header["kid"]
    result.update(claimed_alg=alg, key_sha256=kid)
    if len(header) != 3:
        return finish("not_assessed", "UNSUPPORTED_PROTECTED_HEADER")
    if alg == "none":
        return finish("invalid", "ALG_NONE_FORBIDDEN")
    if alg not in enabled_algorithms:
        return finish("not_assessed", "UNSUPPORTED_ALGORITHM")
    if header["typ"] != expected_type:
        return finish("invalid", "RECEIPT_TYPE_MISMATCH")
    if len(sig) != (64 if alg == "ES256" else 3309):
        return finish("invalid", "INVALID_DETACHED_JWS")
    if kid not in keys:
        return finish("not_assessed", "UNKNOWN_KEY")
    key_alg, key = keys[kid]
    if key_alg != alg:
        return finish("invalid", "KEY_ALGORITHM_MISMATCH")
    try:
        canonical = canonicalize_jcs_json(source)
    except ValueError as exc:
        return finish("invalid", "JCS_" + str(exc))
    message = protected + b"." + b64url(canonical)
    result.update(canonical_sha256=sha(canonical), signing_input_sha256=sha(message))
    ok = (_verify(sha256(message).digest(), sig, key) if alg == "ES256"
          else verify_ml_dsa_65(key, message, sig))
    return finish("verified", "SIGNATURE_VERIFIED") if ok else finish("invalid", "SIGNATURE_MISMATCH")

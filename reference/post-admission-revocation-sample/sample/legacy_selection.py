"""Read historical receiver selections without changing their bytes or key choice.

New recovery keys use status_migration.public_key's strict representation. These
archived ES256 selections used OpenSSL's decoder. A small, deliberately bounded
diagnostic can establish a contradiction; failure to recognize an encoding is
not evidence of a contradiction. Only the historical decoder establishes which
key the original selected. No fingerprint search substitutes another PEM block.
"""
from __future__ import annotations

import base64
import binascii
from pathlib import Path
import re
import tempfile

import contract
from admission import Authorization, assert_authorization
from contract import (AUTH_FIELDS, PROFILE, Selection, VerificationUnavailable, b64, decode,
                      exact, need, time_microseconds, unb64)
from status_migration import ES, SPKI, spki_fingerprint, verify_jws


def _pem(der):
    body = b64(der)
    return ("-----BEGIN PUBLIC KEY-----\n" +
            "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) +
            "\n-----END PUBLIC KEY-----\n").encode("ascii")


def _binary_spki(raw):
    prefix, size = SPKI[ES]
    if raw.startswith(prefix) and len(raw) >= size and not raw[size:].strip(b" \t\r\n"):
        return raw[:size]
    return None


def known_key(raw):
    """Return a fingerprint only within a closed, unambiguous diagnostic domain.

    None means unrecognized, not invalid. In particular, this is not an ASN.1
    decoder or an enumeration of everything that an OpenSSL version can read.
    Multiple blocks, non-minimal lengths, and unfamiliar armor go to that decoder.
    """
    der = _binary_spki(raw)
    if der is None:
        # Full-match the entire input, with at most one public-key block and
        # printable annotation lines. Never search for a key by its fingerprint.
        if raw.count(b"-----BEGIN") != 1 or raw.count(b"-----END") != 1:
            return None
        match = re.fullmatch(
            rb"(?:[ -~]*\r?\n)*-----BEGIN PUBLIC KEY-----\r?\n"
            rb"((?:[A-Za-z0-9+/=]+\r?\n)+)-----END PUBLIC KEY-----(?:\r?\n[ -~]*)*\r?\n?", raw)
        if match is None:
            return None
        try:
            der = base64.b64decode(match[1].replace(b"\r", b"").replace(b"\n", b""), validate=True)
        except binascii.Error:
            return None
        prefix, size = SPKI[ES]
        if len(der) != size or not der.startswith(prefix):
            return None
    return "sha256:" + spki_fingerprint(der, ES)


def decoded_fingerprint(key):
    """Decode the selected input once. Empty output says nothing about the type of key."""
    try:
        with tempfile.TemporaryDirectory(prefix="vate-public-key-") as tmp:
            path = Path(tmp) / "public.pem"
            path.write_bytes(key)
            der = contract.openssl("pkey", "-pubin", "-in", path, "-outform", "DER").stdout
    except OSError as exc:
        raise VerificationUnavailable("io_failed") from exc
    if not der.strip():
        raise VerificationUnavailable("process_failed")
    return "sha256:" + spki_fingerprint(der, ES)


def decode_key(raw_key):
    """Return the historically selected fingerprint and bytes for verification."""
    known = known_key(raw_key)
    der = _binary_spki(raw_key)
    key = _pem(der) if der is not None else raw_key
    try:
        return decoded_fingerprint(key), key
    except ValueError as exc:
        if exc.args != ("OpenSSL operation failed",):
            raise
        reason = "process_failed" if known else "legacy_key_encoding_unresolved"
        raise VerificationUnavailable(reason) from exc


class SelectionInputs:
    """Common structural/integrity checks, without claiming authenticated keys.

    Mirrors the frozen legacy Selection's non-cryptographic contract. The live
    legacy contract is retained byte-for-byte for saved-record exchange. Both
    successful historical reads and failed-decoder reads use these same checks.
    """
    def __init__(self, raw):
        self.raw, self.data = raw, decode(raw)
        c = self.data
        exact(c, {"profile", "receiver", "provider", "runtime", "authority", "epoch", "max_age",
                  "runtime_public_pem", "authority_public_pem", "runtime_spki_sha256",
                  "authority_spki_sha256", "policy", "resource", "permit_uri", "authorization"})
        need(c["profile"] == PROFILE and type(c["max_age"]) is int and c["max_age"] == 60,
             "unsupported selection")
        for name in ("receiver", "provider", "runtime", "authority", "epoch", "resource", "permit_uri"):
            need(type(c[name]) is str and 0 < len(c[name]) < 256, "invalid selection identity")
        self.keys = {}
        for role in ("runtime", "authority"):
            raw_key, pin = unb64(c[role + "_public_pem"]), c[role + "_spki_sha256"]
            need(isinstance(pin, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", pin), "invalid SPKI pin")
            fingerprint = known_key(raw_key)
            need(fingerprint is None or fingerprint == pin, "SPKI mismatch")
            self.keys[role] = raw_key
        exact(c["authorization"], AUTH_FIELDS)
        self.auth = Authorization(**{k: unb64(v) for k, v in c["authorization"].items()})
        record = decode(self.auth.record)
        need(isinstance(record, dict) and "evaluated_at" in record, "invalid authorization record")
        contract.time_value(record["evaluated_at"])
        assert_authorization(self.auth, c["policy"], c["resource"], c["permit_uri"])
        receipt = decode(self.auth.receipt)
        need(self.auth.effective is not None and receipt["decision"]["outcome"] == "allow",
             "this local profile requires an original allow")
        self.operation = decode(self.auth.effective)
        contract.validate_operation(self.operation, c["resource"])
        need(decode(self.auth.request)["runtime"] == c["runtime"], "admission runtime mismatch")
        permit = decode(self.auth.permit)
        self.not_before_us = max(time_microseconds(item["issued_at"]) for item in (permit, receipt))
        self.expires_us = min(time_microseconds(item["expires_at"]) for item in (permit, receipt))
        need(self.not_before_us < self.expires_us, "empty admission validity window")

    # The frozen methods below depend only on the checked selection fields.
    binding = Selection.binding
    fresh = Selection.fresh
    admission_current = Selection.admission_current
    proof_at = Selection.proof_at

    def status_at(self, notice, now):
        """Check the frozen scope/time rules; this does not authenticate a notice."""
        return Selection.status_at(self, notice, now)

    def resolve_roles(self, *, archived=True):
        """Keep outages keyed by role. A proven pin mismatch invalidates the selection."""
        pending, keys = {}, {}
        for role, raw_key in self.keys.items():
            # The exact fixed binary SPKI is the one portable historical exception:
            # its PEM copy preserves the same key; the original remains in self.raw.
            try:
                if archived:
                    actual, key = decode_key(raw_key)
                else:
                    # A new store cannot use the archived binary-key exception.
                    actual, key = decoded_fingerprint(raw_key), raw_key
                need(actual == self.data[role + "_spki_sha256"], "SPKI mismatch")
            except VerificationUnavailable as exc:
                pending[role] = exc
                continue
            keys[role] = key
        return keys, pending

    def resolve_keys(self, *, archived=True):
        """Full receiver replay requires both keys, in the original failure order."""
        keys, pending = self.resolve_roles(archived=archived)
        return keys, list(pending.values())

    def verify_keys(self, *, archived=True):
        """Check both original key selections before returning a usable Selection."""
        keys, pending = self.resolve_keys(archived=archived)
        if pending:
            # A concrete tool failure on the other role remains actionable even
            # when one original also lies outside the diagnostic's domain.
            raise next((exc for exc in pending if exc.code != "legacy_key_encoding_unresolved"), pending[0])
        return _VerifiedSelection(self, keys)


class _VerifiedSelection(Selection):
    """Share the original binding rules while checking the tool verdict on both paths."""

    def __init__(self, inputs, keys):
        self.raw = inputs.raw
        self.data = {**inputs.data, **{role + "_public_pem": b64(key) for role, key in keys.items()}}
        self.auth, self.operation = inputs.auth, inputs.operation
        self.not_before_us, self.expires_us = inputs.not_before_us, inputs.expires_us

    def authenticate_status(self, raw):
        return verify_jws(raw, unb64(self.data["authority_public_pem"]), contract.STATUS_TYP)

    def authenticate_proof(self, raw):
        return verify_jws(raw, unb64(self.data["runtime_public_pem"]), contract.PROOF_TYP)


def live_selection(raw):
    return SelectionInputs(raw).verify_keys(archived=False)


def read_selection(raw):
    return SelectionInputs(raw).verify_keys()

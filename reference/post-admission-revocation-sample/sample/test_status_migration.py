"""Behavior tests for ``local-runtime-status-migration-demo-v1``.

Set ``VATE_SAMPLE_ML_DSA_65=required`` to make a missing ML-DSA-65 capability an
error instead of a skip, or ``absent`` to assert that the selected OpenSSL has no
ML-DSA-65 and exercise that environment with the real tool.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import base64
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import contract
import migration_provider
from contract import (PROFILE, STATUS_TYP, VerificationUnavailable, b64, decode, encode, safe_read, sha, unb64,
                      unurl64, url64)
from fixture import BASE, Case, Keys
from legacy_selection import decoded_fingerprint
from migration_fixture import IssuanceUnavailable, MigrationCase, PqKeys, general, ml_dsa_test_capability
from migration_provider import ContinuationUnsupported, MigrationProvider, initialize, open_provider
from profiles import MIGRATION_PROFILE, ProfileMismatch
from provider import EvidenceCapacity, Provider
from read_evidence import check_inputs as check_legacy, verify as verify_legacy
from read_migration_evidence import ReaderUnsupported, check_inputs, verify
from test_revocation import check_named_curve_generation
import status_migration as sm
from status_migration import (ES, PQ, REGISTRATION_TYP, StatusPolicy, assess, key_id, key_label, legacy_compact,
                              parse_jws, parse_notice, public_key)

SAMPLE = Path(__file__).resolve().parent
ROOT = SAMPLE.parent
FIXTURES = ROOT / "fixtures"
BOTH = (ES, PQ)
CAPABILITY = ml_dsa_test_capability()
needs_pq = unittest.skipUnless(CAPABILITY == "supported", "the selected OpenSSL does not provide ML-DSA-65")


class FixedPq:
    """One fixed public ML-DSA-65 key and placeholder signatures, for code paths that never
    need a valid ML-DSA-65 signature. It holds no private key."""
    def __init__(self):
        pem = sm.known_answer()["pem"]
        self.items = {role: {"public_pem": pem, "key": public_key(pem, PQ)}
                      for role in ("successor", "registrar", "other")}

    def jws(self, payload_raw, role, typ, *, kid=None):
        header = {"alg": PQ, "typ": typ, "kid": kid or key_label(self.items[role]["key"])}
        return (url64(encode(header)) + "." + url64(payload_raw) + "." +
                url64(bytes(sm.PQ_SIGNATURE_BYTES))).encode("ascii")


def tool_without_ml_dsa(directory: Path) -> Path:
    """A stand-in for an OpenSSL build without ML-DSA: ES256 commands reach the real tool."""
    stub = directory / "openssl"
    stub.write_text("#!/bin/sh\n"
                    'case "$1" in\n'
                    '  pkeyutl) echo "pkeyutl: Error loading key" >&2; exit 1 ;;\n'
                    '  genpkey) case " $* " in *ML-DSA*) echo "genpkey: Error setting ML-DSA parameters" >&2; '
                    "exit 1 ;; esac ;;\n"
                    "esac\n"
                    'exec "' + shutil.which("openssl") + '" "$@"\n')
    stub.chmod(0o700)
    return stub


class Cases(unittest.TestCase):
    pq = None

    @classmethod
    def setUpClass(cls):
        cls.key_temp = tempfile.TemporaryDirectory(prefix="vate-test-keys-")
        cls.addClassCleanup(cls.key_temp.cleanup)
        cls.keys = Keys(Path(cls.key_temp.name))
        cls.pq = cls.make_pq(Path(cls.key_temp.name))

    @classmethod
    def make_pq(cls, directory):
        return FixedPq()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="vate-migration-check-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.counter = 0

    def case(self, **kwargs):
        self.counter += 1
        return MigrationCase(self.root / ("case-" + str(self.counter)), self.keys, self.pq, **kwargs)

    def legacy(self):
        self.counter += 1
        return Case(self.root / ("legacy-" + str(self.counter)), self.keys)

    def go(self, c, at, raw=None, offered=None, **proof):
        c.clock.value = BASE + at
        if raw is not None:
            c.deliver(raw, offered)
        return c.submit(**proof)

    def events(self, c, kind):
        return [e for e in c.provider._snapshot()["events"] if e["kind"] == kind]

    def decision(self, c):
        return self.events(c, "decision")[-1]["body"]

    def checks(self, c):
        return {row["alg"]: (row["result"], row["authority"])
                for row in self.decision(c)["status_assessment"]["signatures"]}

    def files(self, c, count):
        observed = {p.name: p.read_bytes() for p in (c.path / "sandbox").iterdir()}
        wanted = {f["name"]: f["text"].encode() for f in c.provider.selection.operation["target"]["files"]}
        self.assertEqual(len(observed), count)
        if count == 2:
            self.assertEqual(observed, wanted)
        self.assertEqual(len(c.provider.query()["files"]), count)

    def state(self, c):
        with c.provider.connect() as db:
            return tuple(db.execute("SELECT sequence, revoked, conflict FROM state").fetchone())

    def read(self, c):
        self.counter += 1
        destination = c.path / ("evidence-" + str(self.counter) + ".json")
        c.provider.export(destination)
        raw = safe_read(destination)
        return raw, verify(raw, c.selection_raw, c.policy_raw, c.provider.anchor_raw)

    def held(self, c, result, reason, files=0):
        self.assertEqual((result["status"], result.get("reason"), result.get("next")),
                         ("denied_before_acceptance", reason, "new_attempt"))
        self.files(c, files)


class Reading(Cases):
    """Formats, key identity, and policy shape. No ML-DSA-65 capability is needed."""

    def test_missing_output_is_not_a_verdict_or_a_key(self):
        installed = contract.openssl

        for family, case, reader in (("legacy-v1", "lost-response", verify_legacy),
                                     ("status-migration-v1", "overlap-both-signatures", verify)):
            if reader is verify and CAPABILITY != "supported":
                continue
            path = FIXTURES / family / case
            names = ["evidence.json", "selection.json", "anchor.json"]
            if reader is verify:
                names.insert(2, "status-policy.json")
            args = [(path / name).read_bytes() for name in names]
            baseline = reader(*args)
            self.assertTrue(baseline["verified"])
            for tool, output, error in (("dgst", b"", b""), ("dgst", b"incomplete", b""),
                                        ("dgst", b"Verified OK\n", b"warning\n"), ("pkey", b"", b"")):
                def stopped(*cmd, **kwargs):
                    if cmd[0] == tool:
                        return subprocess.CompletedProcess(cmd, 0, stdout=output, stderr=error)
                    return installed(*cmd, **kwargs)

                with self.subTest(case=case, tool=tool, output=output), patch("contract.openssl", stopped):
                    with self.assertRaises(VerificationUnavailable) as caught:
                        reader(*args)
                    self.assertEqual(caught.exception.code, "process_failed")
            self.assertEqual(reader(*args), baseline)

    def test_unbound_originals_do_not_require_a_signature_verdict(self):
        c = self.legacy()
        c.set_status(epoch="another-epoch")
        self.held(c, c.submit(input_sha256="another-operation"), "proof_invalid")
        destination = c.path / "export.json"
        c.provider.export(destination)
        args = destination.read_bytes(), c.selection_raw, c.provider.anchor_raw
        installed = contract.openssl

        def no_signature(*cmd, **kwargs):
            if cmd[0] == "dgst":
                raise AssertionError("an unrelated claim cannot be used even if correctly signed")
            return installed(*cmd, **kwargs)

        with patch("contract.openssl", no_signature):
            self.assertTrue(verify_legacy(*args)["verified"])

    def test_saved_histories_check_all_originals_before_any_key_or_signature_command(self):
        with patch("contract.subprocess.run", side_effect=AssertionError("preflight invoked a tool")):
            for family, check in (("legacy-v1", check_legacy), ("status-migration-v1", check_inputs)):
                for path in sorted((FIXTURES / family).glob("*/evidence.json")):
                    with self.subTest(case=path.parent.name):
                        names = ["selection.json", "anchor.json"]
                        if family == "status-migration-v1":
                            names.insert(1, "status-policy.json")
                        args = [(path.parent / name).read_bytes() for name in names]
                        bundle, _ = check(path.read_bytes(), *args)
                        bodies = [e["body"] for e in bundle["events"] if e["kind"] == "decision"]
                        for body in bodies:
                            with patch.dict(body, proof_sha256="0" * 64), self.assertRaises(ValueError):
                                check(encode(bundle), *args)
                            with patch.dict(body, reason="unrecognized"), self.assertRaises(ValueError):
                                check(encode(bundle), *args)

    def test_es256_success_requires_two_in_range_scalars_even_offline(self):
        for family, case, reader in (("legacy-v1", "partial-effect", verify_legacy),
                                     ("status-migration-v1", "cutover-held-then-revoked", verify)):
            path = FIXTURES / family / case
            names = ["selection.json", "anchor.json"]
            if reader is verify:
                names.insert(1, "status-policy.json")
            args = [(path / name).read_bytes() for name in names]
            original = (path / "evidence.json").read_bytes()
            for field in ("proof", "pull"):
                for index, value in ((0, 0), (1, 0), (0, sm.P256_ORDER), (1, sm.P256_ORDER), (1, 1)):
                    bundle = decode(original)
                    decision = next(e["body"] for e in bundle["events"] if e["kind"] == "decision")
                    message, signature = unb64(decision[field]).rsplit(b".", 1)
                    raw = bytearray(unurl64(signature.decode()))
                    self.assertEqual(len(raw), 64)
                    raw[index * 32:index * 32 + 32] = value.to_bytes(32, "big")
                    changed = message + b"." + url64(bytes(raw)).encode()
                    decision[field], decision[field + "_sha256"] = b64(changed), sha(changed)
                    if bundle["acceptance"] is not None:
                        bundle["acceptance"]["body"] = decision
                        if field == "pull":
                            status = next(e["body"] for e in bundle["events"] if e["kind"] == "status")
                            status.update(raw=b64(changed), raw_sha256=sha(changed))
                    # Keep every digest and binding consistent. A value in range
                    # still requires verification, even when the signature is bad.
                    error = VerificationUnavailable if value == 1 else ValueError
                    with self.subTest(case=case, field=field, index=index, value=value), patch("contract.OPENSSL", None):
                        with self.assertRaises(error):
                            reader(encode(bundle), *args)
                        if reader is verify and field == "proof" and value == 0:
                            decision["reason"] = "proof_invalid"
                            with self.assertRaises(VerificationUnavailable):
                                reader(encode(bundle), *args)

    def test_wrong_attempt_can_explain_proof_refusal_but_not_revocation(self):
        path = FIXTURES / "status-migration-v1/cutover-held-then-revoked"
        args = [(path / name).read_bytes() for name in ("selection.json", "status-policy.json", "anchor.json")]
        bundle = decode((path / "evidence.json").read_bytes())
        earlier, last = [e["body"] for e in bundle["events"] if e["kind"] == "decision"]
        self.assertEqual(last["reason"], "revoked")
        with patch("contract.subprocess.run", side_effect=AssertionError("unexpected verifier")):
            with patch.dict(last, output_before_acceptance=[]), self.assertRaisesRegex(ValueError, "unreached"):
                verify(encode(bundle), *args)
            last.update({k: earlier[k] for k in ("proof", "proof_sha256")})
            with self.assertRaisesRegex(ValueError, "decision reason"):
                verify(encode(bundle), *args)
            last["reason"] = "proof_invalid"
            check_inputs(encode(bundle), *args)
        with patch("contract.OPENSSL", None), self.assertRaises(VerificationUnavailable):
            verify(encode(bundle), *args)
        if CAPABILITY == "supported":
            self.assertEqual(verify(encode(bundle), *args)["decision_reasons"][-1], "proof_invalid")

    def test_repeated_status_signature_must_agree_before_verification(self):
        path = FIXTURES / "status-migration-v1/successor-registration-revocation"
        args = [(path / name).read_bytes() for name in ("selection.json", "status-policy.json", "anchor.json")]
        bundle = decode((path / "evidence.json").read_bytes())
        # The same signature can lack authority before registration and count afterwards.
        first, second = [e["body"] for e in bundle["events"]
                         if e["body"].get("reason") == "status_key_not_authorized"]
        original = unb64(first["pull"])
        self.assertEqual(unb64(second["pull"]), original)
        with patch("contract.subprocess.run", side_effect=AssertionError("unexpected verifier")):
            check_inputs(encode(bundle), *args)
            for decision in (first, second):
                assessment = decision["status_assessment"]
                row, = assessment["signatures"]
                with patch.dict(row, result="invalid", key=None, authority=None), \
                        patch.dict(assessment, hold_reason="status_signature_invalid"), \
                        patch.dict(decision, reason="status_signature_invalid"):
                    for raw in (original, general(original)):
                        with patch.dict(decision, pull=b64(raw), pull_sha256=sha(raw)), \
                                patch.dict(assessment, serialization=parse_notice(raw).serialization), \
                                self.assertRaisesRegex(ValueError, "inconsistent status signature"):
                            verify(encode(bundle), *args)
                    # Identical signing input, different signature. A verifier is needed.
                    signed, sig = original.rsplit(b".", 1)
                    other = signed + b"." + url64(bytes(len(unurl64(sig.decode())))).encode()
                    with patch.dict(decision, pull=b64(other), pull_sha256=sha(other)):
                        check_inputs(encode(bundle), *args)

    def test_repeated_es256_signature_is_checked_even_after_cutover(self):
        path = FIXTURES / "status-migration-v1/cutover-held-then-revoked"
        args = [(path / name).read_bytes() for name in ("selection.json", "status-policy.json", "anchor.json")]
        bundle = decode((path / "evidence.json").read_bytes())
        first, last = [e["body"] for e in bundle["events"] if e["kind"] == "decision"]
        status = next(e["body"] for e in bundle["events"] if e["kind"] == "status")
        # The second notice carries the first ES256 entry alongside the required PQ signature.
        both = general(unb64(first["pull"]), unb64(last["pull"]))
        es, = first["status_assessment"]["signatures"]
        last.update(pull=b64(both), pull_sha256=sha(both))
        status.update(raw=b64(both), raw_sha256=sha(both))
        for assessment in (last["status_assessment"], status["assessment"]):
            assessment["serialization"] = "general"
            assessment["signatures"].insert(0, copy.deepcopy(es))
        check_inputs(encode(bundle), *args)
        if CAPABILITY == "supported":
            self.assertTrue(verify(encode(bundle), *args)["verified"])
        es.update(result="invalid", key=None, authority=None, grant=None)
        with patch("contract.OPENSSL", None), self.assertRaisesRegex(ValueError, "inconsistent status signature"):
            verify(encode(bundle), *args)

    def test_registration_authority_and_attempt_order_are_recomputed_without_tools(self):
        path = FIXTURES / "status-migration-v1/successor-registration-revocation"
        args = [(path / name).read_bytes() for name in ("selection.json", "status-policy.json", "anchor.json")]
        bundle = decode((path / "evidence.json").read_bytes())
        refused, registered = [e["body"] for e in bundle["events"] if e["kind"] == "key_registration"]
        status = next(e["body"] for e in bundle["events"] if e["kind"] == "status")
        decision = bundle["events"][-1]["body"]
        with patch("contract.subprocess.run", side_effect=AssertionError("unexpected verifier")):
            check_inputs(encode(bundle), *args)
            for record, change in ((refused, "registration_not_current"), (registered, "already_registered")):
                with patch.dict(record, outcome=change), self.assertRaisesRegex(ValueError, "registration outcome"):
                    verify(encode(bundle), *args)
            for name, value in (("tried", []), ("tried", ["another"]), ("authority", "key_not_authorized")):
                with self.subTest(field=name), patch.dict(status["assessment"]["signatures"][0], {name: value}), \
                        patch.dict(decision["status_assessment"]["signatures"][0], {name: value}), \
                        self.assertRaises(ValueError):
                    verify(encode(bundle), *args)
            with patch.dict(status["assessment"], rule="any"), patch.dict(decision["status_assessment"], rule="any"), \
                    self.assertRaises(ValueError):
                verify(encode(bundle), *args)

    def test_unresolved_runtime_key_does_not_hide_a_bad_authority_signature(self):
        path = FIXTURES / "status-migration-v1/overlap-both-signatures"
        args = [(path / name).read_bytes() for name in ("selection.json", "status-policy.json", "anchor.json")]
        runtime = unb64(decode(args[0])["runtime_public_pem"])
        original = decoded_fingerprint

        def convert(key):
            if key == runtime:
                raise VerificationUnavailable("timeout")
            return original(key)

        raw = (path / "evidence.json").read_bytes()
        with patch("legacy_selection.decoded_fingerprint", side_effect=convert):
            with self.assertRaises(VerificationUnavailable):
                verify(raw, *args)
            with patch("status_migration.verify_jws", side_effect=ValueError("signature_invalid")) as arithmetic:
                with self.assertRaisesRegex(ValueError, "signature check differs"):
                    verify(raw, *args)
                arithmetic.assert_called_once()

    def test_reader_distinguishes_challenge_issuance_and_consumption_after_clock_rollback(self):
        c = self.case()
        attempt, proof = c.challenge_and_proof()
        c.clock.value = BASE - 1
        with self.assertRaisesRegex(ValueError, "clock_uncertain"):
            c.provider.challenge()
        c.clock.value = BASE + 1
        result = c.provider.submit(attempt["attempt_id"], proof)
        self.assertEqual((result["status"], result["reason"], result["next"]),
                         ("denied_before_acceptance", "clock_uncertain", "stop"))
        self.files(c, 0)
        raw, checked = self.read(c)
        self.assertEqual((checked["outcome"], checked["decision_reasons"]), ("not_accepted", ["clock_uncertain"]))
        history = decode(raw)
        events = history["events"]
        events.append({"id": len(events) + 1, "kind": "challenge",
                       "body": {"attempt_id": "unissued", "nonce": "unused", "created": c.clock()}})
        with self.assertRaisesRegex(ValueError, "challenge issued after clock rollback"):
            verify(encode(history), c.selection_raw, c.policy_raw, c.provider.anchor_raw)

    def test_proof_outage_format_matches_the_runtime_verifiers_input_checks(self):
        c = self.legacy()
        _, proof = c.challenge_and_proof()
        signing_input = proof.rsplit(b".", 1)[0]
        # The pinned verifier parses the input before it tries to launch OpenSSL.
        with patch.object(contract, "OPENSSL", None):
            sm.check_proof_outage_input(proof)
            with self.assertRaises(VerificationUnavailable):
                c.provider.selection.authenticate_proof(proof)
            for name, raw in (("status notice", (c.path / "authority-status.jws").read_bytes()),
                              ("JSON serialization", general(proof)),
                              ("short signature", signing_input + b".AA"), ("empty attachment", b"")):
                with self.subTest(name=name):
                    with self.assertRaises(ValueError):
                        c.provider.selection.authenticate_proof(raw)
                    with self.assertRaisesRegex(ValueError, "proof verifier outage inconsistent with original format"):
                        sm.check_proof_outage_input(raw)

    def test_proof_outage_requires_a_verifiable_format_in_both_profiles(self):
        for profile in ("original", "migration"):
            with self.subTest(profile=profile):
                if profile == "original":
                    c = self.legacy()
                    reader, inputs = verify_legacy, (c.selection_raw, c.provider.anchor_raw)
                else:
                    c = self.case()
                    reader, inputs = verify, (c.selection_raw, c.policy_raw, c.provider.anchor_raw)
                for attach_proof in (False, True):
                    attempt, proof = c.challenge_and_proof(role="untrusted")
                    with patch.object(contract, "OPENSSL", None):
                        result = c.provider.submit(attempt["attempt_id"], proof if attach_proof else b"")
                    self.assertEqual(result["status"], "unknown")
                destination = c.path / "outages.json"
                c.provider.export(destination)
                raw = safe_read(destination)
                checked = reader(raw, *inputs)
                self.assertEqual((checked["outcome"], checked["verification_unavailable"]), ("not_accepted", 2))
                history = decode(raw)
                records = [e["body"] for e in history["events"] if e["kind"] == "verification_unavailable"]
                self.assertNotIn("proof", records[0]["unavailable_checks"])
                self.assertEqual(records[1]["unavailable_checks"]["proof"], "executable_missing")
                if profile == "migration":
                    self.assertEqual([(o["provider_error"], o["reader"]) for o in checked["reader_proof_observations"]],
                                     [(None, "invalid"), ("executable_missing", "invalid")])
                records[0]["unavailable_checks"]["proof"] = "executable_missing"
                with self.assertRaisesRegex(ValueError, "proof verifier outage inconsistent with original format"):
                    reader(encode(history), *inputs)

    def originals(self):
        c = self.legacy()
        es = c.signed_status()
        segment = es.split(b".")[1]
        pq = self.pq.jws(unurl64(segment.decode()), "successor", STATUS_TYP)
        return c, es, pq

    def test_general_jws_shares_one_payload_and_returns_the_issued_compact(self):
        _, es, pq = self.originals()
        dual = general(es, pq)
        padded = b" \t\r\n" + dual + b"\n"
        notice = parse_notice(padded)
        self.assertEqual(notice.raw, padded)
        self.assertEqual(legacy_compact(padded), es)
        self.assertEqual((notice.serialization, [e.alg for e in notice.entries]), ("general", [ES, PQ]))
        self.assertEqual(notice.body, parse_notice(es).body)
        # The legacy receiver gets the issuer's original three segments, byte for byte.
        self.assertEqual(legacy_compact(dual), es)
        self.assertEqual(legacy_compact(general(pq, es)), es)
        self.assertEqual(notice.signing_input(notice.entries[0]), es.rsplit(b".", 1)[0])
        self.assertEqual(notice.signing_input(notice.entries[1]), pq.rsplit(b".", 1)[0])
        with self.assertRaises(ValueError):
            legacy_compact(pq)

    def test_ambiguous_unprotected_or_repeated_inputs_are_refused(self):
        _, es, pq = self.originals()
        eh, payload, esig = es.decode().split(".")
        ph, _, psig = pq.decode().split(".")
        one, two = {"protected": eh, "signature": esig}, {"protected": ph, "signature": psig}
        wrong_typ = url64(encode({"alg": PQ, "typ": REGISTRATION_TYP, "kid": "k"}))
        bad = [
            encode({"payload": payload, "signatures": [{**one, "header": {"kid": "unprotected"}}]}),
            encode({"payload": payload, "signatures": [one, one]}),
            encode({"payload": payload, "signatures": [one, two, two]}),
            encode({"payload": payload, "signatures": []}),
            encode({"payload": payload, "signatures": [one], "extra": True}),
            encode({"payload": payload, "signatures": [{"protected": wrong_typ, "signature": psig}]}),
            encode({"payload": payload + "=", "signatures": [one]}),
            encode({"payload": payload, "signatures": [one]}).replace(
                b'"payload":', ('"payload":"' + payload + '","payload":').encode(), 1),
            b" " + es, b"\x0b" + general(es, pq),
            es + b".extra", es + b"\n", es.replace(b".", b"..", 1), b"", b"{", es + b"A" * 65536,
        ]
        for raw in bad:
            with self.subTest(raw=raw[:40]), self.assertRaises(ValueError):
                parse_notice(raw)
        self.assertEqual(len(parse_notice(encode({"payload": payload, "signatures": [two, one]})).entries), 2)
        with self.assertRaises(ValueError):
            parse_jws(general(es, pq), STATUS_TYP, general=False)

    def test_existing_history_near_the_limit_remains_queryable_and_is_never_truncated(self):
        c = self.case()
        self.assertEqual(self.go(c, 5)["status"], "effect_observed")
        raw, _ = self.read(c)
        # Reopen a history created under a larger budget. The cutoff affects new
        # writes immediately, while an existing complete export fits up to the last byte.
        for limit in (len(raw), len(raw) - 1):
            with self.subTest(limit=limit), patch.object(migration_provider, "MAX", limit):
                c.restart()
                query = c.provider.query()
                self.assertEqual((query["status"], query["history_closed"]),
                                 ("effect_observed", "evidence_capacity_reached"))
                self.assertEqual(c.submit()["reason"], "evidence_capacity_reached")
                if limit == len(raw):
                    self.assertEqual(self.read(c)[0], raw)
                else:
                    dest = c.path / "oversize.json"
                    with self.assertRaises(EvidenceCapacity):
                        c.provider.export(dest)
                    self.assertFalse(dest.exists())
        self.assertEqual(self.read(c)[0], raw)

    def test_es256_issuance_selects_named_parameters_for_every_role(self):
        with check_named_curve_generation(self, expected=3):
            keys = Keys(self.root)
        self.assertEqual(set(keys.items), {"runtime", "authority", "untrusted"})
        fingerprints = set()
        for role, key in keys.items.items():
            with self.subTest(role=role):
                digest = public_key(key["public_key"].read_bytes(), ES)["value"]
                self.assertEqual(key["spki_sha256"], "sha256:" + digest)
                self.assertNotIn(digest, fingerprints, "roles must have distinct keys")
                fingerprints.add(digest)

    def test_new_es256_keys_require_named_parameters_even_for_the_same_point(self):
        key = self.keys.items["runtime"]
        named = key["public_key"].read_bytes()
        self.assertEqual("sha256:" + public_key(named, ES)["value"], key["spki_sha256"])
        # Change only the parameter encoding of this disposable public key.
        explicit = contract.openssl("ec", "-pubin", "-in", key["public_key"], "-pubout",
                                    "-param_enc", "explicit").stdout
        # Both generated SPKIs end in the uncompressed P-256 point (04 || X || Y).
        named_der, explicit_der = (base64.b64decode(b"".join(pem.splitlines()[1:-1]), validate=True)
                                   for pem in (named, explicit))
        self.assertNotEqual(named_der, explicit_der)
        self.assertEqual(named_der[-65:], explicit_der[-65:])
        with self.assertRaisesRegex(ValueError, "not the selected SPKI type"):
            public_key(explicit, ES)

    def test_key_identity_is_algorithm_plus_spki_digest_in_one_representation(self):
        pem = self.pq.items["successor"]["public_pem"]
        der = base64.b64decode(b"".join(pem.split(b"\n")[1:-2]))
        self.assertEqual(public_key(pem, PQ), {"alg": PQ, "format": "spki-sha256", "value": sha(der)})
        es_pem = self.keys.items["authority"]["public_key"].read_bytes()
        self.assertEqual("sha256:" + public_key(es_pem, ES)["value"], self.keys.items["authority"]["spki_sha256"])
        for raw, alg in ((es_pem, PQ), (pem, ES), (pem.replace(b"\n", b"\r\n"), PQ), (pem + pem, PQ),
                         (pem.rstrip(b"\n"), PQ), (b"\n" + pem, PQ), (pem[:200] + b"\n" + pem[200:], PQ),
                         (pem, "EdDSA"), (b"", PQ)):
            with self.subTest(alg=alg, size=len(raw)), self.assertRaises(ValueError):
                public_key(raw, alg)
        good = public_key(pem, PQ)
        self.assertEqual(key_id(good, PQ), good)
        for changed in ({**good, "format": "jwk-thumbprint-sha256"}, {**good, "value": good["value"].upper()},
                        {**good, "alg": ES}, {**good, "use": "sig"}, "sha256:" + good["value"]):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                key_id(changed, PQ)

    def test_policy_is_bound_to_one_selection_and_one_role_per_key(self):
        c = self.case()
        registrar = self.case(successor="registrar")
        for good in (c, registrar):
            StatusPolicy(good.policy_raw, good.provider.selection)
        other_selection = contract.Selection(encode(dict(self.legacy().selection, epoch="epoch-other")))
        with self.assertRaisesRegex(ValueError, "another receiver selection"):
            StatusPolicy(c.policy_raw, other_selection)
        one_key = copy.copy(self.keys)
        one_key.items = {**self.keys.items, "authority": self.keys.items["runtime"]}
        with self.assertRaisesRegex(ValueError, "two roles"):
            MigrationCase(self.root / "one-key-two-roles", one_key, self.pq)

        def refused(base, mutate):
            policy = copy.deepcopy(base.policy)
            mutate(policy)
            with self.assertRaises(ValueError):
                StatusPolicy(encode(policy), base.provider.selection)

        refused(c, lambda p: p.update(profile=PROFILE))
        refused(c, lambda p: p.update(purpose="runtime-possession-proof"))
        refused(c, lambda p: p.update(extra=1))
        refused(c, lambda p: p["schedule"].update(overlap_from=p["schedule"]["pq_required_from"]))
        refused(c, lambda p: p["schedule"].update(overlap_rule="majority"))
        refused(c, lambda p: p["predecessor"].update(expires_at=p["predecessor"]["not_before"]))
        refused(c, lambda p: p["predecessor"]["key"].update(value="0" * 64))
        refused(c, lambda p: p["predecessor"]["key"].update(format="jwk-thumbprint-sha256"))
        refused(c, lambda p: p["successor"].update(mode="discover"))
        refused(c, lambda p: p["successor"]["key"].update(value="0" * 64))
        refused(c, lambda p: p["successor"].update(
            public_pem=b64(self.keys.items["authority"]["public_key"].read_bytes())))
        refused(c, lambda p: p["successor"].update(not_before=1.5))
        refused(registrar, lambda p: p["successor"]["registrar"].update(purpose="runtime-status"))
        refused(registrar, lambda p: p["successor"].update(key=p["successor"]["registrar"]["key"]))

    def test_known_answer_vector_matches_the_selected_tool_report(self):
        vector = sm.known_answer()
        self.assertEqual(len(vector["signature"]), sm.PQ_SIGNATURE_BYTES)
        self.assertNotEqual(vector["message"], vector["altered_message"])
        self.assertNotIn(b"PRIVATE", safe_read(ROOT / sm.KNOWN_ANSWER))
        self.assertIn(CAPABILITY, ("supported", "unsupported"))
        if CAPABILITY == "supported":
            self.assertEqual(sm.pq_verify(vector["message"], vector["signature"], vector["pem"]), "valid")
            self.assertEqual(sm.pq_verify(vector["altered_message"], vector["signature"], vector["pem"]), "invalid")
            self.assertEqual(sm.pq_verify(vector["message"], vector["signature"][:-1], vector["pem"]), "invalid")
            pem = self.pq.items["successor"]["public_pem"]
            with tempfile.TemporaryDirectory() as td:
                (Path(td) / "k.pem").write_bytes(pem)
                der = contract.openssl("pkey", "-pubin", "-in", Path(td) / "k.pem", "-outform", "DER").stdout
            self.assertEqual(public_key(pem, PQ)["value"], sha(der))

    @needs_pq
    def test_nist_acvp_external_pure_empty_context_verification(self):
        vector = decode(safe_read(FIXTURES / "ml-dsa-65/nist-acvp-sigver-tc40.json"))
        self.assertEqual((vector["algorithm"], vector["interface"], vector["preHash"], vector["context"]),
                         (PQ, "external", "pure", ""))
        self.assertIs(vector["testPassed"], False)
        result = sm.pq_verify(unb64(vector["message"]), unb64(vector["signature"]),
                              vector["public_key_pem"].encode("ascii"))
        self.assertEqual(result, "invalid")

    def test_tool_that_runs_but_gives_no_answer_is_unsupported_and_one_that_cannot_run_is_unavailable(self):
        vector = sm.known_answer()
        with patch.object(contract, "OPENSSL", str(tool_without_ml_dsa(self.root))):
            self.assertEqual(sm.pq_capability(), "unsupported")
            self.assertEqual(sm.pq_verify(vector["message"], vector["signature"], vector["pem"]), "unsupported")
        for name, cmd in (("signalled", 'kill -TERM "$$"'), ("unexplained", "exit 1")):
            path = self.root / name
            path.write_text("#!/bin/sh\n" + cmd + "\n")
            path.chmod(0o700)
            with self.subTest(name=name), patch.object(contract, "OPENSSL", str(path)):
                with self.assertRaises(VerificationUnavailable) as raised:
                    sm.pq_capability()
                self.assertEqual(raised.exception.code, "process_failed")
        with patch.object(contract, "OPENSSL", None), self.assertRaises(VerificationUnavailable):
            sm.pq_capability()
        accepts_anything = self.root / "always-yes"
        accepts_anything.write_text("#!/bin/sh\necho 'Signature Verified Successfully'\nexit 0\n")
        accepts_anything.chmod(0o700)
        with patch.object(contract, "OPENSSL", str(accepts_anything)), self.assertRaises(VerificationUnavailable):
            # A tool that accepts the altered message is never trusted as a verifier.
            sm.pq_verify(vector["message"], vector["signature"], vector["pem"])


class Table(Cases):
    """The adoption rule itself, over stated signature results. No signature is computed here."""

    def rows(self, c, notice, **results):
        parsed, out = parse_notice(notice), []
        for entry in parsed.entries:
            result = results[entry.alg]
            key = c.provider.policy.predecessor["key"] if entry.alg == ES else c.provider.policy.successor["key"]
            out.append({"alg": entry.alg, "protected": entry.protected,
                        "signing_input_sha256": sha(parsed.signing_input(entry)), "result": result,
                        "key": key if result == "valid" else None, "tried": [],
                        "unavailable": "timeout" if result == "unavailable" else None})
        return parsed, out

    def judge(self, c, at, algs, clock_ok=True, **results):
        notice = c.notice(algs, **results.pop("payload", {}))
        parsed, rows = self.rows(c, notice, **results)
        return assess(c.provider.selection, c.provider.policy, parsed, rows, None, BASE + at, clock_ok)

    def test_required_signature_table(self):
        policies = {"legacy": ("both", 5), "either": ("either", 12), "both": ("both", 12), "pq_required": ("both", 21)}
        columns = {
            "es_only": [((ES,), {ES: "valid"}), (BOTH, {ES: "valid", PQ: "invalid"})],
            "pq_only": [((PQ,), {PQ: "valid"}), (BOTH, {ES: "invalid", PQ: "valid"})],
            "both": [(BOTH, {ES: "valid", PQ: "valid"})],
            "neither": [(BOTH, {ES: "invalid", PQ: "invalid"}), ((ES,), {ES: "invalid"}), ((PQ,), {PQ: "invalid"})],
        }
        adopted = {"legacy": {"es_only": True, "pq_only": False, "both": True, "neither": False},
                   "either": {"es_only": True, "pq_only": True, "both": True, "neither": False},
                   "both": {"es_only": False, "pq_only": False, "both": True, "neither": False},
                   "pq_required": {"es_only": False, "pq_only": True, "both": True, "neither": False}}
        for policy, (rule, at) in policies.items():
            c = self.case(overlap_rule=rule)
            for column, inputs in columns.items():
                for algs, results in inputs:
                    with self.subTest(policy=policy, column=column, algs=algs):
                        found = self.judge(c, at, algs, **results)
                        self.assertIs(found["adopted"], adopted[policy][column])
                        self.assertEqual(found["hold_reason"] is None, found["adopted"])
                        self.assertEqual(found["verification"], "complete")
                        # A failed extra signature is recorded and never counted as satisfied.
                        self.assertEqual(found["satisfied"], [alg for alg in found["required"]
                                                              if results.get(alg) == "valid"])

    def test_one_reason_is_reported_in_a_fixed_order(self):
        c = self.case()
        self.assertEqual(self.judge(c, 12, (ES,), **{ES: "valid"})["hold_reason"], "status_signature_missing")
        self.assertEqual(self.judge(c, 12, BOTH, **{ES: "valid", PQ: "unsupported"})["hold_reason"],
                         "status_algorithm_unsupported")
        self.assertEqual(self.judge(c, 12, BOTH, **{ES: "invalid", PQ: "unsupported"})["hold_reason"],
                         "status_signature_invalid")
        self.assertEqual(self.judge(c, 21, (PQ,), **{PQ: "no_candidate_key"})["hold_reason"], "status_key_unknown")
        self.assertEqual(self.judge(c, 21, (ES,), **{ES: "valid"})["hold_reason"], "status_signature_missing")
        other = self.judge(c, 21, (PQ,), payload={"runtime": "urn:vate:demo:another"}, **{PQ: "valid"})
        self.assertEqual((other["claims"], other["hold_reason"], other["notice"]),
                         ("rejected", "status_claims_rejected", None))
        uncertain = self.judge(c, 21, (PQ,), clock_ok=False, **{PQ: "valid"})
        self.assertEqual((uncertain["adopted"], uncertain["hold_reason"]), (False, "clock_uncertain"))

    def test_check_that_could_not_run_is_not_a_refusal_reason(self):
        both, either = self.case(), self.case(overlap_rule="either")
        blocked = self.judge(both, 12, BOTH, **{ES: "valid", PQ: "unavailable"})
        self.assertEqual((blocked["adopted"], blocked["hold_reason"], blocked["verification"]),
                         (False, "status_verification_unavailable", "unavailable"))
        # Under "both", a definite failure of the other signature already decides the hold.
        definite = self.judge(both, 12, BOTH, **{ES: "invalid", PQ: "unavailable"})
        self.assertEqual((definite["hold_reason"], definite["verification"]), ("status_signature_invalid", "complete"))
        # Under "either", the unchecked signature could still have satisfied the policy.
        open_question = self.judge(either, 12, BOTH, **{ES: "invalid", PQ: "unavailable"})
        self.assertEqual(open_question["verification"], "unavailable")
        satisfied = self.judge(either, 12, BOTH, **{ES: "valid", PQ: "unavailable"})
        self.assertEqual((satisfied["adopted"], satisfied["verification"]), (True, "complete"))
        extra = self.judge(both, 5, BOTH, **{ES: "valid", PQ: "unavailable"})
        self.assertEqual((extra["adopted"], extra["satisfied"]), (True, [ES]))

    def test_key_period_covers_issue_time_and_decision_time_and_is_separate_from_freshness(self):
        c = self.case(successor_period=(BASE + 21, BASE + 30))
        issued = {"generated_at": BASE + 21, "last_changed_at": BASE + 2, "next_update_at": BASE + 90}

        def standing(at, **payload):
            found = self.judge(c, at, (PQ,), payload={**issued, **payload}, **{PQ: "valid"})
            return found["signatures"][0]["authority"], found["hold_reason"]

        self.assertEqual(standing(21), ("authorized", None))
        self.assertEqual(standing(29), ("authorized", None))
        self.assertEqual(standing(30), ("key_grant_not_current", "status_key_grant_not_current"))
        self.assertEqual(standing(29, generated_at=BASE + 20),
                         ("issued_outside_key_grant", "status_issued_outside_key_grant"))
        # The change may predate the key's period; the notice that reports it may not.
        found = self.judge(c, 29, (PQ,), payload={**issued, "next_update_at": BASE + 25}, **{PQ: "valid"})
        self.assertEqual((found["adopted"], found["notice"]["fresh"]), (True, False))
        grant = found["signatures"][0]["grant"]
        self.assertEqual((grant["source"], grant["expires_at"], found["notice"]["next_update_at"]),
                         ("receiver_policy_successor", BASE + 30, BASE + 25))


class Unsupported(Cases):
    """A receiver whose OpenSSL has no ML-DSA-65. Uses the real tool when that is the
    environment under test, and a stand-in tool otherwise."""

    def setUp(self):
        super().setUp()
        if CAPABILITY == "supported":
            self.tool = str(tool_without_ml_dsa(self.root))
            patcher = patch.object(contract, "OPENSSL", self.tool)
            patcher.start()
            self.addCleanup(patcher.stop)
        else:
            self.tool = contract.OPENSSL
        self.assertEqual(sm.pq_capability(), "unsupported")

    def test_required_ml_dsa_signature_holds_the_operation_as_unsupported_not_invalid(self):
        c = self.case()
        self.held(c, self.go(c, 21, c.notice(BOTH)), "status_algorithm_unsupported")
        self.assertEqual(self.checks(c), {ES: ("valid", "authorized"), PQ: ("unsupported", None)})
        self.assertEqual(self.state(c), (0, 0, 0))
        both = self.case()
        self.held(both, self.go(both, 12, both.notice(BOTH)), "status_algorithm_unsupported")
        raw, result = self.read(c)
        self.assertEqual((result["verified"], result["outcome"], result["decision_reasons"]),
                         (True, "not_accepted", ["status_algorithm_unsupported"]))
        observation, = result["provider_tool_observations"]
        self.assertEqual((observation["recorded"], observation["reader"]), ("unsupported", "unsupported"))
        self.assertEqual(observation["provider_tried_keys"], [c.policy["successor"]["key"]])
        self.assertIsNone(observation["reader_matched_key"])

    def test_saved_outage_keeps_the_recorded_attempt_when_the_reader_lacks_ml_dsa(self):
        case = FIXTURES / "status-migration-v1" / "outage-before-offered-key"
        report = verify(safe_read(case / "evidence.json"), safe_read(case / "selection.json"),
                        safe_read(case / "status-policy.json"), safe_read(case / "anchor.json"))
        self.assertEqual(encode(report), safe_read(case / "expected-unsupported.json"))
        observation, = report["provider_tool_observations"]
        self.assertEqual(observation["recorded"], "unavailable")
        self.assertEqual(observation["reader"], "unsupported")
        self.assertIsNone(observation["reader_matched_key"])

    def test_es256_still_decides_where_the_policy_needs_only_es256(self):
        c = self.case(overlap_rule="either")
        self.assertEqual(self.go(c, 12, c.notice(BOTH))["status"], "effect_observed")
        self.files(c, 2)
        found = self.decision(c)["status_assessment"]
        # The unchecked ML-DSA-65 signature is recorded and is not reported as satisfied.
        self.assertEqual((found["satisfied"], self.checks(c)[PQ]), ([ES], ("unsupported", None)))
        before = self.case()
        self.assertEqual(self.go(before, 5)["status"], "effect_observed")
        self.files(before, 2)
        self.assertEqual(self.read(c)[1]["outcome"], "effect_observed")

    def test_revocation_under_es256_is_kept_and_an_unsupported_notice_cannot_lift_it(self):
        c = self.case(overlap_rule="either")
        self.assertEqual(self.go(c, 12, c.notice((ES,), sequence=2, state="revoked"))["reason"], "revoked")
        c.restart()
        self.assertEqual(self.go(c, 21, c.notice(BOTH, sequence=3, generated_at=BASE + 20))["reason"], "revoked")
        self.files(c, 0)
        self.assertEqual(self.state(c), (2, 1, 0))

    def test_registration_cannot_be_checked_and_is_not_stored(self):
        c = self.case(successor="registrar")
        self.assertEqual(c.register(), {"status": "declined", "reason": "registration_algorithm_unsupported"})
        self.assertEqual(self.events(c, "key_registration"), [])
        self.held(c, self.go(c, 21, c.notice((PQ,)), self.pq.items["successor"]["public_pem"]),
                  "status_algorithm_unsupported")

    def test_new_profile_run_reports_the_missing_capability_and_creates_nothing(self):
        out = self.root / "run"
        env = {**os.environ, "PATH": str(Path(self.tool).parent) + os.pathsep + os.environ.get("PATH", "")}
        process = subprocess.run([sys.executable, "-E", "-s", "-B", str(SAMPLE / "run_demo.py"), "run",
                                  "--profile", MIGRATION_PROFILE, "--out", str(out)],
                                 env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertEqual((json.loads(process.stdout)["error"], out.exists()), ("ml_dsa_65_unsupported", False))
        with self.assertRaises(IssuanceUnavailable):
            PqKeys(self.root)

    def test_reader_without_ml_dsa_confirms_nothing_about_a_record_that_relies_on_it(self):
        case = FIXTURES / "status-migration-v1" / "overlap-both-signatures"
        with self.assertRaises(ReaderUnsupported):
            verify(safe_read(case / "evidence.json"), safe_read(case / "selection.json"),
                   safe_read(case / "status-policy.json"), safe_read(case / "anchor.json"))
        env = {**os.environ, "PATH": str(Path(self.tool).parent) + os.pathsep + os.environ.get("PATH", "")}
        process = subprocess.run([sys.executable, "-E", "-s", "-B", str(SAMPLE / "read_evidence.py"),
                                  str(case / "evidence.json"), "--selection", str(case / "selection.json"),
                                  "--policy", str(case / "status-policy.json"), "--anchor", str(case / "anchor.json")],
                                 env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(process.returncode, 2, process.stderr)
        self.assertEqual(json.loads(process.stdout),
                         {"verified": False, "error": "reader_algorithm_unsupported", "algorithm": PQ})


@needs_pq
class Migration(Cases):
    """Real ML-DSA-65 and ES256 signatures, real SQLite transactions, real file effects."""

    @classmethod
    def make_pq(cls, directory):
        (directory / "ml-dsa-65").mkdir()
        return PqKeys(directory / "ml-dsa-65")

    def key(self, role="successor"):
        return self.pq.items[role]["public_pem"]

    # ---- Same payload under both signatures during the overlap ----

    def test_live_table_of_required_signatures(self):
        policies = {"legacy": ("both", 5), "either": ("either", 12), "both": ("both", 12), "pq_required": ("both", 21)}
        adopted = {"legacy": (True, False, True, False), "either": (True, True, True, False),
                   "both": (False, False, True, False), "pq_required": (False, True, True, False)}
        holds = {("legacy", 1): "status_signature_missing", ("legacy", 3): "status_signature_invalid",
                 ("either", 3): "status_signature_invalid", ("both", 0): "status_signature_missing",
                 ("both", 1): "status_signature_missing", ("both", 3): "status_signature_invalid",
                 ("pq_required", 0): "status_signature_missing", ("pq_required", 3): "status_signature_invalid"}
        for policy, (rule, at) in policies.items():
            for column in range(4):
                with self.subTest(policy=policy, column=column):
                    c = self.case(overlap_rule=rule)
                    notice = (c.notice((ES,)), c.notice((PQ,)), c.notice(BOTH),
                              c.notice(BOTH, es_role="untrusted", pq_role="other"))[column]
                    result = self.go(c, at, notice)
                    if adopted[policy][column]:
                        self.assertEqual(result["status"], "effect_observed")
                        self.files(c, 2)
                    else:
                        self.held(c, result, holds[(policy, column)])
                        self.assertEqual(self.state(c), (0, 0, 0))
                    self.assertEqual(self.decision(c)["status_use"]["adopted"], adopted[policy][column])
                    self.assertTrue(self.read(c)[1]["verified"])

    def test_overlap_notice_is_checked_twice_and_the_legacy_receiver_runs_on_the_issued_compact(self):
        c = self.case()
        es = c.notice((ES,))
        pq = self.pq.jws(unurl64(es.split(b".")[1].decode()), "successor", STATUS_TYP)
        dual = general(es, pq)
        self.assertEqual(self.go(c, 12, dual)["status"], "effect_observed")
        self.files(c, 2)
        found = self.decision(c)["status_assessment"]
        self.assertEqual((found["phase"], found["rule"], found["required"], found["satisfied"],
                          found["serialization"]), ("overlap", "all", [ES, PQ], [ES, PQ], "general"))
        self.assertEqual(self.checks(c), {ES: ("valid", "authorized"), PQ: ("valid", "authorized")})
        self.assertEqual(found["payload_sha256"], sha(unurl64(es.split(b".")[1].decode())))
        self.assertEqual({row["alg"]: row["signing_input_sha256"] for row in found["signatures"]},
                         {ES: sha(es.rsplit(b".", 1)[0]), PQ: sha(pq.rsplit(b".", 1)[0])})
        either = self.case(overlap_rule="either")
        self.assertEqual(self.go(either, 12, dual)["status"], "effect_observed")
        self.assertEqual(self.decision(either)["status_assessment"]["rule"], "any")
        # The earlier profile cannot read the general form; it runs on the issuer's own compact.
        old = self.legacy()
        (old.path / "authority-status.jws").write_bytes(dual)
        old.clock.value = BASE + 12
        self.assertEqual(old.submit()["reason"], "status_unavailable")
        self.assertEqual(legacy_compact(dual), es)
        (old.path / "authority-status.jws").write_bytes(legacy_compact(dual))
        self.assertEqual(old.submit()["status"], "effect_observed")
        self.assertEqual({p.name for p in (old.path / "sandbox").iterdir()}, {"first.txt", "second.txt"})

    def test_signatures_from_separate_fetches_are_never_combined(self):
        c = self.case()
        self.held(c, self.go(c, 12, c.notice((ES,))), "status_signature_missing")
        self.held(c, self.go(c, 13, c.notice((PQ,))), "status_signature_missing")
        self.assertEqual(self.state(c), (0, 0, 0))
        self.assertEqual(self.go(c, 14, c.notice(BOTH))["status"], "effect_observed")
        self.files(c, 2)
        self.assertEqual(self.read(c)[1]["decision_reasons"],
                         ["status_signature_missing", "status_signature_missing", "accepted"])

    def test_failed_extra_signature_is_recorded_beside_the_satisfied_requirement(self):
        c = self.case()
        self.assertEqual(self.go(c, 5, c.notice(BOTH, pq_role="other"))["status"], "effect_observed")
        found = self.decision(c)["status_assessment"]
        self.assertEqual((found["required"], found["satisfied"], self.checks(c)),
                         ([ES], [ES], {ES: ("valid", "authorized"), PQ: ("invalid", None)}))
        self.files(c, 2)
        self.assertTrue(self.read(c)[1]["verified"])

    # ---- The cutover boundary ----

    def test_decision_time_reaching_the_cutover_decides_the_required_signature(self):
        def at_boundary(notice, **kwargs):
            c = self.case(**kwargs)
            c.provider.hook = lambda point: setattr(c.clock, "value", BASE + 20) if point == "after_pull" else None
            result = self.go(c, 19, notice(c))
            self.assertEqual(self.decision(c)["checked_at"], BASE + 20)
            self.assertEqual(self.decision(c)["status_assessment"]["phase"], "pq_required")
            return c, result

        c, result = at_boundary(lambda c: c.notice((ES,)), overlap_rule="either")
        self.held(c, result, "status_signature_missing")
        c, result = at_boundary(lambda c: c.notice(BOTH, pq_role="other"))
        self.held(c, result, "status_signature_invalid")
        self.assertEqual(self.checks(c), {ES: ("valid", "authorized"), PQ: ("invalid", None)})
        c, result = at_boundary(lambda c: c.notice(BOTH))
        self.assertEqual(result["status"], "effect_observed")
        self.files(c, 2)
        before = self.case(overlap_rule="either")
        self.assertEqual(self.go(before, 19, before.notice((ES,)))["status"], "effect_observed")

    def test_stopped_verifier_is_unknown_then_confirmed_not_accepted_and_never_invalid(self):
        c = self.case()
        real = subprocess.run

        def stopped(arguments, **kwargs):
            if "pkeyutl" in arguments:
                raise subprocess.TimeoutExpired(arguments, 10)
            return real(arguments, **kwargs)

        c.clock.value = BASE + 21
        c.deliver(c.notice((PQ,)))
        with patch.object(contract.subprocess, "run", side_effect=stopped):
            result = c.submit()
        self.assertEqual(result, {"status": "unknown", "next": "query", "operation_key": "operation-fixed-1"})
        record = self.events(c, "verification_unavailable")[-1]["body"]
        self.assertEqual(record["unavailable_checks"], {"status": "timeout"})
        self.assertEqual(record["status_assessment"]["hold_reason"], "status_verification_unavailable")
        self.assertEqual(record["status_assessment"]["signatures"][0]["result"], "unavailable")
        self.assertEqual(self.events(c, "decision"), [])
        # The attempt is consumed, and a fresh observation confirms that nothing was accepted.
        self.assertEqual((c.provider.query()["status"], self.state(c)), ("not_accepted", (0, 0, 0)))
        raw, checked = self.read(c)
        self.assertEqual((checked["decisions"], checked["verification_unavailable"], checked["outcome"]),
                         (0, 1, "not_accepted"))
        self.assertEqual(checked["provider_tool_observations"],
                         [{"event": record_id(raw, "verification_unavailable"), "alg": PQ,
                           "recorded": "unavailable", "reader": "valid",
                           "provider_tried_keys": [self.pq.items["successor"]["key"]],
                           "reader_matched_key": self.pq.items["successor"]["key"]}])
        self.assertEqual(checked["reader_proof_observations"],
                         [{"event": record_id(raw, "verification_unavailable"),
                           "provider_error": None, "reader": "valid"}])
        self.assertEqual(self.go(c, 22)["status"], "effect_observed")
        self.files(c, 2)

    def test_missing_executable_blocks_both_checks_without_a_refusal_reason(self):
        c = self.case()
        c.clock.value = BASE + 5
        with patch.object(contract, "OPENSSL", None):
            self.assertEqual(c.submit()["status"], "unknown")
        record = self.events(c, "verification_unavailable")[-1]["body"]
        self.assertEqual(record["unavailable_checks"], {"status": "executable_missing", "proof": "executable_missing"})
        self.files(c, 0)
        _, checked = self.read(c)
        self.assertTrue(checked["verified"])
        observation, = checked["provider_tool_observations"]
        self.assertEqual(observation["provider_tried_keys"], [c.policy["predecessor"]["key"]])
        self.assertEqual((observation["reader"], observation["reader_matched_key"]),
                         ("valid", c.policy["predecessor"]["key"]))

    def test_reader_identifies_a_matching_offered_key_after_the_provider_stopped_at_the_first_key(self):
        c = self.case()
        first_key = c.policy["successor"]["key"]
        offered_key = self.pq.items["other"]["key"]
        notice = self.pq.jws(encode(c.status_payload()), "other", STATUS_TYP, kid="status-key")
        with patch.object(sm, "pq_verify", side_effect=VerificationUnavailable("timeout")):
            self.assertEqual(self.go(c, 21, notice, self.key("other"))["status"], "unknown")
            raw, during_outage = self.read(c)
        observation, = during_outage["provider_tool_observations"]
        self.assertEqual(observation["provider_tried_keys"], [first_key])
        self.assertEqual(observation["reader"], "unavailable")
        self.assertIsNone(observation["reader_matched_key"])

        recorded, = self.events(c, "verification_unavailable")[0]["body"]["status_assessment"]["signatures"]
        self.assertEqual(recorded["tried"], [key_label(first_key)])
        self.assertIsNone(recorded["key"])
        recovered = verify(raw, c.selection_raw, c.policy_raw, c.provider.anchor_raw)
        observation, = recovered["provider_tool_observations"]
        self.assertEqual(observation["provider_tried_keys"], [first_key])
        self.assertEqual((observation["recorded"], observation["reader"], observation["reader_matched_key"]),
                         ("unavailable", "valid", offered_key))
        self.assertEqual((recovered["decisions"], recovered["accepted"], recovered["outcome"]),
                         (0, False, "not_accepted"))
        self.held(c, self.go(c, 22, notice, self.key("other")), "status_key_not_authorized")

    # ---- A successor key the receiver has not seen before ----

    def test_same_revocation_is_held_twice_and_confirmed_only_after_the_right_registration(self):
        c = self.case(successor="registrar")
        revoked = c.notice((PQ,), sequence=2, state="revoked")
        self.held(c, self.go(c, 20, revoked, self.key()), "status_key_not_authorized")
        self.assertEqual(self.checks(c), {PQ: ("valid", "key_not_authorized")})
        self.assertEqual(c.register(purpose="runtime-possession-proof"),
                         {"status": "declined", "reason": "registration_purpose_mismatch"})
        self.held(c, self.go(c, 21, revoked, self.key()), "status_key_not_authorized")
        self.assertEqual(self.state(c), (0, 0, 0))
        c.clock.value = BASE + 22
        self.assertEqual(c.register()["status"], "registered")
        c.restart()
        result = self.go(c, 23, revoked)
        self.assertEqual((result["reason"], result["next"]), ("revoked", "stop"))
        self.files(c, 0)
        self.assertEqual(self.state(c), (2, 1, 0))
        grant = self.decision(c)["status_assessment"]["signatures"][0]["grant"]
        self.assertEqual((grant["source"], grant["receiver_context"]),
                         ("registration", "registration_and_receiver_configuration"))
        raw, checked = self.read(c)
        self.assertEqual(checked["decision_reasons"],
                         ["status_key_not_authorized", "status_key_not_authorized", "revoked"])
        self.assertEqual(checked["registration"],
                         {"registered": True, "outcomes": ["registration_purpose_mismatch", "registered"]})
        pulls = [sha(unb64(e["body"]["pull"])) for e in decode(raw)["events"] if e["kind"] == "decision"]
        self.assertEqual(pulls, [sha(revoked)] * 3)

    def test_active_notice_from_a_registered_successor_permits_the_original_operation(self):
        c = self.case(successor="registrar")
        active = c.notice((PQ,), sequence=2, generated_at=BASE + 20, next_update_at=BASE + 80)
        c.clock.value = BASE + 20
        unapproved = c.notice((PQ,), pq_role="other", sequence=9, state="revoked")
        # A one-sided notice from an unapproved key changes nothing and is not queued.
        self.assertEqual(c.provider.notify(unapproved, self.key("other")),
                         {"status": "not_stored", "reason": "status_key_not_authorized"})
        self.assertEqual((self.state(c), self.events(c, "status")), ((0, 0, 0), []))
        self.held(c, self.go(c, 21, active, self.key()), "status_key_not_authorized")
        c.clock.value = BASE + 22
        self.assertEqual(c.register()["status"], "registered")
        c.restart()
        self.assertEqual(self.go(c, 23, active)["status"], "effect_observed")
        self.files(c, 2)
        self.assertEqual(self.decision(c)["status_use"], {"adopted": True, "permits_operation": True})
        self.assertEqual(self.read(c)[1]["outcome"], "effect_observed")

    def test_registration_is_single_and_a_repeat_or_concurrent_copy_adds_nothing(self):
        c = self.case(successor="registrar")
        c.clock.value = BASE + 20
        first, again = c.registration(), c.registration()
        self.assertNotEqual(first, again)
        self.assertEqual(first.rsplit(b".", 1)[0], again.rsplit(b".", 1)[0])
        others = [MigrationProvider(c.path, clock=c.clock) for _ in range(2)]
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda pair: pair[0].register(pair[1], self.key()),
                                    zip(others, (first, again))))
        self.assertEqual(sorted(r["status"] for r in results), ["already_registered", "registered"])
        # Both callers are given the same single registration.
        self.assertEqual(results[0]["registration"], results[1]["registration"])
        self.assertEqual(c.register(first)["status"], "already_registered")
        with c.provider.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM registration").fetchone()[0], 1)
        self.assertEqual(c.register(expires_at=BASE + 3601),
                         {"status": "declined", "reason": "successor_already_assigned"})
        self.assertEqual(c.register(successor_role="other", offered_role="other"),
                         {"status": "declined", "reason": "successor_already_assigned"})
        outcomes = [e["body"]["outcome"] for e in self.events(c, "key_registration")]
        self.assertEqual(sorted(outcomes), ["already_registered", "already_registered", "registered",
                                            "successor_already_assigned", "successor_already_assigned"])
        self.assertEqual(self.read(c)[1]["registration"]["registered"], True)

    def test_registration_format_errors_before_and_after_authentication(self):
        c = self.case(successor="registrar")
        statement, key = c.registration(), self.key()
        malformed = {"status": "declined", "reason": "registration_malformed"}
        self.assertEqual(c.provider.register(statement, key.replace(b"\n", b"\r\n")), malformed)
        self.assertEqual(self.read(c)[1]["registration"], {"registered": False, "outcomes": []})

        claims = c.registration_claims()
        del claims["purpose"]
        signed = self.pq.jws(encode(claims), "registrar", REGISTRATION_TYP)
        self.assertEqual(c.provider.register(signed, key), malformed)
        self.assertEqual(c.provider.register(statement, key)["status"], "registered")
        self.assertEqual(self.read(c)[1]["registration"],
                         {"registered": True, "outcomes": ["registration_malformed", "registered"]})

    def test_registration_for_another_receiver_key_purpose_or_period_changes_nothing(self):
        c = self.case(successor="registrar")
        c.clock.value = BASE + 20
        other = self.pq.items["other"]["key"]
        refused = {
            "registration_scope_mismatch": [{"receiver": "receiver-other"}, {"provider": "provider-other"},
                                            {"issuer": "authority-other"}, {"runtime": "urn:vate:demo:another"},
                                            {"runtime_spki_sha256": "sha256:" + "0" * 64}, {"epoch": "epoch-2"},
                                            {"predecessor": other}, {"profile": PROFILE},
                                            {"object_type": "runtime"}],
            "registration_purpose_mismatch": [{"purpose": "runtime-possession-proof"},
                                              {"purpose": "status-key-registration"}],
            "registration_key_mismatch": [{"successor": other}, {"successor_role": "other"},
                                          {"successor": {**self.pq.items["successor"]["key"],
                                                         "format": "jwk-thumbprint-sha256"}}],
            "registration_key_role_conflict": [{"successor_role": "registrar", "offered_role": "registrar"}],
            "registration_not_current": [{"not_before": BASE + 21}, {"not_before": BASE, "expires_at": BASE + 20}],
            "registration_malformed": [{"not_before": BASE + 30, "expires_at": BASE + 30}, {"note": "extra"}],
        }
        for reason, changes in refused.items():
            for change in changes:
                with self.subTest(reason=reason, change=change):
                    self.assertEqual(c.register(**change), {"status": "declined", "reason": reason})
        # Not signed by the selected registrar: returned to the caller and never stored.
        count = len(self.events(c, "key_registration"))
        for statement in (c.registration(signer="successor"), c.registration(signer="other"),
                          c.registration() + b"x", c.notice((PQ,), pq_role="registrar"), b"not a statement"):
            self.assertIn(c.provider.register(statement, self.key()),
                          ({"status": "declined", "reason": "registration_signature_invalid"},
                           {"status": "declined", "reason": "registration_malformed"}))
        self.assertEqual(c.provider.register(c.registration(), self.key("other")),
                         {"status": "declined", "reason": "registration_key_mismatch"})
        self.assertEqual(len(self.events(c, "key_registration")), count + 1)
        with c.provider.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM registration").fetchone()[0], 0)
        self.held(c, self.go(c, 21, c.notice((PQ,)), self.key()), "status_key_not_authorized")
        self.assertEqual(self.read(c)[1]["registration"]["registered"], False)
        preselected = self.case()
        self.assertEqual(preselected.register(), {"status": "declined", "reason": "registration_not_enabled"})

    def test_registered_period_bounds_both_the_issue_time_and_the_decision_time(self):
        c = self.case(successor="registrar")
        c.clock.value = BASE + 26
        registered = c.register(not_before=BASE + 25, expires_at=BASE + 40)
        self.assertEqual((registered["status"], registered["registration"]["not_before"],
                          registered["registration"]["expires_at"], registered["registration"]["key"]),
                         ("registered", BASE + 25, BASE + 40, self.pq.items["successor"]["key"]))
        early = c.notice((PQ,), sequence=2, generated_at=BASE + 24, next_update_at=BASE + 90)
        self.held(c, self.go(c, 27, early), "status_issued_outside_key_grant")
        on_time = c.notice((PQ,), sequence=3, generated_at=BASE + 25, next_update_at=BASE + 90)
        c.provider.hook = lambda point: setattr(c.clock, "value", BASE + 40) if point == "after_pull" else None
        self.held(c, self.go(c, 39, on_time), "status_key_grant_not_current")
        self.assertEqual(self.decision(c)["checked_at"], BASE + 40)
        c.restart()
        self.assertEqual(c.register(not_before=BASE + 25, expires_at=BASE + 40),
                         {"status": "already_registered", "registration": registered["registration"]})
        self.assertEqual(c.register(not_before=BASE + 24, expires_at=BASE + 40),
                         {"status": "declined", "reason": "registration_not_current"})
        self.assertEqual(self.state(c), (0, 0, 0))
        # A revocation that arrives after the period is held too; it is not confirmed by a late delivery.
        c.provider.hook = lambda point: None
        late = c.notice((PQ,), sequence=4, state="revoked", generated_at=BASE + 39, next_update_at=BASE + 99)
        self.held(c, self.go(c, 41, late), "status_key_grant_not_current")
        self.assertEqual(self.state(c), (0, 0, 0))
        inside = self.case(successor="registrar")
        inside.clock.value = BASE + 26
        inside.register(not_before=BASE + 25, expires_at=BASE + 40)
        self.assertEqual(self.go(inside, 39, on_time)["status"], "effect_observed")
        self.assertTrue(self.read(c)[1]["verified"])

    def test_registration_and_operation_race_is_decided_by_the_store_write_order(self):
        for state, wanted, files in (("active", "effect_observed", 2), ("revoked", "revoked", 0)):
            with self.subTest(state=state):
                c = self.case(successor="registrar")
                other = MigrationProvider(c.path, clock=c.clock)
                statement = c.registration()
                c.provider.hook = lambda point: (other.register(statement, self.key())
                                                 if point == "before_accept_lock" else None)
                notice = c.notice((PQ,), sequence=2, state=state, generated_at=BASE + 20, next_update_at=BASE + 80)
                result = self.go(c, 21, notice, self.key())
                self.assertEqual(result.get("reason", result["status"]), wanted)
                self.files(c, files)
                kinds = [e["kind"] for e in c.provider._snapshot()["events"]]
                self.assertLess(kinds.index("key_registration"), kinds.index("decision"))
                self.assertTrue(self.read(c)[1]["verified"])
        # Without the key at hand when the attempt started, the signature was never checked.
        c = self.case(successor="registrar")
        other = MigrationProvider(c.path, clock=c.clock)
        statement = c.registration()
        c.provider.hook = lambda point: other.register(statement, self.key()) if point == "after_pull" else None
        notice = c.notice((PQ,), sequence=2, generated_at=BASE + 20, next_update_at=BASE + 80)
        self.held(c, self.go(c, 21, notice), "status_key_unknown")
        c.provider.hook = lambda point: None
        self.assertEqual(self.go(c, 22)["status"], "effect_observed")
        self.assertTrue(self.read(c)[1]["verified"])

    def test_acceptance_committed_before_registration_and_revocation_is_not_undone(self):
        c = self.case(successor="registrar", overlap_rule="either")
        other = MigrationProvider(c.path, clock=c.clock)
        revoked = c.notice((PQ,), sequence=2, state="revoked")

        def later(point):
            if point == "before_effect":
                self.assertEqual(other.register(c.registration(), self.key())["status"], "registered")
                self.assertEqual(other.notify(revoked), {"status": "stored"})

        c.provider.hook = later
        self.assertEqual(self.go(c, 12)["status"], "effect_observed")
        self.files(c, 2)
        kinds = [e["kind"] for e in c.provider._snapshot()["events"]]
        self.assertLess(kinds.index("decision"), kinds.index("key_registration"))
        c.provider.hook = lambda point: None
        result = self.go(c, 21, revoked)
        self.assertEqual((result["reason"], result["next"]), ("already_accepted", "query"))
        self.files(c, 2)
        self.assertEqual(self.read(c)[1]["outcome"], "effect_observed")

    # ---- Authenticated but not permitting ----

    def test_adopted_notice_that_does_not_permit_work_creates_nothing(self):
        for label, payload, reason in (
                ("expired active", {"next_update_at": BASE + 21}, "status_stale"),
                ("suspended", {"state": "suspended"}, "status_not_active"),
                ("quarantined", {"state": "quarantined"}, "status_not_active"),
                ("attenuated", {"state": "attenuated"}, "status_not_active")):
            with self.subTest(label=label):
                c = self.case()
                self.held(c, self.go(c, 21, c.notice((PQ,), **payload)), reason)
                # Authenticating the notice and permitting the operation are recorded separately.
                self.assertEqual(self.decision(c)["status_use"], {"adopted": True, "permits_operation": False})
                self.assertEqual(self.state(c), (1, 0, 0))
                self.assertTrue(self.read(c)[1]["verified"])
        c = self.case()
        unapproved = c.notice((PQ,), pq_role="other", sequence=5, state="revoked")
        c.clock.value = BASE + 21
        self.assertEqual(c.provider.notify(unapproved, self.key("other"))["status"], "not_stored")
        self.assertEqual(self.go(c, 21, c.notice((PQ,)))["status"], "effect_observed")
        self.files(c, 2)

    def test_unknown_state_and_other_target_are_rejected_claims_not_status(self):
        c = self.case()
        for payload in ({"state": "paused"}, {"runtime": "urn:vate:demo:another"}, {"issuer": "authority-other"},
                        {"epoch": "epoch-2"}, {"runtime_spki_sha256": "sha256:" + "0" * 64},
                        {"generated_at": BASE + 30}, {"profile": MIGRATION_PROFILE}):
            with self.subTest(payload=payload):
                self.held(c, self.go(c, 21, c.notice((PQ,), sequence=2, **payload)), "status_claims_rejected")
        self.assertEqual(self.state(c), (0, 0, 0))
        (c.path / "authority-status.jws").write_bytes(b"{}")
        self.held(c, self.go(c, 22), "status_malformed")
        self.assertIsNone(self.decision(c)["status_assessment"])
        (c.path / "authority-status.jws").unlink()
        self.held(c, self.go(c, 23), "status_unavailable")
        self.assertTrue(self.read(c)[1]["verified"])

    # ---- Repeats and conflicts are compared by signed payload bytes ----

    def test_same_payload_resigned_in_either_algorithm_is_a_repeat(self):
        c = self.case(overlap_rule="either")
        one, two = c.notice((ES,)), c.notice((ES,))
        self.assertNotEqual(one, two)
        c.clock.value = BASE + 12
        for notice in (one, two, c.notice((PQ,)), c.notice(BOTH), c.notice((PQ,))):
            self.assertEqual(c.provider.notify(notice), {"status": "stored"})
        self.assertEqual(self.state(c), (1, 0, 0))
        self.assertEqual(self.go(c, 21, c.notice((PQ,)))["status"], "effect_observed")
        self.files(c, 2)
        self.assertEqual(len({e["body"]["payload_sha256"] for e in self.events(c, "status")}), 1)
        self.assertEqual(self.read(c)[1]["status"],
                         {"adopted_notices": 6, "sequence": 1, "revoked": False, "conflict": False})

    def test_authorized_different_payload_conflicts_and_an_unapproved_one_does_not(self):
        c = self.case()
        c.clock.value = BASE + 5
        self.assertEqual(c.provider.notify(c.notice((ES,)))["status"], "stored")
        c.clock.value = BASE + 21
        # Signed by a key with no authority: not evidence about the selected issuer at all.
        for notice, offered in ((c.notice((PQ,), pq_role="other", state="suspended"), self.key("other")),
                                (c.notice((ES,), es_role="untrusted", state="suspended"), None),
                                (c.notice((ES,), state="suspended"), None)):
            self.assertEqual(c.provider.notify(notice, offered)["status"], "not_stored")
        self.assertEqual(self.state(c), (1, 0, 0))
        result = self.go(c, 21, c.notice((PQ,), state="suspended"))
        self.assertEqual((result["reason"], result["next"]), ("authority_conflict", "stop"))
        c.restart()
        self.assertEqual(self.go(c, 22, c.notice((PQ,)))["reason"], "authority_conflict")
        self.files(c, 0)
        self.assertEqual(self.state(c), (1, 0, 1))
        self.assertTrue(self.read(c)[1]["status"]["conflict"])

    # ---- Earlier confirmations persist; later ones need the signatures required then ----

    def test_legacy_signature_alone_cannot_newly_confirm_revocation_after_the_cutover(self):
        c = self.case()
        revoked = c.notice((ES,), sequence=2, state="revoked")
        self.held(c, self.go(c, 20, revoked), "status_signature_missing")
        c.clock.value = BASE + 20
        self.assertEqual(c.provider.notify(revoked), {"status": "not_stored", "reason": "status_signature_missing"})
        self.assertEqual(self.state(c), (0, 0, 0))
        c.restart()
        # The same statement, presented again with the signature required now.
        same = c.notice((PQ,), sequence=2, state="revoked")
        self.assertEqual(parse_notice(same).body, parse_notice(revoked).body)
        self.assertEqual(self.go(c, 21, same)["reason"], "revoked")
        self.files(c, 0)
        self.assertEqual(self.read(c)[1]["decision_reasons"], ["status_signature_missing", "revoked"])
        control = self.case()
        self.held(control, self.go(control, 20, control.notice((ES,))), "status_signature_missing")
        self.assertEqual(self.go(control, 21, control.notice((PQ,)))["status"], "effect_observed")
        self.files(control, 2)

    def test_revocation_confirmed_before_the_cutover_survives_restart_and_a_newer_active_notice(self):
        for successor in ("preselected", "registrar"):
            with self.subTest(successor=successor):
                c = self.case(successor=successor, overlap_rule="either")
                self.assertEqual(self.go(c, 15, c.notice((ES,), sequence=2, state="revoked"))["reason"], "revoked")
                c.restart()
                if successor == "registrar":
                    c.clock.value = BASE + 20
                    self.assertEqual(c.register()["status"], "registered")
                newer = c.notice((PQ,), sequence=3, generated_at=BASE + 20, next_update_at=BASE + 80)
                result = self.go(c, 21, newer)
                self.assertEqual((result["reason"], result["next"]), ("revoked", "stop"))
                self.assertEqual(self.decision(c)["status_use"], {"adopted": True, "permits_operation": False})
                self.files(c, 0)
                self.assertEqual(self.state(c), (3, 1, 0))
                c.restart()
                self.held_stop(c, self.go(c, 22, c.notice((ES,))), "revoked")
                self.assertTrue(self.read(c)[1]["status"]["revoked"])

    def held_stop(self, c, result, reason):
        self.assertEqual((result["reason"], result["next"]), (reason, "stop"))
        self.files(c, 0)

    def test_clock_rollback_adopts_nothing_and_confirms_no_new_revocation(self):
        c = self.case(successor="registrar")
        c.clock.value = BASE + 25
        c.provider.challenge()
        c.clock.value = BASE + 26
        held = c.provider.notify(c.notice((ES,)))
        self.assertEqual(held["reason"], "status_signature_missing")
        self.assertEqual(self.events(c, "clock")[-1]["body"]["clock_high"], BASE + 26)
        c.clock.value = BASE + 5  # Back in the period where ES256 alone would have been enough.
        revoked = c.notice((ES,), sequence=2, state="revoked")
        self.assertEqual(c.provider.notify(revoked), {"status": "not_stored", "reason": "clock_uncertain"})
        c.restart()
        self.assertEqual(self.events(c, "clock")[-1]["body"],
                         {"checked_at": BASE + 5, "clock_high": BASE + 26, "clock_bad": True})
        self.assertEqual(self.read(c)[1]["clock"], {"rollback_observed": True, "clock_high": BASE + 26})
        c.clock.value = BASE + 27
        c.deliver(revoked)
        with self.assertRaisesRegex(ValueError, "clock_uncertain"):
            c.submit()
        self.assertEqual(self.state(c), (0, 0, 0))
        self.assertEqual(c.register(), {"status": "declined", "reason": "clock_uncertain"})
        self.assertEqual(self.events(c, "key_registration"), [])
        self.assertTrue(self.read(c)[1]["verified"])

    # ---- Acceptance and effect are separate events ----

    def test_revocation_between_pull_and_acceptance_stops_and_after_acceptance_does_not_cancel(self):
        for point, wanted, files in (("after_pull", "revoked", 0), ("before_effect", "effect_observed", 2)):
            with self.subTest(point=point):
                c = self.case()
                other = MigrationProvider(c.path, clock=c.clock)
                revoked = c.notice((PQ,), sequence=2, state="revoked")
                c.provider.hook = lambda reached: other.notify(revoked) if reached == point else None
                result = self.go(c, 21, c.notice((PQ,)))
                self.assertEqual(result.get("reason", result["status"]), wanted)
                self.files(c, files)
                kinds = [(e["kind"], e["body"].get("source")) for e in c.provider._snapshot()["events"]]
                order = kinds.index(("status", "notification")) < kinds.index(("decision", None))
                self.assertEqual(order, point == "after_pull")
                self.assertEqual(self.state(c), (2, 1, 0))
                self.assertTrue(self.read(c)[1]["verified"])

    def test_lost_response_and_partial_effect_are_queried_and_never_repeated_or_called_absent(self):
        for point, outcome, files in (("after_native", "effect_observed", 2), ("after_file_1", "unknown", 1),
                                      ("after_commit", "unknown", 0)):
            with self.subTest(point=point):
                c = self.case()

                def fault(reached, point=point):
                    if reached == point:
                        raise RuntimeError("controlled synthetic fault")

                c.provider.hook = fault
                self.assertEqual(self.go(c, 21, c.notice((PQ,))), {"status": "unknown", "next": "query",
                                                                  "operation_key": "operation-fixed-1"})
                c.restart()
                self.assertEqual((c.provider.query()["status"], c.provider.query()["accepted"]), (outcome, True))
                c.clock.value = BASE + 22
                self.assertEqual(c.provider.notify(c.notice((PQ,), sequence=2, state="revoked"))["status"], "stored")
                retry = self.go(c, 22)
                self.assertEqual((retry["reason"], retry["next"]), ("already_accepted", "query"))
                self.files(c, files)
                raw, checked = self.read(c)
                self.assertEqual((checked["outcome"], checked["accepted"], checked["observed_files"]),
                                 (outcome, True, files))
                with c.provider.connect() as db:
                    self.assertEqual(db.execute("SELECT count(*) FROM accepted").fetchone()[0], 1)

    # ---- Keys and roles ----

    def test_offered_key_and_kid_never_create_authority(self):
        c = self.case()
        payload = encode(c.status_payload())
        approved_label = key_label(self.pq.items["successor"]["key"])
        # The selected key verifies it whatever the label says.
        relabelled = self.pq.jws(payload, "successor", STATUS_TYP, kid="any-label")
        self.assertEqual(self.go(c, 21, relabelled)["status"], "effect_observed")
        c = self.case()
        # Another key naming the approved key in kid, with its own public key attached.
        forged = self.pq.jws(payload, "other", STATUS_TYP, kid=approved_label)
        self.held(c, self.go(c, 21, forged, self.key("other")), "status_key_not_authorized")
        self.assertEqual(self.checks(c), {PQ: ("valid", "key_not_authorized")})
        self.held(c, self.go(c, 22, forged), "status_signature_invalid")
        c.deliver(forged, b"not a key")
        self.held(c, self.go(c, 23), "status_signature_invalid")
        self.assertTrue(self.read(c)[1]["verified"])

    def test_registrar_key_cannot_issue_status_and_issuer_keys_cannot_register(self):
        c = self.case(successor="registrar")
        c.clock.value = BASE + 21
        by_registrar = c.notice((PQ,), pq_role="registrar")
        self.held(c, self.go(c, 21, by_registrar, self.key("registrar")), "status_key_not_authorized")
        self.assertEqual(c.register()["status"], "registered")
        self.held(c, self.go(c, 22, by_registrar, self.key("registrar")), "status_key_not_authorized")
        self.assertEqual(c.provider.register(c.registration(signer="successor"), self.key())["reason"],
                         "registration_signature_invalid")
        self.assertEqual(self.go(c, 23, c.notice((PQ,)))["status"], "effect_observed")

    # ---- Versions of stores and evidence ----

    def test_each_store_is_read_only_with_its_own_profile(self):
        new, old = self.case(), self.legacy()
        self.go(new, 5)
        old.submit()
        with self.assertRaises(ProfileMismatch) as caught:
            Provider(new.path)
        self.assertEqual((caught.exception.selected, caught.exception.found), (PROFILE, MIGRATION_PROFILE))
        with self.assertRaises(ProfileMismatch):
            MigrationProvider(old.path)
        with self.assertRaises(ProfileMismatch):
            open_provider(old.path, MIGRATION_PROFILE)
        self.assertIsInstance(open_provider(new.path), MigrationProvider)
        self.assertIs(type(open_provider(old.path)), Provider)
        self.assertIs(type(open_provider(old.path, PROFILE)), Provider)
        # Anchor and database of different profiles: refused as a mismatch, not repaired.
        mixed = self.legacy()
        (mixed.path / "anchor.json").unlink()
        (mixed.path / "anchor.json").write_bytes(encode({**decode(mixed.provider.anchor_raw),
                                                          "profile": MIGRATION_PROFILE,
                                                          "status_policy_sha256": new.provider.policy.sha256}))
        (mixed.path / "status-policy.json").write_bytes(new.policy_raw)
        with self.assertRaises(ValueError):
            open_provider(mixed.path)
        new_raw, _ = self.read(new)
        old.provider.export(old.path / "old.json")
        old_raw = safe_read(old.path / "old.json")
        with self.assertRaises(ProfileMismatch):
            verify(old_raw, new.selection_raw, new.policy_raw, new.provider.anchor_raw)
        with self.assertRaises(ProfileMismatch):
            verify(new_raw, new.selection_raw, new.policy_raw, old.provider.anchor_raw)
        with self.assertRaises(ValueError):
            verify_legacy(new_raw, new.selection_raw, new.provider.anchor_raw)
        self.assertEqual(verify_legacy(old_raw, old.selection_raw, old.provider.anchor_raw)["outcome"],
                         "effect_observed")

    def test_new_empty_store_declared_as_a_continuation_is_refused_before_anything_is_created(self):
        old, c = self.legacy(), self.case()
        old.provider.notify(old.signed_status(sequence=2, state="revoked"))
        target = self.root / "continued"
        with self.assertRaises(ContinuationUnsupported):
            initialize(target, c.selection_raw, c.policy_raw, continues=old.path)
        self.assertFalse(target.exists())
        initialize(target, c.selection_raw, c.policy_raw)
        self.assertEqual(MigrationProvider(target).query()["status"], "not_accepted")
        with self.assertRaises(FileExistsError):
            initialize(old.path, c.selection_raw, c.policy_raw)
        self.assertEqual(Provider(old.path).query()["status"], "not_accepted")

    def test_changed_policy_or_selection_stops_the_store(self):
        c = self.case()
        self.go(c, 5)
        policy = copy.deepcopy(c.policy)
        policy["schedule"]["pq_required_from"] += 100
        (c.path / "status-policy.json").write_bytes(encode(policy))
        with self.assertRaises(ValueError):
            MigrationProvider(c.path)
        self.assertEqual(c.provider.query(), {"status": "unknown", "accepted": None, "files": None, "native": None})
        self.assertEqual(c.provider.notify(c.notice((PQ,)))["reason"], "store_unavailable")

    # ---- The separate reader recomputes; it does not trust recorded verdicts ----

    def tampered(self, c, raw, mutate, error=ValueError):
        bundle = decode(raw)
        mutate(bundle)
        with self.assertRaises(error):
            verify(encode(bundle), c.selection_raw, c.policy_raw, c.provider.anchor_raw)

    def test_reader_rejects_recorded_verdicts_that_the_originals_do_not_support(self):
        c = self.case(successor="registrar")
        notice = c.notice((PQ,), sequence=2, generated_at=BASE + 20, next_update_at=BASE + 80)
        self.held(c, self.go(c, 21, notice, self.key()), "status_key_not_authorized")
        raw, checked = self.read(c)
        self.assertEqual(checked["decision_reasons"], ["status_key_not_authorized"])

        def body(bundle, kind, index=-1):
            return [e for e in bundle["events"] if e["kind"] == kind][index]["body"]

        def claim_authorized(bundle):
            found = body(bundle, "decision")["status_assessment"]
            found["signatures"][0]["authority"] = "authorized"
            found.update(adopted=True, hold_reason=None, satisfied=[PQ])

        def claim_accepted(bundle):
            decision = body(bundle, "decision")
            decision.update(reason="accepted", output_before_acceptance=[])
            decision["status_use"] = {"adopted": True, "permits_operation": True}

        def claim_invalid(bundle):
            body(bundle, "decision")["status_assessment"]["signatures"][0].update(result="invalid", key=None)

        def claim_unsupported(bundle):
            # A provider-local tool observation must still agree with the decision built on it.
            body(bundle, "decision")["status_assessment"]["signatures"][0].update(result="unsupported", key=None)

        def other_reason(bundle):
            body(bundle, "decision")["reason"] = "status_signature_missing"

        def swap_notice(bundle):
            other = c.notice((PQ,), sequence=3, generated_at=BASE + 20, next_update_at=BASE + 80)
            body(bundle, "decision").update(pull=b64(other), pull_sha256=sha(other))

        def drop_key(bundle):
            body(bundle, "decision").update(offered_key=None, offered_key_sha256=None)

        def invent_revocation(bundle):
            bundle["status_state"]["revoked"] = True

        def invent_registration(bundle):
            bundle["registration"] = {"event_id": 3, "key": self.pq.items["successor"]["key"],
                                      "not_before": BASE, "expires_at": BASE + 3600, "payload_sha256": "0" * 64}

        for mutate in (claim_authorized, claim_accepted, claim_invalid, claim_unsupported, other_reason,
                       swap_notice, drop_key, invent_revocation, invent_registration):
            with self.subTest(mutate=mutate.__name__):
                self.tampered(c, raw, mutate)

        c.clock.value = BASE + 22
        c.register()
        self.assertEqual(self.go(c, 23, notice)["status"], "effect_observed")
        raw, checked = self.read(c)
        self.assertEqual((checked["outcome"], checked["decision_reasons"]),
                         ("effect_observed", ["status_key_not_authorized", "accepted"]))

        def unsigned_registration(bundle):
            forged = c.registration(signer="successor")
            body(bundle, "key_registration").update(statement=b64(forged), statement_sha256=sha(forged))

        def other_outcome(bundle):
            body(bundle, "key_registration")["outcome"] = "already_registered"

        def remove_registration(bundle):
            bundle["events"] = [e for e in bundle["events"] if e["kind"] != "key_registration"]
            for number, event in enumerate(bundle["events"], 1):
                event["id"] = number

        def remove_status(bundle):
            bundle["events"] = [e for e in bundle["events"] if e["kind"] != "status"]
            for number, event in enumerate(bundle["events"], 1):
                event["id"] = number

        def move_basis(bundle):
            body(bundle, "decision")["candidate_basis"] += 1

        def flip_permission(bundle):
            body(bundle, "decision")["status_use"]["permits_operation"] = False

        def overstate(bundle):
            bundle["file_bytes"] = {}

        for mutate in (unsigned_registration, other_outcome, remove_registration, remove_status, move_basis,
                       flip_permission, overstate):
            with self.subTest(mutate=mutate.__name__):
                self.tampered(c, raw, mutate)

    def test_reader_requires_initialization_and_the_matching_atomic_pull_outcome(self):
        c = self.case()
        notice = b" \n" + general(c.notice((ES,), state="suspended"))
        self.held(c, self.go(c, 5, notice, self.key("other")), "status_not_active")
        raw, _ = self.read(c)
        bundle = decode(raw)
        self.assertEqual(unb64(bundle["events"][-2]["body"]["raw"]), notice)
        for cut, valid in (("consumed", True), ("status", False)):
            partial = copy.deepcopy(bundle)
            partial["events"] = partial["events"][:record_id(raw, cut)]
            if valid:
                partial["status_state"]["sequence"] = 0
                self.assertEqual(verify(encode(partial), c.selection_raw, c.policy_raw,
                                        c.provider.anchor_raw)["outcome"], "not_accepted")
            else:
                with self.assertRaisesRegex(ValueError, "without its transaction outcome"):
                    verify(encode(partial), c.selection_raw, c.policy_raw, c.provider.anchor_raw)
        def change_offered(record):
            record["events"][-1]["body"].update(offered_key=None, offered_key_sha256=None)
        self.tampered(c, raw, change_offered)
        def wrong_flag_type(record):
            record["events"][-1]["body"]["status_use"]["adopted"] = 1
        self.tampered(c, raw, wrong_flag_type)
        clock = next(event for event in bundle["events"] if event["kind"] == "clock")
        bundle["events"] = [{**clock, "id": 1}]
        bundle["status_state"]["sequence"] = 0
        with self.assertRaisesRegex(ValueError, "missing initialization"):
            verify(encode(bundle), c.selection_raw, c.policy_raw, c.provider.anchor_raw)

    def test_same_entry_can_have_different_results_with_different_candidates(self):
        c = self.case(successor="registrar")
        raw = c.notice((PQ,))
        self.held(c, self.go(c, 21, raw, self.key("other")), "status_signature_invalid")
        self.held(c, self.go(c, 22, raw), "status_key_unknown")
        self.held(c, self.go(c, 23, raw, self.key()), "status_key_not_authorized")
        evidence, checked = self.read(c)
        self.assertTrue(checked["verified"])
        with patch("contract.OPENSSL", None), self.assertRaises(VerificationUnavailable):
            verify(evidence, c.selection_raw, c.policy_raw, c.provider.anchor_raw)

    def test_only_completed_candidate_checks_constrain_a_later_attempt(self):
        for earlier in ([], ["invalid"]):
            with self.subTest(earlier=earlier):
                c = self.case()
                raw = c.notice((PQ,), state="suspended")
                # Reaching the offered second key implies rejection by the first.
                with patch.object(sm, "pq_verify", side_effect=[*earlier, VerificationUnavailable("timeout")]):
                    self.assertEqual(self.go(c, 21, raw, self.key("other"))["status"], "unknown")
                self.held(c, self.go(c, 22, raw), "status_not_active")
                dest = c.path / "check.json"
                c.provider.export(dest)
                args = dest.read_bytes(), c.selection_raw, c.policy_raw, c.provider.anchor_raw
                if earlier:
                    with patch("contract.OPENSSL", None), \
                            self.assertRaisesRegex(ValueError, "inconsistent status signature"):
                        verify(*args)
                else:
                    with patch("contract.OPENSSL", None), self.assertRaises(VerificationUnavailable):
                        verify(*args)
                    self.assertTrue(verify(*args)["verified"])
                    # A completed reader check can contradict another row even if
                    # the tool then stops when that row itself is replayed.
                    results = ["invalid", "invalid", VerificationUnavailable("timeout")]
                    with patch.object(sm, "pq_verify", side_effect=results), \
                            self.assertRaisesRegex(ValueError, "inconsistent status signature"):
                        verify(*args)

    def test_reader_checks_the_order_of_keys_tried_before_a_tool_outage(self):
        c = self.case()
        key_a, key_b = (key_label(self.pq.items[role]["key"]) for role in ("successor", "other"))
        notice = self.pq.jws(encode(c.status_payload()), "other", STATUS_TYP, kid=key_a)
        real = sm.pq_verify

        def check(message, sig, pem):
            if pem == self.key("other"):
                raise VerificationUnavailable("timeout")
            return real(message, sig, pem)

        with patch.object(sm, "pq_verify", side_effect=check):
            self.assertEqual(self.go(c, 21, notice, self.key("other"))["status"], "unknown")
        raw, evidence = self.read(c)
        self.assertEqual(evidence["verification_unavailable"], 1)
        recorded = decode(raw)["events"][-1]["body"]["status_assessment"]["signatures"][0]
        self.assertEqual(recorded["tried"], [key_a, key_b])
        observation, = evidence["provider_tool_observations"]
        self.assertEqual([key_label(key) for key in observation["provider_tried_keys"]], [key_a, key_b])
        self.assertEqual(key_label(observation["reader_matched_key"]), key_b)
        for tried in ([], [key_b], [key_b, key_a], [key_a, key_a], [key_a, key_b, key_a]):
            def change(record):
                record["events"][-1]["body"]["status_assessment"]["signatures"][0]["tried"] = tried
            with self.subTest(tried=tried):
                self.tampered(c, raw, change)

    def test_long_hold_history_closes_before_any_effect_and_stays_exportable(self):
        c = self.case(successor="registrar")
        # Legal whitespace makes a full-sized, signed General JWS. The limit is the
        # real 2 MiB export limit, independent of the number of retries.
        notice = general(c.notice((PQ,)))
        notice = b" " * (sm.MAX_NOTICE - len(notice)) + notice
        for count in range(40):
            answer = self.go(c, 21, notice, self.key())
            if answer.get("reason") == "evidence_capacity_reached":
                break
            self.assertEqual(answer["reason"], "status_key_not_authorized")
        else:
            self.fail("bounded history continued to accept new attempts")
        self.assertGreater(count, 1)
        c.restart()
        raw, report = self.read(c)
        self.assertLessEqual(len(raw), contract.MAX)
        self.assertEqual(report["decision_reasons"], ["status_key_not_authorized"] * count)
        self.assertEqual((report["outcome"], report["history_closed"]), ("not_accepted", "evidence_capacity_reached"))
        self.assertEqual(c.register()["reason"], "evidence_capacity_reached")
        self.assertEqual(c.submit()["reason"], "evidence_capacity_reached")
        self.assertEqual(self.read(c)[0], raw)
        self.files(c, 0)

    def test_capacity_and_revocation_are_ordered_with_acceptance_and_native_io(self):
        for point, accepted, files in (("before_accept_lock", False, 0), ("after_commit", True, 8),
                                      ("after_file_1", True, 1)):
            with self.subTest(point=point):
                targets = [{"name": letter + "n" * 63 + ".txt", "text": "x" * 4096} for letter in "abcdefgh"]
                c = self.case(files=targets if files == 8 else None)
                other = MigrationProvider(c.path, clock=c.clock)
                revoked = b" " * 50000 + general(c.notice((ES,), sequence=2, state="revoked"))
                replies = []

                def fill(where):
                    if where == point:
                        replies.append(other.notify(revoked))
                        if point == "after_file_1":
                            raise RuntimeError("controlled interruption")

                c.provider.hook = fill
                limit = c.provider.fixed_bytes + 30000
                with patch.object(migration_provider, "MAX", limit):
                    result = self.go(c, 5)
                self.assertEqual(replies, [{"status": "not_stored", "reason": "evidence_capacity_reached",
                                            "next": "query"}])
                self.assertEqual(result["status"], "effect_observed" if files == 8 else "unknown")
                c.restart()
                self.assertEqual(c.submit()["reason"], "evidence_capacity_reached")
                raw, evidence = self.read(c)
                self.assertEqual((evidence["accepted"], evidence["observed_files"]), (accepted, files))
                self.assertEqual(evidence["history_closed"], c.provider.query()["history_closed"])
                self.assertFalse(evidence["status"]["revoked"])
                self.assertLessEqual(len(raw), limit)
                self.assertEqual(self.read(c)[0], raw)

    def test_registration_rolls_back_on_delete_journal_commit_contention(self):
        c = self.case(successor="registrar", journal="DELETE")
        writer = MigrationProvider(c.path, clock=c.clock, timeout=0.02)
        with c.provider.connect() as reader:
            reader.execute("BEGIN")
            self.assertIsNone(reader.execute("SELECT event_id FROM registration").fetchone())
            self.assertEqual(writer.register(c.registration(), self.key())["reason"], "store_unavailable")
        c.restart()
        self.assertEqual(self.read(c)[1]["registration"], {"registered": False, "outcomes": []})
        self.assertEqual(c.register()["status"], "registered")
        self.assertEqual(self.read(c)[1]["registration"]["outcomes"], ["registered"])

    def test_process_exit_preserves_grant_and_only_committed_pull_and_file_evidence(self):
        for point, files in (("before_commit", 0), ("after_file_1", 1)):
            with self.subTest(point=point):
                case = self.root / ("crash-" + point)
                child = subprocess.run([sys.executable, "-E", "-s", "-B", __file__, "--crash-worker",
                                        str(case), str(self.root / ("keys-" + point)), point],
                                       capture_output=True, timeout=60)
                self.assertEqual(child.returncode, 77, child.stderr.decode())
                provider = MigrationProvider(case)
                before = provider.query()
                destination = case / "export.json"
                provider.export(destination)
                report = verify(safe_read(destination), safe_read(case / "selection.json"),
                                safe_read(case / "status-policy.json"), provider.anchor_raw)
                self.assertEqual(report["registration"]["outcomes"], ["registered"])
                self.assertEqual(report["status"]["adopted_notices"], int(files > 0))
                self.assertEqual((report["accepted"], report["observed_files"]), (files > 0, files))
                self.assertEqual(provider.query(), before)

    def test_reader_uses_its_own_selection_policy_and_anchor(self):
        c, other = self.case(), self.case(overlap_rule="either")
        self.go(c, 12, c.notice(BOTH))
        raw, checked = self.read(c)
        self.assertTrue(checked["verified"])
        for selection, policy, anchor in (
                (c.selection_raw, other.policy_raw, c.provider.anchor_raw),
                (other.selection_raw, other.policy_raw, other.provider.anchor_raw),
                (c.selection_raw, c.policy_raw, other.provider.anchor_raw)):
            with self.assertRaises(ValueError):
                verify(raw, selection, policy, anchor)
        # An export that carries a more permissive policy does not make the reader adopt it.
        permissive = copy.deepcopy(c.policy)
        permissive["schedule"]["overlap_rule"] = "either"
        bundle = decode(raw)
        bundle.update(status_policy=b64(encode(permissive)), status_policy_sha256=sha(encode(permissive)))
        with self.assertRaises(ValueError):
            verify(encode(bundle), c.selection_raw, c.policy_raw, c.provider.anchor_raw)
        self.assertNotIn(b"PRIVATE KEY", raw)

    def test_history_with_both_signatures_and_a_registration_exports_and_reads_whole(self):
        c = self.case(successor="registrar", overlap_rule="either")
        c.clock.value = BASE + 12
        self.assertEqual(c.register()["status"], "registered")
        for step in range(12):
            notice = c.notice(BOTH, sequence=step + 2, state="suspended", generated_at=BASE + 12 + step,
                              next_update_at=BASE + 200)
            self.assertLessEqual(len(notice), 65536)
            self.held(c, self.go(c, 12 + step, notice, self.key()), "status_not_active")
        raw, checked = self.read(c)
        self.assertLess(len(raw), contract.MAX)
        self.assertEqual((checked["decisions"], checked["status"]["adopted_notices"], checked["status"]["sequence"]),
                         (12, 12, 13))
        notice = decode(raw)["events"][-1]["body"]
        self.assertEqual(sorted(parse_notice(unb64(notice["pull"])).entries[i].alg for i in range(2)), [ES, PQ])


def record_id(raw, kind):
    return [e["id"] for e in decode(raw)["events"] if e["kind"] == kind][-1]


class SavedOriginals(unittest.TestCase):
    """Fixed public originals: keys, signatures, and expected reader results only."""

    def test_record_links_are_independent_of_key_and_signature_availability(self):
        case = FIXTURES / "status-migration-v1/cutover-held-then-revoked"
        raw = safe_read(case / "evidence.json")
        inputs = [safe_read(case / name) for name in ("selection.json", "status-policy.json", "anchor.json")]
        with patch("contract.OPENSSL", None), self.assertRaises(VerificationUnavailable):
            verify(raw, *inputs)
        for name, change in (
            ("final pull", lambda b: b["events"][-1]["body"].update(pull_sha256="0" * 64)),
            ("final proof", lambda b: b["events"][-1]["body"].pop("proof")),
            ("final id", lambda b: b["events"][-1].update(id=len(b["events"]) - 1)),
            ("unknown event", lambda b: b["events"][-1].update(kind="unknown")),
            ("consumed", lambda b: b["events"][3]["body"].update(attempt_id=[])),
            ("decision", lambda b: b["events"][5]["body"].update(attempt_id=[])),
            ("pull binding", lambda b: b["events"][-1]["body"].update(candidate_basis=4)),
            ("store", lambda b: b["events"][0]["body"].update(store_id="other")),
            ("notice", lambda b: b["events"][-2]["body"].pop("raw")),
            ("status", lambda b: b["events"][-2]["body"].update(raw_sha256="0" * 64)),
            ("summary", lambda b: b.update(registration={})),
            ("state", lambda b: b["status_state"].update(revoked=False)),
            ("inventory", lambda b: b["observation"].update(files=[{}])),
        ):
            bundle = decode(raw)
            change(bundle)
            for tool in (None, contract.OPENSSL):
                with self.subTest(name=name, tool=tool), patch("contract.OPENSSL", tool):
                    with self.assertRaises(ValueError):
                        verify(encode(bundle), *inputs)

    def test_registration_originals_are_required_even_when_the_verifier_is_down(self):
        case = FIXTURES / "status-migration-v1/successor-registration-revocation"
        raw = safe_read(case / "evidence.json")
        inputs = [safe_read(case / name) for name in ("selection.json", "status-policy.json", "anchor.json")]
        with patch("contract.OPENSSL", None):
            for field in ("statement_sha256", "offered_key_sha256"):
                bundle = decode(raw)
                event = next(e for e in bundle["events"] if e["kind"] == "key_registration")
                event["body"][field] = "0" * 64
                with self.subTest(field=field), self.assertRaises(ValueError):
                    verify(encode(bundle), *inputs)

    def cases(self, family):
        found = sorted(p for p in (FIXTURES / family).iterdir() if p.is_dir())
        self.assertTrue(found)
        return found

    def test_saved_records_of_the_earlier_profile_read_as_before(self):
        for case in self.cases("legacy-v1"):
            with self.subTest(case=case.name):
                raw = safe_read(case / "evidence.json")
                found = verify_legacy(raw, safe_read(case / "selection.json"), safe_read(case / "anchor.json"))
                self.assertEqual(encode(found), safe_read(case / "expected.json"))
                self.assertNotIn(b"PRIVATE KEY", raw)
                with self.assertRaises(ValueError):
                    verify(raw, safe_read(case / "selection.json"), b"{}", safe_read(case / "anchor.json"))

    @needs_pq
    def test_saved_migration_records_reproduce_their_expected_results_exactly(self):
        for case in self.cases("status-migration-v1"):
            with self.subTest(case=case.name):
                raw = safe_read(case / "evidence.json")
                found = verify(raw, safe_read(case / "selection.json"), safe_read(case / "status-policy.json"),
                               safe_read(case / "anchor.json"))
                self.assertEqual(encode(found), safe_read(case / "expected.json"))
                self.assertNotIn(b"PRIVATE KEY", raw)

    def test_saved_two_signature_notice_yields_a_compact_the_earlier_profile_authenticates(self):
        case = FIXTURES / "status-migration-v1" / "overlap-both-signatures"
        selection = contract.Selection(safe_read(case / "selection.json"))
        decision = [e["body"] for e in decode(safe_read(case / "evidence.json"))["events"]
                    if e["kind"] == "decision"][0]
        dual = unb64(decision["pull"])
        self.assertEqual(parse_notice(dual).serialization, "general")
        with self.assertRaises(ValueError):
            selection.status(dual, decision["checked_at"])
        compact = legacy_compact(dual)
        # No ML-DSA-65 capability is involved: this is the unchanged ES256 reader of the earlier profile.
        verified = selection.status(compact, decision["checked_at"])
        self.assertEqual((verified.payload["state"], verified.payload["sequence"], sha(verified.signing_input)),
                         ("active", 1, [row["signing_input_sha256"] for row in
                                        decision["status_assessment"]["signatures"] if row["alg"] == ES][0]))

    def test_saved_migration_records_cover_both_signatures_and_a_registration(self):
        kinds, algorithms = set(), set()
        for case in self.cases("status-migration-v1"):
            for event in decode(safe_read(case / "evidence.json"))["events"]:
                kinds.add(event["kind"])
                found = event["body"].get("status_assessment") or event["body"].get("assessment") or {}
                algorithms.update(tuple(sorted(row["alg"] for row in found.get("signatures", []))) for _ in (0,))
        self.assertLessEqual({"key_registration", "status", "decision", "native"}, kinds)
        self.assertIn((ES, PQ), algorithms)


class CommandLine(Cases):
    def call(self, *arguments, expected=0, tool=None):
        env = dict(os.environ)
        if tool is not None:
            env["PATH"] = str(Path(tool).parent) + os.pathsep + env.get("PATH", "")
        process = subprocess.run([sys.executable, "-E", "-s", "-B", *map(str, arguments)], cwd=self.root, env=env,
                                 capture_output=True, text=True, timeout=300)
        self.assertEqual(process.returncode, expected, process.stdout + process.stderr)
        return process

    def test_continuation_is_refused_for_either_profile_and_creates_nothing(self):
        for profile in (PROFILE, MIGRATION_PROFILE):
            out = self.root / ("continued-" + profile)
            process = self.call(SAMPLE / "run_demo.py", "run", "--profile", profile, "--out", out,
                                "--continue-from", self.root / "earlier-case", expected=2)
            self.assertEqual((json.loads(process.stdout)["error"], out.exists()),
                             ("store_continuation_unsupported", False))

    def test_default_run_still_creates_stores_of_the_earlier_profile(self):
        out = self.root / "run"
        self.call(SAMPLE / "run_demo.py", "run", "--scenario", "revoked-before", "--out", out)
        self.assertEqual(sorted(decode(safe_read(out / "revoked-before/anchor.json"))),
                         ["db_dev", "db_ino", "selection_sha256", "store_id"])
        query = json.loads(self.call(SAMPLE / "run_demo.py", "query", out / "revoked-before").stdout)
        self.assertEqual(query["status"], "not_accepted")
        mismatch = json.loads(self.call(SAMPLE / "run_demo.py", "query", out / "revoked-before",
                                        "--profile", MIGRATION_PROFILE, expected=2).stdout)
        self.assertEqual((mismatch["error"], mismatch["selected_profile"], mismatch["found_profile"],
                          mismatch["retry_effect"]), ("profile_mismatch", MIGRATION_PROFILE, PROFILE, False))
        process = self.call(SAMPLE / "run_demo.py", "run", "--scenario", "overlap-both-signatures",
                            "--out", self.root / "other", expected=2)
        self.assertIn("unknown scenario", process.stderr)

    @needs_pq
    def test_new_profile_run_query_export_and_separate_reader(self):
        out = self.root / "run"
        process = self.call(SAMPLE / "run_demo.py", "run", "--profile", MIGRATION_PROFILE, "--scenario",
                            "successor-registration-active", "--out", out)
        summary = json.loads(process.stdout)
        self.assertEqual((summary["results"][0]["outcome"], summary["results"][0]["observed_files"],
                          summary["environment"]["profile"]), ("effect_observed", 2, MIGRATION_PROFILE))
        self.assertTrue(summary["test_keys_deleted"])
        self.assertEqual([p for p in out.rglob("*") if p.is_file() and b"PRIVATE KEY" in p.read_bytes()], [])
        case = out / "successor-registration-active"
        before = {p.name: p.read_bytes() for p in (case / "sandbox").iterdir()}
        self.assertEqual(json.loads(self.call(SAMPLE / "run_demo.py", "query", case).stdout)["status"],
                         "effect_observed")
        self.call(SAMPLE / "run_demo.py", "export", case, "--profile", MIGRATION_PROFILE,
                  "--out", self.root / "again.json")
        mismatch = json.loads(self.call(SAMPLE / "run_demo.py", "export", case, "--profile", PROFILE,
                                        "--out", self.root / "refused.json", expected=2).stdout)
        self.assertEqual((mismatch["error"], (self.root / "refused.json").exists()), ("profile_mismatch", False))
        portable = self.root / "portable evidence"
        portable.mkdir()
        for name in ("selection.json", "status-policy.json", "anchor.json"):
            shutil.copyfile(case / name, portable / name)
        shutil.copyfile(self.root / "again.json", portable / "evidence.json")
        reader = [SAMPLE / "read_evidence.py", portable / "evidence.json", "--selection",
                  portable / "selection.json", "--anchor", portable / "anchor.json"]
        checked = json.loads(self.call(*reader, "--policy", portable / "status-policy.json").stdout)
        self.assertEqual((checked["verified"], checked["outcome"], checked["decision_reasons"]),
                         (True, "effect_observed", ["status_key_not_authorized", "accepted"]))
        refused = json.loads(self.call(*reader, expected=2).stdout)
        self.assertEqual(refused, {"verified": False, "error": "profile_mismatch", "selected_profile": PROFILE,
                                   "evidence_profile": MIGRATION_PROFILE, "anchor_profile": MIGRATION_PROFILE})
        self.assertEqual(before, {p.name: p.read_bytes() for p in (case / "sandbox").iterdir()})

    def test_reader_reports_wrong_or_missing_policy_as_json(self):
        saved = FIXTURES / "status-migration-v1/overlap-both-signatures"
        wrong = self.case()
        for policy in (wrong.path / "status-policy.json", self.root / "absent.json"):
            result = self.call(SAMPLE / "read_evidence.py", saved / "evidence.json", "--selection",
                               saved / "selection.json", "--anchor", saved / "anchor.json",
                               "--policy", policy, expected=1)
            answer = json.loads(result.stdout)
            self.assertEqual((answer["verified"], answer["error"]), (False, "invalid_evidence_or_input"))
            self.assertEqual(result.stderr, "")

    def test_reader_refuses_a_saved_record_of_the_other_profile(self):
        old = FIXTURES / "legacy-v1" / "lost-response"
        new = FIXTURES / "status-migration-v1" / "overlap-both-signatures"
        refused = json.loads(self.call(SAMPLE / "read_evidence.py", old / "evidence.json", "--selection",
                                       old / "selection.json", "--anchor", old / "anchor.json", "--policy",
                                       new / "status-policy.json", expected=2).stdout)
        self.assertEqual((refused["error"], refused["selected_profile"], refused["evidence_profile"]),
                         ("profile_mismatch", MIGRATION_PROFILE, PROFILE))
        accepted = json.loads(self.call(SAMPLE / "read_evidence.py", old / "evidence.json", "--selection",
                                        old / "selection.json", "--anchor", old / "anchor.json").stdout)
        self.assertEqual(encode(accepted), safe_read(old / "expected.json"))


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--crash-worker":
        path, key_dir, boundary = Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
        keys = Keys(key_dir)
        case = MigrationCase(path, keys, PqKeys(key_dir), successor="registrar")
        case.clock.value = BASE + 21
        assert case.register()["status"] == "registered"
        case.deliver(case.notice((PQ,)))

        def crash(point):
            if point == boundary:
                os._exit(77)

        case.provider.hook = crash
        case.submit()
        sys.exit(78)
    unittest.main(verbosity=2)

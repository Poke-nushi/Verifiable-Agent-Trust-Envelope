"""Evidence, signer roles and portability during and after execution-key cutover."""
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from run_example import FixtureKeys
from run_pq_recovery import CutoverKeys, PqExample, run
import recovery
from receiver import Receiver
from recovery import (ACTION_PROOF, ENROLL_PROOF, GRANT, PERMIT, STATUS, Trust, decode, encode, read_journal)
import contract
from admission import evaluate
from contract import VerificationUnavailable, b64, sha, unb64
from migration_demo import one as run_status_scenario
from migration_provider import open_provider
from migration_fixture import IssuanceUnavailable, PqKeys, ml_dsa_test_capability
from predecessor import check_predecessor, predecessor_pins, verify_predecessor
from read_migration_evidence import ReaderUnsupported, read_selection, verify as verify_migration
from legacy_selection import decoded_fingerprint, known_key
from status_migration import ES, PQ, REGISTRATION_TYP, STATUS_PURPOSE, legacy_compact, parse_jws, public_key
from test_revocation import check_named_curve_generation

HERE = Path(__file__).resolve().parent
CAPABLE = ml_dsa_test_capability() == "supported"


def openssl_outage(directory, command, option, *, third="", after=None, exit_code=1):
    """Fail just one operation; all other OpenSSL commands use the installed binary."""
    tool = directory / "openssl"
    tool.write_text('#!/bin/sh\nif [ "$1" = "$FAIL_COMMAND" ] && [ "$2" = "$FAIL_OPTION" ] &&\n'
                    '   { [ -z "$FAIL_THIRD" ] || [ "$3" = "$FAIL_THIRD" ]; } &&\n'
                    '   { [ -z "$FAIL_AFTER" ] || [ -e "$FAIL_AFTER" ]; }; then\n'
                    '  exit "$FAIL_EXIT"\nfi\nexec "$REAL_OPENSSL" "$@"\n', encoding="ascii")
    tool.chmod(0o700)
    return {**os.environ, "PATH": str(directory) + os.pathsep + os.environ["PATH"],
            "REAL_OPENSSL": shutil.which("openssl"), "FAIL_COMMAND": command, "FAIL_OPTION": option,
            "FAIL_THIRD": third, "FAIL_AFTER": str(after) if after else "", "FAIL_EXIT": str(exit_code)}


class SavedRecoveryJournals(unittest.TestCase):
    def test_predecessor_can_be_loaded_before_recovery(self):
        result = subprocess.run([sys.executable, "-E", "-s", "-B", "-c",
                                 "from predecessor import verify_predecessor; import recovery"],
                                cwd=HERE, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_recovery_issuers_select_named_parameters_for_every_es256_role(self):
        with tempfile.TemporaryDirectory() as tmp:
            for issuer, directory, roles in ((FixtureKeys, Path(tmp) / "fixture", 6), (CutoverKeys, Path(tmp), 3)):
                with self.subTest(issuer=issuer.__name__):
                    with check_named_curve_generation(self, expected=roles):
                        keys = issuer(directory)
                    self.assertEqual(len(keys.items), roles)
                    fingerprints = {public_key(item["public_key"].read_bytes(), ES)["value"]
                                    for item in keys.items.values()}
                    self.assertEqual(len(fingerprints), roles)

    def test_es256_signer_timeout_and_malformed_output_are_issuance_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            keys = CutoverKeys(Path(tmp))
            with patch("contract.subprocess.run", side_effect=subprocess.TimeoutExpired("openssl", 10)):
                with self.assertRaisesRegex(IssuanceUnavailable, "ES256 signing"):
                    keys.sign({}, "runtime", ACTION_PROOF)
            for bad in (b"", b"\x30\x06\x02\x04abcd", contract.raw_to_der(bytes(64)),
                        b"\x30\x07\x02\x02\x00\x01\x02\x01\x01"):  # non-minimal first integer
                result = subprocess.CompletedProcess([], 0, stdout=bad)
                with self.subTest(der=bad), patch("run_pq_recovery.openssl", return_value=result):
                    with self.assertRaisesRegex(IssuanceUnavailable, "ES256 signing"):
                        keys.sign({}, "runtime", ACTION_PROOF)

    def test_historical_binary_keys_verify_the_same_two_signed_originals(self):
        case = HERE.parent / "post-admission-revocation-sample/fixtures/status-migration-v1/overlap-both-signatures"
        events = decode((case / "evidence.json").read_bytes())["events"]
        decision, = (event["body"] for event in events if event["kind"] == "decision")
        proof = unb64(decision["proof"])
        notice = legacy_compact(unb64(decision["pull"]))
        original = (case / "selection.json").read_bytes()
        baseline = read_selection(original)
        for ending in (b"", b"\n", b"\r\n", b"\n\n", b" \n", b"\t"):
            with self.subTest(ending=ending):
                data = decode(original)
                for role in ("runtime", "authority"):
                    field = role + "_public_pem"
                    body = b"".join(unb64(data[field]).splitlines()[1:-1])
                    data[field] = b64(unb64(body.decode("ascii")) + ending)
                binary = encode(data)
                selected = read_selection(binary)
                self.assertEqual(selected.raw, binary)
                self.assertEqual(selected.binding(), baseline.binding())
                self.assertEqual(selected.authenticate_proof(proof), baseline.authenticate_proof(proof))
                self.assertEqual(selected.authenticate_status(notice), baseline.authenticate_status(notice))
                with patch("contract.OPENSSL", None), self.assertRaises(VerificationUnavailable):
                    read_selection(binary)

    def test_internal_lengths_are_unknown_to_diagnostics_not_invalid_keys(self):
        case = HERE.parent / "post-admission-revocation-sample/fixtures/status-migration-v1/overlap-both-signatures"
        original = (case / "selection.json").read_bytes()
        data = decode(original)
        decision, = (e["body"] for e in decode((case / "evidence.json").read_bytes())["events"]
                     if e["kind"] == "decision")
        for role in ("runtime", "authority"):
            pem = unb64(data[role + "_public_pem"])
            der = unb64(b"".join(pem.splitlines()[1:-1]).decode("ascii"))
            # Extend the length of the inner AlgorithmIdentifier, not just the
            # outer SEQUENCE. The old decoder normalizes its SPKI output.
            inner = bytes((der[0], der[1] + 1, der[2], 0x81)) + der[3:]
            body = b64(inner)
            changed = ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) +
                       "\n-----END PUBLIC KEY-----\n").encode()
            raw = encode({**data, role + "_public_pem": b64(changed)})
            with self.subTest(role=role):
                historical = contract.Selection(raw)
                selected = read_selection(raw)
                self.assertEqual(selected.raw, raw)
                self.assertEqual(selected.data[role + "_public_pem"], b64(changed))
                self.assertEqual(selected.binding(), historical.binding())
                self.assertEqual(selected.authenticate_proof(unb64(decision["proof"])),
                                 historical.authenticate_proof(unb64(decision["proof"])))
                self.assertEqual(selected.authenticate_status(legacy_compact(unb64(decision["pull"]))),
                                 historical.authenticate_status(legacy_compact(unb64(decision["pull"]))))
                with self.assertRaises(ValueError):
                    public_key(changed, ES)  # New input remains strict.
                for failure, reason in ((VerificationUnavailable("timeout"), "timeout"),
                                        (ValueError("OpenSSL operation failed"), "legacy_key_encoding_unresolved")):
                    # Stop only this original's conversion; the other role is independently checked.
                    installed = decoded_fingerprint
                    def convert(key):
                        if key == changed:
                            raise failure
                        return installed(key)
                    with patch("legacy_selection.decoded_fingerprint", side_effect=convert), self.assertRaises(VerificationUnavailable) as caught:
                        read_selection(raw)
                    self.assertEqual(caught.exception.code, reason)
                self.assertEqual(read_selection(raw).binding(), historical.binding())

    def test_second_role_contradiction_precedes_first_role_decoder_outage(self):
        case = HERE.parent / "post-admission-revocation-sample/fixtures/status-migration-v1/overlap-both-signatures"
        data = decode((case / "selection.json").read_bytes())
        original = unb64(data["runtime_public_pem"])
        other = unb64(data["authority_public_pem"])
        # The diagnostic cannot interpret this runtime encoding, while the
        # independently selected authority plainly contradicts its retained pin.
        changed = {**data, "runtime_public_pem": b64(original.replace(b"\n", b"\r")),
                   "authority_spki_sha256": "sha256:" + "0" * 64}
        with patch("contract.OPENSSL", None), self.assertRaisesRegex(ValueError, "SPKI mismatch"):
            read_selection(encode(changed))
        # A mismatch determined by the real decoder also wins over the earlier outage.
        changed = {**data, "authority_public_pem": b64(original + other)}
        installed = decoded_fingerprint
        def convert(key):
            if key == original:
                raise VerificationUnavailable("timeout")
            return installed(key)
        with patch("legacy_selection.decoded_fingerprint", side_effect=convert), self.assertRaisesRegex(ValueError, "SPKI mismatch"):
            read_selection(encode(changed))

    def test_multiple_pem_blocks_never_select_a_substitute_key(self):
        case = HERE.parent / "post-admission-revocation-sample/fixtures/status-migration-v1/overlap-both-signatures"
        selected = decode((case / "selection.json").read_bytes())
        original = unb64(selected["runtime_public_pem"])
        invalid = b"-----BEGIN PUBLIC KEY-----\nYWJj\n-----END PUBLIC KEY-----\n"
        other = unb64(selected["authority_public_pem"])
        for first in (invalid, other):
            raw = encode({**selected, "runtime_public_pem": b64(first + original)})
            with self.subTest(first=first[:30]), patch("contract.OPENSSL", None):
                with self.assertRaises(VerificationUnavailable):
                    read_selection(raw)
        # The installed decoder selects the first valid key. A matching later
        # key must not rescue a mismatch with the receiver's original pin.
        with self.assertRaisesRegex(ValueError, "SPKI mismatch"):
            read_selection(encode({**selected, "runtime_public_pem": b64(other + original)}))

    def test_opaque_keys_require_the_historical_decoder_to_establish_a_contradiction(self):
        case = HERE.parent / "post-admission-revocation-sample/fixtures/status-migration-v1/overlap-both-signatures"
        selected = decode((case / "selection.json").read_bytes())
        invalid = b"-----BEGIN PUBLIC KEY-----\nYWJj\n-----END PUBLIC KEY-----\n"
        other = unb64(selected["authority_public_pem"])
        empty_sequence = invalid.replace(b"YWJj", b"MAA=")
        truncated = invalid.split(b"-----END")[0]
        der = unb64(b"".join(other.splitlines()[1:-1]).decode("ascii"))
        pinned = unb64(selected["runtime_public_pem"])
        pinned_der = unb64(b"".join(pinned.splitlines()[1:-1]).decode("ascii"))
        long_form = der[:1] + b"\x81" + der[1:]
        cases = {
            "two invalid": invalid * 2,
            "one wrong": invalid + other,
            "two wrong": other * 2,
            "annotated": b"Notes\n" + invalid * 2 + b"End of notes\n",
            "missing footer": truncated + invalid,
            "non-base64": invalid.replace(b"YWJj", b"???") + invalid,
            "empty sequence": empty_sequence * 2,
            "invalid point and suffix": der[:-64] + bytes(64) + b"extra",
            "wrong key and suffix": der + b"\n# archived\n",
            "long length, wrong key": long_form,
            "long length, bad point": long_form[:-64] + bytes(64),
            "long length, empty sequence": b"\x30\x81\x00" + pinned_der[2:],
            "wrong key with suffix inside PEM": invalid.replace(b"YWJj", b64(der + b"\0").encode()),
        }
        # These encodings fall outside the diagnostic's closed domain. Compare
        # against the frozen historical decoder, not a list of guessed formats.
        # OpenSSL and LibreSSL differ on which of these originals they decode.
        for name, keys in cases.items():
            raw = encode({**selected, "runtime_public_pem": b64(keys)})
            try:
                fingerprint = contract.spki(keys)
            except ValueError as exc:
                self.assertEqual(str(exc), "OpenSSL operation failed")
                fingerprint = None
            with self.subTest(name=name, stage="healthy"):
                if fingerprint is not None:
                    self.assertNotEqual(fingerprint, selected["runtime_spki_sha256"])
                    with self.assertRaisesRegex(ValueError, "SPKI mismatch"):
                        read_selection(raw)
                else:
                    with self.assertRaises(VerificationUnavailable) as caught:
                        read_selection(raw)
                    self.assertEqual(caught.exception.code, "legacy_key_encoding_unresolved")
            with self.subTest(name=name, stage="missing"), patch("contract.OPENSSL", None):
                with self.assertRaises(VerificationUnavailable) as caught:
                    read_selection(raw)
                self.assertEqual(caught.exception.code, "executable_missing")

    def test_ambiguous_legacy_input_cannot_be_replaced_by_a_matching_block(self):
        case = HERE.parent / "post-admission-revocation-sample/fixtures/status-migration-v1/overlap-both-signatures"
        selected = decode((case / "selection.json").read_bytes())
        pem = unb64(selected["runtime_public_pem"])
        der = unb64(b"".join(pem.splitlines()[1:-1]).decode("ascii"))
        bad = b"-----BEGIN PUBLIC KEY-----\nMAA=\n-----END PUBLIC KEY-----\n"
        long_form = der[:1] + b"\x81" + der[1:]
        wrapped = bad.replace(b"MAA=", b64(long_form).encode())
        with_suffix = bad.replace(b"MAA=", b64(der + b"\0").encode())
        # These originals can be read by some OpenSSL builds. A decoder that
        # reads plain PEM but cannot read these bytes has not verified a key.
        installed = decoded_fingerprint

        def only_plain(key):
            if key == original:
                raise ValueError("OpenSSL operation failed")
            return installed(key)

        for original in (bad + pem, b"Notes\n" + bad + pem, der + b"\n# note\n", der + bad,
                         long_form, wrapped, bad + wrapped, with_suffix, bad + with_suffix):
            raw = encode({**selected, "runtime_public_pem": b64(original)})
            with self.subTest(length=len(original)), patch("legacy_selection.decoded_fingerprint", side_effect=only_plain):
                with self.assertRaises(VerificationUnavailable):
                    read_selection(raw)
            with self.subTest(length=len(original), tool="missing"), patch("contract.OPENSSL", None):
                with self.assertRaises(VerificationUnavailable):
                    read_selection(raw)

    def test_opaque_bytes_after_der_are_left_to_the_installed_decoder(self):
        case = HERE.parent / "post-admission-revocation-sample/fixtures/status-migration-v1/overlap-both-signatures"
        selected = decode((case / "selection.json").read_bytes())
        pem = unb64(selected["runtime_public_pem"])
        der = unb64(b"".join(pem.splitlines()[1:-1]).decode("ascii"))
        for tail in (b"\0", b"\n# archived\n", unb64(selected["authority_public_pem"])):
            raw = encode({**selected, "runtime_public_pem": b64(der + tail)})
            failure = VerificationUnavailable("timeout")
            with self.subTest(tail=tail[:10]), patch("legacy_selection.decoded_fingerprint", side_effect=failure) as convert:
                with self.assertRaises(VerificationUnavailable):
                    read_selection(raw)
                self.assertEqual(convert.call_args_list[0].args, (der + tail,))
                self.assertEqual(convert.call_count, 2)  # Check the other role for independent contradictions.

    def test_original_allow_with_empty_validity_window_is_invalid_even_during_outage(self):
        case = HERE / "fixtures/pq-before-recovery/cutover"
        originals = decode((case / "before-recovery.jsonl").read_bytes())["input"]["predecessor"]
        selected = decode(unb64(decode(unb64(originals["evidence"]))["selection"]))
        auth = selected["authorization"]
        permit = decode(unb64(auth["permit"]))
        issued = evaluate(decode(unb64(auth["original"])), permit, selected["policy"],
                          resource=selected["resource"], permit_uri=selected["permit_uri"],
                          evaluated_at=permit["expires_at"])
        self.assertEqual(decode(issued.receipt)["decision"]["outcome"], "allow")
        selected["authorization"] = {k: b64(getattr(issued, k)) for k in auth}
        for tool in (contract.OPENSSL, None):
            with self.subTest(tool=tool), patch("contract.OPENSSL", tool):
                with self.assertRaisesRegex(ValueError, "empty admission validity window"):
                    read_selection(encode(selected))

    def test_repinned_invalid_policy_and_wrong_scope_precede_verifier_outage(self):
        case = HERE / "fixtures/pq-before-recovery/cutover"
        recovery = decode((case / "selection.json").read_bytes())
        originals = decode((case / "before-recovery.jsonl").read_bytes())["input"]["predecessor"]
        bundle = decode(unb64(originals["evidence"]))
        selected, policy = unb64(bundle["selection"]), decode(unb64(bundle["status_policy"]))
        anchor = decode(unb64(originals["anchor"]))
        with patch("contract.OPENSSL", None), self.assertRaises(VerificationUnavailable):
            verify_predecessor(recovery, originals)
        for tool in (contract.OPENSSL, None):
            with self.subTest(tool=tool), patch("contract.OPENSSL", tool):
                with self.assertRaisesRegex(ValueError, "predecessor belongs"):
                    verify_predecessor({**recovery, "receiver": "other"}, originals)
                for section, field, value, error in (
                    ("schedule", "overlap_from", policy["schedule"]["pq_required_from"], "migration schedule"),
                    ("predecessor", "expires_at", policy["predecessor"]["not_before"], "empty key period"),
                    ("successor", "key", {**policy["successor"]["key"], "value": "0" * 64}, "successor key"),
                ):
                    changed = deepcopy(policy)
                    changed[section][field] = value
                    raw = encode(changed)
                    pinned = {"status_policy_sha256": sha(raw)}
                    evidence = encode({**bundle, **pinned, "status_policy": b64(raw)})
                    with self.subTest(section=section), self.assertRaisesRegex(ValueError, error):
                        verify_migration(evidence, selected, raw, encode({**anchor, **pinned}))

    def test_legacy_key_conversion_outage_can_be_retried_on_the_same_journal(self):
        case = HERE / "fixtures" / "pq-before-recovery" / "cutover"
        command = [sys.executable, "-E", "-s", "-B", HERE / "read_journal.py", "before-recovery.jsonl",
                   "--selection", "selection.json", "--checkpoint", "before-recovery.checkpoint.json"]
        for tool, option, third, code in (("pkey", "-pubin", "", 1), ("pkey", "-pubin", "", 0),
                                           ("dgst", "-sha256", "-verify", 0)):
            with self.subTest(tool=tool, code=code), tempfile.TemporaryDirectory() as tmp:
                env = openssl_outage(Path(tmp), tool, option, third=third, exit_code=code)
                failed = subprocess.run(command, cwd=case, env=env, capture_output=True)
                self.assertEqual(failed.returncode, 2, failed.stderr or failed.stdout)
                self.assertEqual(json.loads(failed.stdout), {"verified": False, "error": "verification_unavailable",
                                                            "reason": "process_failed"})
        restored = subprocess.run(command, cwd=case, capture_output=True)
        self.assertEqual(restored.returncode, 0 if CAPABLE else 2, restored.stderr or restored.stdout)
        if CAPABLE:
            self.assertTrue(json.loads(restored.stdout)["verified"])
        else:
            self.assertEqual(json.loads(restored.stdout)["error"], "algorithm_unsupported")

    def test_same_signed_status_cannot_be_both_active_and_invalid(self):
        case = HERE / "fixtures" / "recovery-comparison" / "refused"
        trust = Trust((case / "receiver" / "selection.json").read_bytes())
        events = list(map(decode, (case / "provider" / "journal.jsonl").read_bytes().splitlines()))
        first, second = events[10], events[14]
        self.assertEqual(first["input"], second["input"])
        for event in (first, second):
            with self.subTest(index=event["index"]), patch.dict(event["result"], outcome="status_invalid"):
                # Use only the opening and these lookups so no subsequent
                # request or unrelated decision can explain a rejection.
                rows = [events[0], first, second]
                raw = encode(rows[0]) + b"\n"
                for i, row in enumerate(rows[1:], 2):
                    raw += encode({**row, "index": i, "result": {**row["result"], "event": i}}) + b"\n"
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "journal"
                    path.write_bytes(raw)
                    with patch("recovery.signed", side_effect=AssertionError("unexpected verifier call")):
                        with self.assertRaisesRegex(ValueError, "inconsistent status|recorded decision"):
                            read_journal(path, trust, recovery.checkpoint(trust, 3, sha(raw)))

    def test_historical_pem_line_endings_survive_verifier_outages(self):
        case = HERE.parent / "post-admission-revocation-sample/fixtures/status-migration-v1/overlap-both-signatures"
        selected = decode((case / "selection.json").read_bytes())
        for role in ("runtime", "authority"):
            field = role + "_public_pem"
            pem = unb64(selected[field])
            header, first, second, footer = pem.splitlines()
            cases = {
                "final CR": pem.rstrip(b"\n") + b"\r",
                "header CR space": pem.replace(header, header + b"\r "),
                "footer CR tab": pem.replace(footer, footer + b"\r\t"),
                "body CR": pem.replace(first + b"\n" + second, first + b"\r" + second),
                "line end controls": pem.replace(first, first + b"\v\f"),
                "line end NUL": pem.replace(first, first + b"\0note"),
                "later block": b"-----BEGIN PUBLIC KEY-----\nYWJj\n-----END PUBLIC KEY-----\n" + pem.rstrip(b"\n") + b"\r",
            }
            for name, original in cases.items():
                raw = encode({**selected, field: b64(original)})
                with self.subTest(role=role, form=name, failure="missing"), patch("contract.OPENSSL", None):
                    with self.assertRaises(VerificationUnavailable) as caught:
                        read_selection(raw)
                    self.assertEqual(caught.exception.code, "executable_missing")
                with self.subTest(role=role, form=name, failure="timeout"):
                    with patch("contract.openssl", side_effect=VerificationUnavailable("timeout")):
                        with self.assertRaises(VerificationUnavailable) as caught:
                            read_selection(raw)
                    self.assertEqual(caught.exception.code, "timeout")

    def test_invalid_legacy_inputs_stay_invalid_during_conversion_outage(self):
        sample = HERE.parent / "post-admission-revocation-sample"
        case = sample / "fixtures" / "status-migration-v1" / "overlap-both-signatures"
        selected = decode((case / "selection.json").read_bytes())
        pem = unb64(selected["authority_public_pem"])
        header, first, second, footer = pem.splitlines()
        blank_line = b"\n".join((header, first, b"", second, footer, b""))
        other_key = b"Legacy status authority\n" + unb64(selected["runtime_public_pem"])
        unresolved = {
            "unreadable": {"authority_public_pem": b64(b"invalid key")},
            "unfinished": {"authority_public_pem": b64(b"Notes\n-----BEGIN PUBLIC KEY-----\n")},
            "empty body line": {"authority_public_pem": b64(blank_line)},
            "bare CR": {"authority_public_pem": b64(pem.replace(b"\n", b"\r"))},
            "form feed": {"authority_public_pem": b64(pem.replace(first, b"\f" + first))},
            "interior control": {"authority_public_pem": b64(pem.replace(first, first[:8] + b"\v" + first[8:]))},
            "truncated first line": {"authority_public_pem": b64(pem.replace(first, first[:8] + b"\0" + first[8:]))},
        }
        contradictions = {
            "other key": {"authority_public_pem": b64(other_key)},
            "wrong fingerprint": {"authority_spki_sha256": "sha256:" + "0" * 64},
            "malformed authorization": {"authorization": "missing"},
            "record array": {"authorization": {**selected["authorization"], "record": b64(b"[]")}},
            "missing evaluation time": {"authorization": {**selected["authorization"], "record": b64(b"{}")}},
            "wrong operation": {"authorization": {**selected["authorization"], "effective": b64(b"{}")}},
        }
        # Keep the original negative inputs. Separate inability to decode their
        # armor from a contradiction in a selected key or the authorization.
        for name, change in contradictions.items():
            raw = encode({**selected, **change})
            for tool in (contract.OPENSSL, None):
                with self.subTest(name=name, tool=tool), patch("contract.OPENSSL", tool):
                    with self.assertRaises(ValueError):
                        read_selection(raw)
        for name, change in unresolved.items():
            raw = encode({**selected, **change})
            for tool in (contract.OPENSSL, None):
                with self.subTest(name=name, tool=tool), patch("contract.OPENSSL", tool):
                    with self.assertRaises(VerificationUnavailable):
                        read_selection(raw)

    def test_malformed_pinned_predecessor_is_invalid_before_open(self):
        case = HERE / "fixtures/pq-before-recovery/cutover"
        selection = decode((case / "selection.json").read_bytes())
        opened = decode((case / "before-recovery.jsonl").read_bytes())
        originals = opened["input"]["predecessor"]
        bundle = decode(unb64(originals["evidence"]))
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "receiver"
            for bad in ([], {}, {"selection": bundle["selection"]}, {"status_policy": bundle["status_policy"]}):
                raw = encode(bad)
                selection["predecessor"]["evidence_sha256"] = sha(raw)
                trust = Trust(encode(selection))
                with self.subTest(fields=list(bad)), self.assertRaisesRegex(ValueError, "predecessor export"):
                    Receiver.create(destination, trust, predecessor={**originals, "evidence": b64(raw)})
                self.assertFalse(destination.exists())

    def test_incomplete_cutover_export_is_an_input_error_before_store_creation(self):
        case = HERE / "fixtures/pq-before-recovery/cutover"
        selection = decode((case / "selection.json").read_bytes())
        originals = decode((case / "before-recovery.jsonl").read_bytes())["input"]["predecessor"]
        bundle = decode(unb64(originals["evidence"]))

        def body(export, kind):
            return next(e["body"] for e in export["events"] if e["kind"] == kind)

        with tempfile.TemporaryDirectory() as tmp, patch("contract.OPENSSL", None):
            destination = Path(tmp) / "receiver"
            for name, change in (
                ("acceptance", lambda b: b.pop("acceptance")),
                ("event", lambda b: b["events"].append(None)),
                ("kind", lambda b: b["events"][-1].pop("kind")),
                ("attempt", lambda b: body(b, "consumed").update(attempt_id=[])),
                ("final attempt", lambda b: b["events"][-1]["body"].update(attempt_id=[])),
                ("final number", lambda b: b["events"][-1].update(id=len(b["events"]) - 1)),
                ("final proof", lambda b: b["events"][-1]["body"].update(proof_sha256="0" * 64)),
                ("final pull", lambda b: b["events"][-1]["body"].update(pull_sha256="0" * 64)),
                ("first notice", lambda b: body(b, "status").pop("raw")),
                ("store", lambda b: body(b, "initialized").update(store_id="other")),
                ("unknown event", lambda b: b["events"][1].update(kind="other")),
                ("registration", lambda b: b.update(registration={})),
                ("assessment", lambda b: body(b, "status").update(assessment=None)),
                ("notice", lambda b: body(b, "status")["assessment"].update(notice=None)),
                ("signature list", lambda b: body(b, "status")["assessment"].update(signatures=None)),
                ("sequence", lambda b: body(b, "status")["assessment"]["notice"].pop("sequence")),
            ):
                changed = deepcopy(bundle)
                change(changed)
                raw = encode(changed)
                selection["predecessor"]["evidence_sha256"] = sha(raw)
                submitted = {**originals, "evidence": b64(raw)}
                with self.subTest(field=name):
                    with self.assertRaises(ValueError):
                        check_predecessor(selection, submitted)
                    with self.assertRaises(ValueError):
                        verify_predecessor(selection, submitted)
                    with self.assertRaises(ValueError):
                        Receiver.create(destination, Trust(encode(selection)), predecessor=submitted)
                    self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_post_cutover_receiver_rejects_unsorted_policy_before_verification(self):
        case = HERE / "fixtures/pq-before-recovery/post-cutover"
        selection = decode((case / "selection.json").read_bytes())
        selection["policy"]["allowed_output_names"].reverse()
        with tempfile.TemporaryDirectory() as tmp, patch("contract.OPENSSL", None):
            with self.assertRaisesRegex(ValueError, "receiver policy.*allowed_output_names"):
                Receiver.create(Path(tmp) / "store", Trust(encode(selection)))
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_cutover_limits_events_before_delegating_to_the_migration_reader(self):
        case = HERE / "fixtures/pq-before-recovery/cutover"
        selection = decode((case / "selection.json").read_bytes())
        originals = decode((case / "before-recovery.jsonl").read_bytes())["input"]["predecessor"]
        bundle = decode(unb64(originals["evidence"]))
        # Even if the earlier reader learns new events, this importer's scope stays fixed.
        with patch("predecessor.check_inputs", side_effect=AssertionError("unexpected structural replay")), \
                patch("predecessor.verify", side_effect=AssertionError("unexpected signature replay")):
            for kind in ("future_event", "key_registration", "registration_summary"):
                changed = deepcopy(bundle)
                if kind == "registration_summary":
                    changed["registration"] = {}
                else:
                    changed["events"].append({"id": len(changed["events"]) + 1, "kind": kind, "body": {}})
                raw = encode(changed)
                selection["predecessor"]["evidence_sha256"] = sha(raw)
                for reader in (check_predecessor, verify_predecessor):
                    with self.subTest(kind=kind, reader=reader.__name__), self.assertRaises(ValueError):
                        reader(selection, {**originals, "evidence": b64(raw)})

    @unittest.skipUnless(CAPABLE, "requires migration signature replay")
    def test_cutover_requires_verified_replay_without_any_registration(self):
        case = HERE / "fixtures/pq-before-recovery/cutover"
        selection = decode((case / "selection.json").read_bytes())
        originals = decode((case / "before-recovery.jsonl").read_bytes())["input"]["predecessor"]
        raw = unb64(originals["evidence"])
        bundle = decode(raw)
        verified = verify_migration(raw, unb64(bundle["selection"]), unb64(bundle["status_policy"]),
                                    unb64(originals["anchor"]))
        for changes in ({"verified": False}, {"raw_sha256": "0" * 64}, {"registration": None},
                        {"registration": {"registered": True, "outcomes": []}},
                        {"registration": {"registered": 0, "outcomes": []}},
                        {"registration": {"registered": False, "outcomes": ["refused"]}}):
            with self.subTest(changes=changes), patch("predecessor.verify", return_value={**verified, **changes}):
                with self.assertRaises(ValueError):
                    verify_predecessor(selection, originals)
        conditional = check_predecessor(selection, originals)
        self.assertEqual(conditional["verification"], "structure_only")
        self.assertEqual(verify_predecessor(selection, originals), {**conditional, "verification": "verified_replay"})

    def test_structural_predecessor_cannot_open_a_store_or_complete_replay(self):
        case = HERE / "fixtures/pq-before-recovery/cutover"
        trust = Trust((case / "selection.json").read_bytes())
        path = case / "before-recovery.jsonl"
        opened = decode(path.read_bytes())
        originals = opened["input"]["predecessor"]
        pin = decode((case / "before-recovery.checkpoint.json").read_bytes())
        for failure in (ReaderUnsupported(PQ), VerificationUnavailable("timeout")):
            with self.subTest(failure=failure), patch("recovery.verify_predecessor", side_effect=failure):
                replay = recovery._JournalReplay(trust)
                replay.check(opened)
                self.assertEqual(replay.predecessor["verification"], "structure_only")
                with self.assertRaises(type(failure)):
                    replay.finish()
        with tempfile.TemporaryDirectory() as tmp, patch("recovery.verify_predecessor", check_predecessor):
            destination = Path(tmp) / "receiver"
            with self.assertRaisesRegex(ValueError, "predecessor"):
                Receiver.create(destination, trust, predecessor=originals, clock=lambda: opened["at"])
            self.assertFalse(destination.exists())
            with self.assertRaisesRegex(ValueError, "predecessor"):
                read_journal(path, trust, pin)

    def test_export_input_errors_precede_verifier_failure(self):
        fixtures = HERE / "fixtures/pq-before-recovery"
        opened = decode((fixtures / "cutover/before-recovery.jsonl").read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = root / "export.json"
            original.write_bytes(unb64(opened["input"]["predecessor"]["evidence"]))
            changed = root / "changed.json"
            changed.write_bytes(original.read_bytes() + b"\n")
            stopped = openssl_outage(root, "pkeyutl", "-verify")
            for scenario, export in (("cutover", root / "missing"), ("cutover", changed),
                                     ("post-cutover", original), ("cutover", original)):
                command = [sys.executable, "-E", "-s", "-B", HERE / "read_journal.py", "before-recovery.jsonl",
                           "--selection", "selection.json", "--checkpoint", "before-recovery.checkpoint.json",
                           "--migration-export", export]
                with self.subTest(scenario=scenario, export=export.name):
                    result = subprocess.run(command, cwd=fixtures / scenario, env=stopped, capture_output=True)
                    report = json.loads(result.stdout)
                    self.assertFalse(report["verified"])
                    self.assertEqual((result.returncode, report["error"]), (1, "invalid_input_or_history"))
                    if scenario == "cutover" and export == original:
                        self.assertIn("registered replacement", report["detail"])
                        # Without an explicit comparison, the prefix has no missing input.
                        prefix = subprocess.run(command[:-2], cwd=fixtures / scenario, env=stopped, capture_output=True)
                        self.assertEqual((prefix.returncode, decode(prefix.stdout)["error"]),
                                         (2, "verification_unavailable"))

    def test_inconsistent_earlier_checkpoint_is_rejected_before_replay(self):
        case = HERE / "fixtures/pq-before-recovery/cutover"
        pin = decode((case / "before-recovery.checkpoint.json").read_bytes())
        trust = Trust((case / "selection.json").read_bytes())
        for changes in ({"events": pin["events"] + 1}, {"journal_sha256": "0" * 64}):
            with self.subTest(changes=changes), patch("recovery.signed", side_effect=AssertionError):
                with self.assertRaisesRegex(ValueError, "previously retained"):
                    read_journal(case / "before-recovery.jsonl", trust, pin, earlier={**pin, **changes})

    def test_explicit_null_is_rejected_even_when_pq_verification_cannot_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            previous = Path(tmp) / "earlier.json"
            previous.write_bytes(b"null\n")
            for scenario in ("cutover", "post-cutover"):
                case = HERE / "fixtures/pq-before-recovery" / scenario
                command = [sys.executable, "-E", "-s", "-B", HERE / "read_journal.py", "before-recovery.jsonl",
                           "--selection", "selection.json", "--checkpoint", "before-recovery.checkpoint.json",
                           "--earlier-checkpoint", previous]
                with self.subTest(scenario=scenario):
                    result = subprocess.run(command, cwd=case, env={**os.environ, "PATH": tmp}, capture_output=True)
                    self.assertEqual(result.returncode, 1, result.stderr or result.stdout)
                    self.assertEqual(decode(result.stdout)["error"], "invalid_input_or_history")

    def test_damaged_journal_or_prefix_is_rejected_before_verification(self):
        case = HERE / "fixtures/pq-before-recovery/post-cutover"
        pin = decode((case / "before-recovery.checkpoint.json").read_bytes())
        trust = Trust((case / "selection.json").read_bytes())
        raw = (case / "before-recovery.jsonl").read_bytes()
        earlier = {**pin, "events": 1, "journal_sha256": "0" * 64}
        with tempfile.TemporaryDirectory() as tmp, patch("recovery.signed", side_effect=AssertionError):
            path = Path(tmp) / "journal"
            for name, history, prefix in (("missing event", raw.rsplit(b"\n", 2)[0] + b"\n", None),
                                          ("missing newline", raw[:-1], None),
                                          ("extra byte", raw[:-1] + b" \n", None),
                                          ("wrong prefix", raw, earlier)):
                path.write_bytes(history)
                with self.subTest(name=name), self.assertRaises(ValueError):
                    read_journal(path, trust, pin, earlier=prefix)

    def test_repinned_later_malformed_event_precedes_signature_outage(self):
        case = HERE / "fixtures/pq-before-recovery/post-cutover"
        lines = (case / "before-recovery.jsonl").read_bytes().splitlines()
        last = decode(lines[-1])
        lines[-1] = encode({**last, "input": []})
        raw = b"\n".join(lines) + b"\n"
        pin = {**decode((case / "before-recovery.checkpoint.json").read_bytes()), "journal_sha256": sha(raw)}
        trust = Trust((case / "selection.json").read_bytes())
        with tempfile.TemporaryDirectory() as tmp, patch("contract.OPENSSL", None):
            path = Path(tmp) / "journal"
            path.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "invalid event envelope"):
                read_journal(path, trust, pin)

    def test_format_two_operation_limit_is_checked_before_signature_replay(self):
        case = HERE / "fixtures/recovery-comparison/refused"
        events = [decode(line) for line in (case / "provider/journal.jsonl").read_bytes().splitlines()]
        accepted, = [e for e in events if e["result"].get("outcome") == "accepted"]
        operation = {}
        for _ in range(32):
            operation = {"child": operation}
        accepted["input"]["operation"] = operation
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            journal, checkpoint = root / "journal.jsonl", root / "checkpoint.json"
            raw = b"".join(encode(event) + b"\n" for event in events)
            journal.write_bytes(raw)
            pin = decode((case / "receiver/journal.checkpoint.json").read_bytes())
            checkpoint.write_bytes(encode({**pin, "journal_sha256": sha(raw)}))
            for path in (os.environ["PATH"], tmp):
                with self.subTest(path=path):
                    result = subprocess.run([sys.executable, "-E", "-s", "-B", HERE / "read_journal.py", journal,
                                             "--selection", case / "receiver/selection.json", "--checkpoint", checkpoint],
                                            env={**os.environ, "PATH": path}, capture_output=True)
                    self.assertEqual(result.returncode, 1, result.stderr or result.stdout)
                    self.assertIn("JSON nesting", decode(result.stdout)["detail"])

    def test_cutover_opening_and_restart_checks_precede_predecessor_verification(self):
        case = HERE / "fixtures/pq-before-recovery/cutover"
        trust = Trust((case / "selection.json").read_bytes())
        opened = decode((case / "before-recovery.jsonl").read_bytes())
        pin = decode((case / "before-recovery.checkpoint.json").read_bytes())
        original = opened["input"]
        restarted = {**original, "boot": "00000000-0000-4000-8000-000000000001"}
        del restarted["predecessor"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            journal, checkpoint = root / "journal", root / "checkpoint"
            command = [sys.executable, "-E", "-s", "-B", HERE / "read_journal.py", journal,
                       "--selection", case / "selection.json", "--checkpoint", checkpoint]

            def check(events, expected, *, keep_pin=False):
                raw = b"".join(encode(event) + b"\n" for event in events)
                journal.write_bytes(raw)
                chosen = pin if keep_pin else {**pin, "events": len(events), "journal_sha256": sha(raw)}
                checkpoint.write_bytes(encode(chosen))
                for path, code in zip((os.environ["PATH"], tmp), expected):
                    result = subprocess.run(command, env={**os.environ, "PATH": path}, capture_output=True)
                    self.assertEqual(result.returncode, code, result.stderr or result.stdout)
                    report = decode(result.stdout)
                    self.assertIs(report["verified"], code == 0)
                    if code == 1:
                        self.assertEqual(report["error"], "invalid_input_or_history")

            restart = {**opened, "index": 2, "input": restarted}
            check([opened, restart], (0 if CAPABLE else 2, 2))
            wrong = {**opened, "input": {**original, "context": "0" * 64}}
            check([wrong], (1, 1), keep_pin=True)
            for name, events in (
                ("context", [wrong]),
                ("extra field", [{**opened, "input": {**original, "extra": False}}]),
                ("nonce", [{**opened, "input": {**original, "boot": "invalid"}}]),
                ("result", [{**opened, "result": {"outcome": "refused"}}]),
                ("reused boot", [opened, {**restart, "input": {**restarted, "boot": original["boot"]}}]),
                ("changed store", [opened, {**restart, "input": {**restarted, "store_id": restarted["boot"]}}]),
                ("repeated import", [opened, {**restart, "input": {**original, "boot": restarted["boot"]}}]),
            ):
                with self.subTest(name=name):
                    check(events, (1, 1))

    def test_cutover_open_time_and_status_count_can_reject_before_key_verification(self):
        case = HERE / "fixtures/pq-before-recovery/cutover"
        selection = decode((case / "selection.json").read_bytes())
        opened = decode((case / "before-recovery.jsonl").read_bytes())
        originals = opened["input"]["predecessor"]
        bundle = decode(unb64(originals["evidence"]))
        with patch("predecessor.verify", side_effect=AssertionError("unexpected verifier call")):
            with self.assertRaisesRegex(ValueError, "before predecessor"):
                verify_predecessor(selection, originals, opened_at=0)
            bundle["events"] = [e for e in bundle["events"] if e["kind"] != "status"]
            raw = encode(bundle)
            selection["predecessor"]["evidence_sha256"] = sha(raw)
            with self.assertRaisesRegex(ValueError, "two adopted status pulls"):
                verify_predecessor(selection, {**originals, "evidence": b64(raw)})

    def test_later_links_and_receipt_originals_are_checked_before_signatures(self):
        vectors = HERE / "fixtures/recovery-comparison"
        for name in ("cutover", "refused"):
            case = vectors / name
            trust = Trust((case / "receiver/selection.json").read_bytes())
            pin = decode((case / "receiver/journal.checkpoint.json").read_bytes())
            earlier = decode((case / "receiver/before-recovery.checkpoint.json").read_bytes())
            events = [decode(line) for line in (case / "provider/journal.jsonl").read_bytes().splitlines()]
            attempts = [e for e in events if e["kind"] == "submit"]
            first, = [e for e in attempts if e["result"]["outcome"] == "accepted"]
            retry = next(e for e in attempts if e["result"]["outcome"] == "operation_already_accepted")
            effect, = [e for e in events if e["kind"] == "effect"]
            registration, = [e for e in events if e["result"].get("outcome") == "replacement_registered"]
            challenge = next(e for e in events if e["kind"] == "challenge" and
                             e["input"]["boot"] != events[0]["input"]["boot"])
            self.assertNotEqual(first["result"]["receipt_sha256"], retry["result"]["receipt_sha256"])
            with tempfile.TemporaryDirectory() as tmp, patch("contract.OPENSSL", None):
                path = Path(tmp) / "journal"
                for event, side, field, value in (
                    (challenge, "input", "boot", events[0]["input"]["boot"]),
                    (challenge, "input", "nonce", None),
                    (challenge, "result", "context", "0" * 64),
                    (registration, "input", "nonce", first["input"]["nonce"]),
                    (registration, "input", "status_event", registration["index"] - 2),
                    (registration, "input", "status_event", True),
                    (registration, "input", "status_event", None),
                    (first, "result", "admission_receipt", retry["result"]["admission_receipt"]),
                    (retry, "result", "receipt_sha256", first["result"]["receipt_sha256"]),
                    (effect, "input", "operation_key", []),
                    (effect, "input", "receipt_sha256", retry["result"]["receipt_sha256"]),
                    (effect, "input", "file_bytes", {}),
                ):
                    with self.subTest(case=name, index=event["index"], field=field, value_type=type(value)):
                        self.assertGreater(event["index"], earlier["events"])
                        with patch.dict(event[side], {field: value}):
                            raw = b"".join(encode(row) + b"\n" for row in events)
                        path.write_bytes(raw)
                        updated = {**pin, "journal_sha256": sha(raw)}
                        with self.assertRaises(ValueError):
                            read_journal(path, trust, updated, earlier=earlier)

    def test_conditional_replay_recomputes_results_even_when_their_digests_agree(self):
        for name in ("cutover", "refused", "accepted-unknown"):
            case = HERE / "fixtures/recovery-comparison" / name
            trust = Trust((case / "receiver/selection.json").read_bytes())
            pin = decode((case / "receiver/journal.checkpoint.json").read_bytes())
            events = [decode(line) for line in (case / "provider/journal.jsonl").read_bytes().splitlines()]
            registration, = [e for e in events if e["result"].get("outcome") == "replacement_registered"]
            first, = [e for e in events if e["result"].get("outcome") == "accepted"]
            retry = next(e for e in events if e["result"].get("outcome") == "operation_already_accepted")
            observation = events[registration["input"]["status_event"] - 1]
            substitutions = [
                (registration, {"revocation_sha256": "0" * 64}),
                (observation, {"outcome": "key_suspended"}),
                (events[first["index"] - 2], {"outcome": "key_revoked"}),
                (retry, {k: first["result"][k] for k in ("admission_receipt", "receipt_sha256")}),
                (retry, {"outcome": "unrecognized"}),
            ]
            if name == "cutover":
                mismatch, = [e for e in events if e["result"].get("outcome") == "predecessor_operation_mismatch"]
                substitutions.append((mismatch, {"expected_operation_sha256": "0" * 64}))
            with tempfile.TemporaryDirectory() as tmp, patch("contract.subprocess.run", side_effect=AssertionError):
                path = Path(tmp) / "history"
                for event, changes in substitutions:
                    with self.subTest(case=name, event=event["index"], fields=list(changes)):
                        with patch.dict(event["result"], changes):
                            raw = b"".join(encode(row) + b"\n" for row in events)
                        path.write_bytes(raw)
                        with self.assertRaisesRegex(ValueError, "decision differs"):
                            read_journal(path, trust, {**pin, "journal_sha256": sha(raw)})

    def test_effect_is_optional_but_must_immediately_follow_format_two_acceptance(self):
        case = HERE / "fixtures/recovery-comparison/refused"
        trust = Trust((case / "receiver/selection.json").read_bytes())
        events = [decode(line) for line in (case / "provider/journal.jsonl").read_bytes().splitlines()]
        effect, = [e for e in events if e["kind"] == "effect"]
        before, restart = events[:effect["index"] - 1], events[effect["index"]]
        self.assertEqual((restart["kind"], restart["at"]), ("open", effect["at"]))
        key = effect["input"]["operation_key"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history"
            for delayed in (False, True):
                changed = before + [{**restart, "index": effect["index"]}]
                if delayed:
                    changed.append({**effect, "index": restart["index"]})
                raw = b"".join(encode(row) + b"\n" for row in changed)
                path.write_bytes(raw)
                pin = recovery.checkpoint(trust, len(changed), sha(raw))
                if delayed:
                    with patch("contract.subprocess.run", side_effect=AssertionError):
                        with self.assertRaisesRegex(ValueError, "immediately"):
                            read_journal(path, trust, pin)
                elif CAPABLE:
                    report = read_journal(path, trust, pin)
                    self.assertEqual(report["operations"][key]["outcome"], "accepted_effect_unknown")
                else:
                    with self.assertRaises(ReaderUnsupported):
                        read_journal(path, trust, pin)

    def test_later_signature_contradiction_takes_precedence_over_an_earlier_outage(self):
        case = HERE / "fixtures/recovery-comparison/refused"
        trust = Trust((case / "receiver/selection.json").read_bytes())
        pin = decode((case / "receiver/journal.checkpoint.json").read_bytes())
        journal = case / "provider/journal.jsonl"
        events = [decode(line) for line in journal.read_bytes().splitlines()]
        proof = next(e["input"]["proof"] for e in events if e["result"].get("outcome") == "accepted")

        def arithmetic(raw, pem, purpose, alg):
            if raw == proof:
                return None  # The independent runtime-key check completed and failed.
            raise VerificationUnavailable("timeout")

        with patch("recovery.signed", side_effect=arithmetic):
            with self.assertRaisesRegex(ValueError, "decision differs"):
                read_journal(journal, trust, pin)
        with patch("recovery.signed", side_effect=VerificationUnavailable("timeout")):
            with self.assertRaises(VerificationUnavailable):
                read_journal(journal, trust, pin)

    def test_replayed_bytes_must_still_match_the_checkpoint_after_preflight(self):
        case = HERE / "fixtures/journal-v1"
        pin = decode((case / "snapshot.json").read_bytes())["checkpoints"]["complete"]
        trust = Trust((case / "selection.json").read_bytes())
        raw = (case / "journal.jsonl").read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "journal"
            path.write_bytes(raw)

            replay = recovery._JournalReplay

            def change_file(selection):
                # Preserve event semantics and count while changing the bytes on disk.
                path.write_bytes(raw[:-1] + b" \n")
                return replay(selection)

            with patch("recovery._JournalReplay", side_effect=change_file):
                with self.assertRaisesRegex(ValueError, "history differs from selected checkpoint"):
                    read_journal(path, trust, pin)

    def test_distinguish_a_decoder_rejection_from_a_transient_failure(self):
        case = HERE.parent / "post-admission-revocation-sample/fixtures/status-migration-v1/overlap-both-signatures"
        selected = decode((case / "selection.json").read_bytes())
        annotated = b"Archived key\n" + unb64(selected["runtime_public_pem"])
        selected["runtime_public_pem"] = b64(annotated)
        raw, installed = encode(selected), decoded_fingerprint

        def convert(pem):
            nonlocal failures
            if failures and pem == annotated:
                failures -= 1
                raise ValueError("OpenSSL operation failed")
            return installed(pem)

        # Even repeated failure on an annotated original, with a working plain
        # control, cannot establish that the original encoding is invalid.
        with patch("legacy_selection.decoded_fingerprint", convert):
            for failures in (2, 1):
                with self.assertRaises(VerificationUnavailable):
                    read_selection(raw)
        self.assertEqual(read_selection(raw).raw, raw)

    def test_wrong_receiver_inputs_take_precedence_over_a_conversion_outage(self):
        sample = HERE.parent / "post-admission-revocation-sample"
        case = sample / "fixtures" / "status-migration-v1" / "overlap-both-signatures"
        other = case.parent / "outage-before-offered-key"
        with tempfile.TemporaryDirectory() as tmp:
            env = openssl_outage(Path(tmp), "pkey", "-pubin")
            names = ("evidence.json", "anchor.json", "status-policy.json", "selection.json")
            for different in (None, *names):
                with self.subTest(different=different):
                    evidence, anchor, policy, selection = [(other if n == different else case) / n for n in names]
                    result = subprocess.run([sys.executable, "-E", "-s", "-B", sample / "sample/read_evidence.py",
                                             evidence, "--anchor", anchor, "--policy", policy, "--selection", selection],
                                            env=env, capture_output=True)
                    self.assertEqual(result.returncode, 1 if different else 2, result.stderr or result.stdout)
                    report = json.loads(result.stdout)
                    self.assertFalse(report["verified"])
                    self.assertEqual(report["error"], "invalid_evidence_or_input" if different
                                     else "reader_verification_unavailable")

    def test_read_signed_checkpoints_with_the_installed_verifier(self):
        for case, count, algorithm, revocation in (
            ("cutover", 1, ES, "12f18053780f52e37304017d393e1fa2f4ca416f22b6becd16872c71cb34db52"),
            ("post-cutover", 6, PQ, "4fe6681a32c208a6a77f711cfdd59970c2b56108787491e96ccbb9db37a7a0fc"),
        ):
            with self.subTest(case=case):
                directory = HERE / "fixtures" / "pq-before-recovery" / case
                command = [sys.executable, "-E", "-s", "-B", HERE / "read_journal.py", "before-recovery.jsonl",
                           "--selection", "selection.json", "--checkpoint", "before-recovery.checkpoint.json"]
                result = subprocess.run(command, cwd=directory, capture_output=True)
                self.assertEqual(result.returncode, 0 if CAPABLE else 2, result.stderr or result.stdout)
                report = json.loads(result.stdout)
                if not CAPABLE:
                    self.assertEqual(report, {"verified": False, "error": "algorithm_unsupported", "algorithm": PQ})
                    continue
                self.assertTrue(report["verified"])
                self.assertEqual(report["events"], count)
                generation, = report["generations"]
                self.assertEqual((generation["algorithm"], generation["revocation_sha256"]), (algorithm, revocation))
                if case == "cutover":
                    self.assertEqual(report["predecessor"]["verification"], "verified_replay")
                    self.assertEqual(report["predecessor"]["decision_reasons"], ["revoked", "revoked"])
                    self.assertEqual(report["operations"], {})
                else:
                    self.assertEqual(report["operations"]["historical-work"]["outcome"], "effect_observed")


class UnsupportedRecovery(unittest.TestCase):
    @unittest.skipIf(CAPABLE, "requires OpenSSL without ML-DSA-65")
    def test_no_classical_fallback_or_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            for scenario in ("cutover", "post-cutover"):
                path = Path(tmp) / scenario
                result = subprocess.run([sys.executable, "-E", "-s", "-B", HERE / "run_pq_recovery.py",
                                         scenario, "--out", path], capture_output=True)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(json.loads(result.stdout), {"error": "algorithm_unsupported", "algorithm": PQ})
                self.assertFalse(path.exists())


@unittest.skipUnless(CAPABLE, "requires OpenSSL with ML-DSA-65")
class RecoveryJournals(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.runs = {case: run(cls.root / case, case) for case in ("cutover", "post-cutover")}

    def test_history_with_annotated_legacy_keys_is_retryable(self):
        self._check_legacy_key_history(
            lambda pem: b"Archived public key\r\n" + pem.replace(b"\n", b"\r\n") + b"End of archived key\r\n")

    def test_transferred_history_with_binary_legacy_keys_is_retryable(self):
        self._check_legacy_key_history(lambda pem: unb64(b"".join(pem.splitlines()[1:-1]).decode("ascii")) + b"\n\n")

    def test_transferred_history_preserves_mixed_pem_line_endings(self):
        def archived(pem):
            header, first, second, footer = pem.splitlines()
            return header + b"\r \n" + first + b"\r" + second + b"\n" + footer + b"\r"

        self._check_legacy_key_history(archived)

    def test_transferred_history_with_inner_lengths_is_retryable(self):
        def archived(pem):
            der = unb64(b"".join(pem.splitlines()[1:-1]).decode("ascii"))
            body = b64(bytes((der[0], der[1] + 1, der[2], 0x81)) + der[3:])
            return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) +
                    "\n-----END PUBLIC KEY-----\n").encode()
        self._check_legacy_key_history(archived)

    def _check_legacy_key_history(self, transform):
        archived = {}

        def archived_keys(directory):
            keys = CutoverKeys(directory)
            for role in ("runtime", "authority"):
                public_key = keys.items[role]["public_key"]
                archived[role] = transform(public_key.read_bytes())
                public_key.write_bytes(archived[role])
            return keys

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case = root / "cutover"
            with patch("run_pq_recovery.CutoverKeys", archived_keys):
                expected = run(case, "cutover")["replay"]
            self.assertTrue(expected["verified"])
            original = (case / "status-migration/selection.json").read_bytes()
            legacy = decode(original)
            for role, raw in archived.items():
                self.assertEqual(unb64(legacy[role + "_public_pem"]), raw)
            current = decode((case / "selection.json").read_bytes())
            self.assertEqual(current["predecessor"]["selection_sha256"], sha(original))
            self.assertEqual("sha256:" + expected["generations"][0]["runtime_key"], legacy["runtime_spki_sha256"])
            command = [sys.executable, "-E", "-s", "-B", HERE / "read_journal.py", "journal.jsonl",
                       "--selection", "selection.json", "--checkpoint", "journal.checkpoint.json",
                       "--earlier-checkpoint", "before-recovery.checkpoint.json"]
            env = openssl_outage(root, "pkey", "-pubin")
            recipient = root / "separate recipient"
            recipient.mkdir()
            for name in ("journal.jsonl", "selection.json", "journal.checkpoint.json", "before-recovery.checkpoint.json"):
                shutil.copyfile(case / name, recipient / name)
            reason = "process_failed" if known_key(archived["runtime"]) else "legacy_key_encoding_unresolved"
            unavailable = {"verified": False, "error": "verification_unavailable", "reason": reason}
            for stage, environment, code, report in (("healthy", None, 0, expected), ("outage", env, 2, unavailable),
                                                      ("restored", None, 0, expected)):
                with self.subTest(stage=stage):
                    result = subprocess.run(command, cwd=recipient, env=environment, capture_output=True)
                    self.assertEqual(result.returncode, code, result.stderr or result.stdout)
                    self.assertEqual(json.loads(result.stdout), report)

    def test_crypto_failures_during_cutover_stop_before_recovery_and_return_json(self):
        command = [sys.executable, "-E", "-s", "-B", HERE / "run_pq_recovery.py", "cutover", "--out"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for stage, cmd, option, third in (
                ("missing key file", "genpkey", "-algorithm", PQ),
                ("key conversion", "pkey", "-pubin", ""),
                ("ES verification", "dgst", "-sha256", "-verify"),
                ("PQ verification", "pkeyutl", "-verify", ""),
            ):
                partial = root / stage
                creation = cmd == "genpkey"
                env = openssl_outage(root, cmd, option, third=third, exit_code=0 if creation else 1,
                                     after=None if creation else partial / "status-migration")
                with self.subTest(stage=stage):
                    failed = subprocess.run([*command, partial], env=env, capture_output=True)
                    self.assertEqual(failed.returncode, 2, failed.stderr or failed.stdout)
                    self.assertEqual(decode(failed.stdout)["error"], "local_crypto_unavailable")
                    self.assertNotIn(b"Traceback", failed.stderr)
                    self.assertFalse((partial / "RESULT.json").exists())
                    self.assertFalse((partial / "receiver").exists())
                    self.assertFalse(list(partial.rglob("sandbox/*/*")))

    def test_ml_dsa_signing_io_failure_is_not_an_invalid_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            keys = PqKeys(Path(tmp), ("successor",))
            with patch.object(Path, "write_bytes", side_effect=OSError("cannot stage signing input")):
                with self.assertRaisesRegex(IssuanceUnavailable, "ML-DSA-65 signing"):
                    keys.sign(b"test", "successor")

    def test_signing_outage_returns_json_and_a_fresh_run_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = openssl_outage(root, "pkeyutl", "-sign")
            for case in ("cutover", "post-cutover"):
                with self.subTest(case=case):
                    command = [sys.executable, "-E", "-s", "-B", HERE / "run_pq_recovery.py", case, "--out"]
                    partial = root / case
                    failed = subprocess.run([*command, partial], env=env, capture_output=True)
                    self.assertEqual(failed.returncode, 2, failed.stderr or failed.stdout)
                    self.assertEqual(json.loads(failed.stdout), {"error": "local_crypto_unavailable",
                                                                "detail": "ML-DSA-65 signing is unavailable"})
                    self.assertFalse((partial / "RESULT.json").exists())
                    fresh = root / (case + "-retry")
                    restored = subprocess.run([*command, fresh], capture_output=True)
                    self.assertEqual(restored.returncode, 0, restored.stderr or restored.stdout)
                    self.assertTrue(json.loads((fresh / "RESULT.json").read_bytes())["replay"]["verified"])

    def test_es256_issuance_failure_before_and_after_migration(self):
        command = [sys.executable, "-E", "-s", "-B", HERE / "run_pq_recovery.py", "cutover", "--out"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for stage in ("key generation", "migration", "recovery"):
                partial = root / stage
                checkpoint = partial / "before-recovery.checkpoint.json"
                if stage == "key generation":
                    env = openssl_outage(root, "genpkey", "-algorithm", third="EC")
                else:
                    env = openssl_outage(root, "dgst", "-sha256", third="-sign",
                                         after=checkpoint if stage == "recovery" else None)
                with self.subTest(stage=stage):
                    failed = subprocess.run([*command, partial], env=env, capture_output=True)
                    self.assertEqual(failed.returncode, 2, failed.stderr or failed.stdout)
                    operation = "key generation" if stage == "key generation" else "signing"
                    self.assertEqual(json.loads(failed.stdout), {"error": "local_crypto_unavailable",
                                                                 "detail": f"ES256 {operation} is unavailable"})
                    self.assertNotIn(b"Traceback", failed.stderr)
                    self.assertEqual(checkpoint.exists(), stage == "recovery")
                    self.assertFalse((partial / "RESULT.json").exists())
                    self.assertFalse(list(partial.rglob("sandbox/*/*")))
            restored = subprocess.run([*command, root / "fresh"], capture_output=True)
            self.assertEqual(restored.returncode, 0, restored.stderr or restored.stdout)
            report = json.loads(restored.stdout)
            self.assertEqual(report["steps"]["old_key_after_restart"], "key_revoked")
            self.assertTrue(report["replay"]["verified"])

    def test_migrated_action_and_revocation_are_the_originals(self):
        path = self.root / "cutover"
        source = decode((path / "status-migration/evidence.json").read_bytes())
        report = self.runs["cutover"]["replay"]
        evidence = report["predecessor"]
        self.assertEqual(evidence["verification"], "verified_replay")
        self.assertEqual(evidence["evidence_sha256"], sha((path / "status-migration/evidence.json").read_bytes()))
        self.assertEqual(source["store_id"], evidence["store_id"])
        self.assertEqual(source["observation"]["files"], [])
        notices = [e["body"] for e in source["events"] if e["kind"] == "status"]
        self.assertEqual([n["assessment"]["satisfied"] for n in notices], [[ES], [PQ]])
        revocation = sha(unb64(notices[0]["raw"]))
        selected = decode(unb64(source["selection"]))
        original = unb64(selected["authorization"]["effective"])
        op = decode(original)
        self.assertEqual(evidence["operation_sha256"], sha(original))
        self.assertEqual(evidence["admission_sha256"], sha(unb64(selected["authorization"]["receipt"])))
        old, new = report["generations"]
        self.assertEqual((old["runtime_key"], old["revocation_sha256"], old["algorithm"]),
                         (selected["runtime_spki_sha256"].removeprefix("sha256:"), revocation, ES))
        events = [decode(line) for line in (path / "journal.jsonl").read_bytes().splitlines()]
        registered = next(e for e in events if e["result"].get("outcome") == "replacement_registered")
        grant = parse_jws(registered["input"]["grant"].encode(), GRANT)
        self.assertEqual((grant.payload["revocation_sha256"], grant.payload["replacement_key"]),
                         (revocation, new["runtime_key"]))
        accepted = [e for e in events if e["result"].get("outcome") == "accepted"]
        self.assertEqual([e["input"]["operation"] for e in accepted], [op])
        resumed = report["operations"][op["operation_key"]]
        self.assertEqual(resumed["operation_sha256"], sha(encode(accepted[0]["input"]["operation"])))
        self.assertEqual(resumed["operation_sha256"], evidence["operation_sha256"])
        self.assertEqual(resumed["outcome"], "effect_observed")
        self.assertEqual(new["registration_status_evidence"], "verified_active")

    def test_reader_compares_retained_migration_original_with_registered_grant(self):
        path = self.root / "cutover"
        source = path / "status-migration" / "evidence.json"
        command = [sys.executable, "-E", "-s", "-B", HERE / "read_journal.py", path / "journal.jsonl",
                   "--selection", path / "selection.json", "--checkpoint", path / "journal.checkpoint.json",
                   "--earlier-checkpoint", path / "before-recovery.checkpoint.json", "--migration-export"]
        result = subprocess.run([*command, source], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        events = decode(source.read_bytes())["events"]
        revoked = next(e["body"] for e in events if e["kind"] == "status")
        digest = sha(unb64(revoked["raw"]))
        self.assertEqual(json.loads(result.stdout)["cutover_revocation"],
                         {"notice_sha256": digest, "approved_revocation_sha256": digest})
        other = self.root / "different-export.json"
        other.write_bytes(source.read_bytes() + b"\n")
        refused = subprocess.run([*command, other], capture_output=True)
        self.assertEqual(refused.returncode, 1)
        self.assertEqual(json.loads(refused.stdout)["detail"], "different migration export")
        with self.assertRaisesRegex(ValueError, "registered replacement"):
            read_journal(path / "before-recovery.jsonl", Trust((path / "selection.json").read_bytes()),
                         decode((path / "before-recovery.checkpoint.json").read_bytes()), migration_export=source)

    def test_algorithms_of_actual_signed_inputs(self):
        for case in self.runs:
            events = [decode(line) for line in (self.root / case / "journal.jsonl").read_bytes().splitlines()]
            selected = decode((self.root / case / "selection.json").read_bytes())
            initial_alg = ES if case == "cutover" else PQ
            self.assertEqual([g["algorithm"] for g in self.runs[case]["replay"]["generations"]], [initial_alg, PQ])
            seen = set()
            for event in events:
                data = event["input"]
                for field, purpose in (("grant", GRANT), ("permit", PERMIT), ("status", STATUS), ("proof", None)):
                    if not data.get(field):
                        continue
                    alg = PQ
                    if field == "proof":
                        purpose = ENROLL_PROOF if event["kind"] == "recover" else ACTION_PROOF
                        signed_by_old_key = (data["public_key"] == selected["initial_key"] or
                                             event["result"].get("outcome") == "replacement_possession_invalid")
                        if signed_by_old_key:
                            alg = initial_alg
                    message = parse_jws(data[field].encode(), purpose, general=False)
                    self.assertEqual(message.entries[0].alg, alg)
                    seen.add(purpose)
            self.assertEqual(seen, {GRANT, PERMIT, STATUS, ENROLL_PROOF, ACTION_PROOF})

    def test_offline_reader_needs_only_four_copied_files(self):
        with tempfile.TemporaryDirectory(prefix="vate copied journals ") as tmp:
            for case, result in self.runs.items():
                target = Path(tmp) / case
                target.mkdir()
                for name in ("journal.jsonl", "selection.json", "journal.checkpoint.json",
                             "before-recovery.checkpoint.json"):
                    shutil.copyfile(self.root / case / name, target / name)
                command = [sys.executable, "-E", "-s", "-B", HERE / "read_journal.py", "journal.jsonl",
                           "--selection", "selection.json", "--checkpoint", "journal.checkpoint.json",
                           "--earlier-checkpoint", "before-recovery.checkpoint.json"]
                saved = subprocess.run(command, cwd=target, capture_output=True)
                self.assertEqual(saved.returncode, 0, saved.stderr or saved.stdout)
                self.assertEqual(json.loads(saved.stdout), result["replay"])
                other = "cutover" if case == "post-cutover" else "post-cutover"
                other_pin = self.root / other / "before-recovery.checkpoint.json"
                refused = subprocess.run([*command[:-1], other_pin], cwd=target, capture_output=True)
                self.assertEqual(refused.returncode, 1)
                self.assertFalse(json.loads(refused.stdout)["verified"])

    def test_predecessor_is_required_and_bound_to_receiver_inputs(self):
        path = self.root / "cutover"
        selected = decode((path / "selection.json").read_bytes())
        with (path / "journal.jsonl").open("rb") as stream:
            event = decode(stream.readline())
        originals = event["input"]["predecessor"]
        now = event["at"]
        empty = self.root / "unopened"
        for name in selected["predecessor"]:
            pins = {**selected["predecessor"], name: "0" * 64}
            with self.subTest(pin=name), self.assertRaisesRegex(ValueError, "different predecessor"):
                Receiver.create(empty, Trust(encode({**selected, "predecessor": pins})),
                                predecessor=originals, clock=lambda: now)
            self.assertFalse(empty.exists())
        previous = decode((path / "status-migration/selection.json").read_bytes())
        other_key = unb64(previous["authority_public_pem"]).decode("ascii")
        swapped = {"status_authority": selected["permit_authority"], "permit_authority": selected["status_authority"]}
        for changes in ({"receiver": "other-receiver"}, {"initial_key": other_key}, swapped):
            with self.subTest(field=next(iter(changes))), self.assertRaisesRegex(ValueError, "predecessor|cutover"):
                Receiver.create(empty, Trust(encode({**selected, **changes})), predecessor=originals, clock=lambda: now)
        with self.assertRaisesRegex(ValueError, "predecessor"):
            Receiver.create(empty, Trust(encode(selected)), clock=lambda: now)
        with self.assertRaisesRegex(ValueError, "before predecessor"):
            Receiver.create(empty, Trust(encode(selected)), predecessor=originals, clock=lambda: now - 100)
        self.assertFalse(empty.exists())

    def test_preselected_signer_declines_registration_without_changing_the_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            example = PqExample(root, root, "cutover")
            source = root / "status-migration"
            provider = open_provider(source, clock=example.clock)
            before = (source / "evidence.json").read_bytes()

            # A signed request cannot enable registration under the preselected policy.
            keys = PqKeys(root, roles=("registrar", "alternate"))
            offered = keys.items["alternate"]
            claims = {**provider.policy.registration_scope(), "purpose": STATUS_PURPOSE, "successor": offered["key"],
                      "not_before": example.clock(), "expires_at": example.clock() + 60}
            statement = keys.jws(encode(claims), "registrar", REGISTRATION_TYP)
            self.assertEqual(provider.register(statement, offered["public_pem"]),
                             {"status": "declined", "reason": "registration_not_enabled"})

            provider.export(root / "after.json")
            after = (root / "after.json").read_bytes()
            self.assertEqual(after, before)
            originals = {"evidence": b64(after), "anchor": b64((source / "anchor.json").read_bytes())}
            report = verify_predecessor(example.trust.data, originals)
            self.assertEqual(report["verification"], "verified_replay")

    def test_unused_challenge_and_consumed_unfinished_attempt_at_cutover(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            example = PqExample(root, root, "cutover")
            source = root / "status-migration"
            provider = open_provider(source, clock=example.clock)
            ticket = provider.challenge()
            anchor = (source / "anchor.json").read_bytes()

            def selected(name):
                path = root / name
                provider.export(path)
                raw = path.read_bytes()
                report = verify_migration(raw, (source / "selection.json").read_bytes(),
                                          (source / "status-policy.json").read_bytes(), anchor)
                self.assertEqual(report["outcome"], "not_accepted")
                self.assertEqual(report["decision_reasons"], ["revoked", "revoked"])
                data = example.trust.data
                data["predecessor"]["evidence_sha256"] = sha(raw)
                return Trust(encode(data)), {"evidence": b64(raw), "anchor": b64(anchor)}

            trust, originals = selected("unused.json")
            self.assertEqual(verify_predecessor(trust.data, originals)["decision_reasons"], ["revoked", "revoked"])

            def stop(point):
                if point == "after_pull":
                    raise OSError("interrupted before decision")

            provider.hook = stop
            proof = example.es.sign(dict(provider.selection.binding(), attempt_id=ticket["attempt_id"],
                                         nonce=ticket["nonce"], issued_at=example.clock(),
                                         expires_at=example.clock() + 60), "runtime", contract.PROOF_TYP)
            self.assertEqual(provider.submit(ticket["attempt_id"], proof)["status"], "unknown")
            provider = open_provider(source, clock=example.clock)
            trust, originals = selected("interrupted.json")
            destination = root / "another-receiver"
            with patch("predecessor.verify", side_effect=AssertionError("ineligible predecessor reached verifier")):
                with self.assertRaisesRegex(ValueError, "two refusals and no effects"):
                    Receiver.create(destination, trust, predecessor=originals, clock=example.clock)
            self.assertFalse(destination.exists())

    def test_other_verified_migration_histories_cannot_start_recovery(self):
        cases = (
            ("accepted-before-revocation", "effect_observed", 2, ["accepted", "already_accepted"]),
            ("partial-effect-then-revocation", "unknown", 1, ["accepted", "already_accepted"]),
            ("cutover-held-then-revoked", "not_accepted", 0, ["status_signature_missing", "revoked"]),
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            example = PqExample(root, root, "cutover")
            for scenario, outcome, file_count, reasons in cases:
                with self.subTest(scenario=scenario):
                    path = root / scenario
                    source = run_status_scenario(path, example.es, example.pq, scenario)
                    report = decode((path / "RESULT.json").read_bytes())["reader"]
                    self.assertTrue(report["verified"])
                    self.assertTrue(report["status"]["revoked"])
                    self.assertEqual((report["outcome"], report["observed_files"], report["decision_reasons"]),
                                     (outcome, file_count, reasons))

                    anchor = (path / "anchor.json").read_bytes()
                    pins = predecessor_pins((path / "selection.json").read_bytes(),
                                            (path / "status-policy.json").read_bytes(), anchor, source["export_sha256"])
                    trust = Trust(encode({**example.trust.data, "predecessor": pins}))
                    originals = {"evidence": b64((path / "evidence.json").read_bytes()), "anchor": b64(anchor)}
                    destination = root / (scenario + "-receiver")
                    with self.assertRaisesRegex(ValueError, "two refusals and no effects"):
                        Receiver.create(destination, trust, predecessor=originals, clock=example.clock)
                    self.assertFalse(destination.exists())
                    with patch("predecessor.verify", side_effect=AssertionError("ineligible predecessor reached verifier")):
                        with self.assertRaisesRegex(ValueError, "two refusals and no effects"):
                            verify_predecessor(trust.data, originals)

    def test_opening_failure_leaves_store_name_available(self):
        fixture = HERE / "fixtures" / "pq-before-recovery" / "cutover"
        trust = Trust((fixture / "selection.json").read_bytes())
        opened = decode((fixture / "before-recovery.jsonl").read_bytes())
        previous = opened["input"]["predecessor"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "store"
            with patch("recovery.verify_predecessor", side_effect=VerificationUnavailable("timeout")):
                with self.assertRaises(VerificationUnavailable):
                    Receiver.create(root, trust, predecessor=previous)
            self.assertEqual(list(Path(tmp).iterdir()), [])
            with self.assertRaisesRegex(ValueError, "before predecessor"):
                Receiver.create(root, trust, predecessor=previous, clock=lambda: 0)
            self.assertEqual(list(Path(tmp).iterdir()), [])
            receiver = Receiver.create(root, trust, predecessor=previous, clock=lambda: opened["at"])
            journal = Path(tmp) / "recovered.jsonl"
            report = read_journal(journal, trust, receiver.export(journal))
            self.assertEqual(report["events"], 1)
            self.assertEqual(report["predecessor"]["decision_reasons"], ["revoked", "revoked"])

    def test_pinned_export_still_requires_original_decisions(self):
        path = self.root / "cutover"
        selected = decode((path / "selection.json").read_bytes())
        raw = decode((path / "status-migration/evidence.json").read_bytes())
        raw["status_state"]["revoked"] = False
        changed = encode(raw)
        selected["predecessor"]["evidence_sha256"] = sha(changed)
        originals = {"evidence": b64(changed), "anchor": b64((path / "status-migration/anchor.json").read_bytes())}
        with self.assertRaisesRegex(ValueError, "status summary"):
            Receiver.create(self.root / "unverified", Trust(encode(selected)), predecessor=originals)

    def test_matching_checkpoint_cannot_erase_the_predecessor(self):
        path = self.root / "cutover"
        lines = (path / "journal.jsonl").read_bytes().splitlines(keepends=True)
        event = decode(lines[0])
        del event["input"]["predecessor"]
        changed = encode(event) + b"\n" + b"".join(lines[1:])
        journal = self.root / "missing-source.jsonl"
        journal.write_bytes(changed)
        pin = decode((path / "journal.checkpoint.json").read_bytes())
        with self.assertRaisesRegex(ValueError, "fields"):
            read_journal(journal, Trust((path / "selection.json").read_bytes()), {**pin, "journal_sha256": sha(changed)})


@unittest.skipUnless(CAPABLE, "requires OpenSSL with ML-DSA-65")
class SignerSelection(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.e = PqExample(root, root, "cutover")
        before, pin = self.e.export("previous")
        rev = read_journal(before, self.e.trust, pin)["generations"][0]["revocation_sha256"]
        self.grant = self.e.approve_replacement(rev)
        self.e.publish_status("replacement", "active", 1)

    def test_changed_file_under_imported_id_is_refused_but_separate_work_can_proceed(self):
        e = self.e
        self.assertEqual(e.enroll(self.grant)["outcome"], "replacement_registered")
        revised = deepcopy(e.operation)
        revised["target"]["files"][0]["text"] = "修正した内容\n"
        refused = e.submit("replacement", revised)
        self.assertEqual(refused, {"outcome": "predecessor_operation_mismatch",
                                   "expected_operation_sha256": sha(encode(e.operation)),
                                   "submitted_operation_sha256": sha(encode(revised))})
        sandbox = e.receiver.root / "sandbox"
        self.assertEqual(list(sandbox.iterdir()), [])
        path, refused_pin = e.export("after-refusal")
        self.assertEqual(read_journal(path, e.trust, refused_pin)["operations"], {})

        e.restart()
        separate = {**revised, "operation_key": "separate-work"}
        self.assertEqual(e.submit("replacement", separate)["outcome"], "effect_observed")
        self.assertFalse((sandbox / e.operation["operation_key"]).exists())
        first = e.submit("replacement", e.operation)
        self.assertEqual(first["outcome"], "effect_observed")
        changed = e.submit("replacement", revised)
        self.assertEqual(changed["outcome"], "operation_already_accepted")
        self.assertEqual(changed["first_receipt_sha256"], first["receipt_sha256"])
        self.assertNotEqual(changed["receipt_sha256"], first["receipt_sha256"])
        path, pin = e.export("after-resumption")
        report = read_journal(path, e.trust, pin, earlier=refused_pin)
        self.assertEqual(set(report["operations"]), {"separate-work", e.operation["operation_key"]})
        accepted = report["operations"][e.operation["operation_key"]]
        self.assertEqual(accepted["receipt_sha256"], changed["first_receipt_sha256"])
        self.assertEqual(accepted["operation_sha256"], report["predecessor"]["operation_sha256"])
        self.assertNotEqual(accepted["operation_sha256"], sha(encode(revised)))
        for op in (separate, e.operation):
            first = op["target"]["files"][0]
            self.assertEqual((sandbox / op["operation_key"] / first["name"]).read_bytes(), first["text"].encode())

    def test_issuer_role_algorithm_and_key_must_all_match(self):
        e = self.e
        claims = parse_jws(self.grant.encode(), GRANT).payload
        old_curve = e.es.sign(claims, "authority", GRANT).decode()
        for grant in (old_curve, e.sign(claims, "permit", GRANT)):
            self.assertEqual(e.enroll(grant)["outcome"], "recovery_approval_invalid")
        self.assertEqual(e.enroll(self.grant, signer="permit")["outcome"], "replacement_possession_invalid")
        candidate = e.es.items["untrusted"]["public_key"].read_text("ascii")
        nonce = e.receiver.challenge("recovery")["nonce"]
        self.assertEqual(e.receiver.recover(nonce, self.grant, candidate, "")["outcome"], "replacement_key_ineligible")
        self.assertEqual(e.enroll(self.grant)["outcome"], "replacement_registered")
        ticket = e.receiver.challenge("operation")
        permit = e.action_permit(ticket, "replacement", e.operation)
        claims = parse_jws(permit.encode(), PERMIT).payload
        refused = e.receiver.submit(*e.submit_input(ticket, "replacement", e.operation,
                                                    e.es.sign(claims, "authority", PERMIT).decode()))
        self.assertEqual(refused["outcome"], "action_permit_invalid")
        self.assertEqual(list((e.receiver.root / "sandbox").iterdir()), [])

    def test_verification_outage_cannot_register_or_write(self):
        e = self.e
        args = e.enrollment_input(e.receiver.challenge("recovery"), self.grant)
        with patch("recovery.pq_verify", return_value="unsupported"), self.assertRaises(ReaderUnsupported):
            e.receiver.recover(*args)
        with patch("recovery.pq_verify", side_effect=VerificationUnavailable("timeout")):
            with self.assertRaises(VerificationUnavailable):
                e.receiver.recover(*args)
        self.assertEqual(list((e.receiver.root / "sandbox").iterdir()), [])
        self.assertEqual(e.receiver.recover(*args)["outcome"], "replacement_registered")

    def test_old_status_issuer_and_other_pq_role_cannot_activate_successor(self):
        e = self.e
        claims = parse_jws(e.notice("replacement", "active", 2).encode(), STATUS).payload
        source = e.receiver.root / "status" / (e.key("replacement") + ".jws")
        for status in (e.es.sign(claims, "authority", STATUS), e.sign(claims, "permit", STATUS).encode()):
            source.write_bytes(status)
            self.assertEqual(e.enroll(self.grant)["outcome"], "status_invalid")
        self.assertEqual(list((e.receiver.root / "sandbox").iterdir()), [])
        e.publish_status("replacement", "active", 2)
        self.assertEqual(e.enroll(self.grant)["outcome"], "replacement_registered")

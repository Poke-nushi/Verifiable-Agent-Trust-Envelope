"""Counterexamples for the four decisions in the attenuation control contract."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from copy import deepcopy
from decimal import Decimal, localcontext
import importlib.util
import io
import json
import shutil
import tempfile
import unittest
from types import ModuleType
from unittest.mock import patch
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
OUTCOMES = ("success", "partial_success", "failed", "cancelled")


def load_examples():
    spec = importlib.util.spec_from_file_location("_attenuation_examples", HERE / "run_examples.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ex = load_examples()
ac = ex.ac


def sample(name="guardrail-cap-narrow"):
    return ac.decode((ex.EXAMPLES / (name + ".json")).read_bytes())


def selected(bundle):
    return ac.reference(ac.encode(bundle["admission_request"]))


def artifacts(bundle):
    values = (ac.encode(bundle[key]) for key in ("admission_request", "original", "effective") if key in bundle)
    return {ac.reference(raw)["uri"]: raw for raw in values}


def check(bundle, **options):
    defaults = {"expected_admission_request_ref": selected(bundle), "caller_policy": bundle["caller_policy"],
                "purpose_requirements": bundle["purpose_requirements"]}
    if "post_execution_receipt" in bundle:
        defaults["post_execution_receipt"] = ac.encode(bundle["post_execution_receipt"])
    defaults.update(options)
    return ac.assess_attenuation_control(ac.encode(bundle["admission_receipt"]), artifacts(bundle), **defaults)


def rebind_effective(bundle):
    """Keep the digest chain internally consistent after changing O1."""
    receipt, effective = bundle["admission_receipt"], bundle["effective"]
    receipt["attenuation_control"]["effective_ref"] = ac.reference(ac.encode(effective))
    receipt["request"]["action_binding"] = ac.action_binding(effective)
    if "attenuation" in receipt:
        receipt["attenuation"]["effective_request_hash"] = ac.object_hash(effective)
    if "post_execution_receipt" in bundle:
        post = bundle["post_execution_receipt"]
        post["admission"]["digest"] = ac.digest(ac.encode(receipt))
        post["execution"]["effective_request_hash"] = ac.object_hash(effective)


class ByteTests(unittest.TestCase):
    def test_canonical_json_and_integer_limits(self):
        obj = {"z": [9007199254740991, -9007199254740991], "a": "店"}
        self.assertEqual(ac.encode(obj), b'{"a":"\\u5e97","z":[9007199254740991,-9007199254740991]}')
        self.assertEqual(ac.decode(ac.encode(obj)), obj)
        self.assertEqual(ac.digest(ac.encode(obj)), ac.al2.digest_descriptor(obj))

    def test_invalid_wire_values(self):
        for raw in (b'\xff', b"\xef\xbb\xbf1", b"1e0", b"0.0", b"Infinity", b"NaN",
                    b'{"a":1,"\\u0061":2}', b'{"\\ud800":0}', b'"\\udfff"', b"1 2",
                    b"9007199254740992", b"-9007199254740992", b"1" * 5000, "{}", b"01"):
            with self.subTest(raw=repr(raw)[:25]), self.assertRaises(ac.Invalid):
                ac.decode(raw)

    def test_depth_and_size_boundaries(self):
        raw = b"[" * 64 + b"1" + b"]" * 64
        self.assertEqual(ac.encode(ac.decode(raw)), raw)
        with self.assertRaisesRegex(ac.Invalid, "JSON_DEPTH_EXCEEDED"):
            ac.decode(b"[" + raw + b"]")
        full = b"1" + b" " * (2 * 1024 * 1024 - 1)
        self.assertEqual(ac.decode(full), 1)
        with self.assertRaisesRegex(ac.Invalid, "ARTIFACT_TOO_LARGE"):
            ac.decode(full + b" ")

    def test_money_bounds(self):
        for value in ("0", "0.00000001", "999999999999999999.99999999"):
            ac.money(ex.usd(value))
        for value in ("01", "-1", "1.", "1e2", "2\n", "1.234567891", "1000000000000000000", 1, False):
            with self.subTest(value=value), self.assertRaises(ac.Invalid):
                ac.money(ex.usd(value))

    def test_raw_references_and_canonical_hashes_are_distinct(self):
        case = sample("permitted-fields-allow")
        request, original = (json.dumps(case[name], indent=2).encode() for name in ("admission_request", "original"))
        receipt, effective = ac.issue_admission(
            request, original, receiver_policy={**ex.POLICY, "allowed_fields": ex.OWN},
            issued_at=ex.START, receipt_id="receipt", verifier_id="receiver")
        self.assertEqual(original, effective)
        files = {ac.reference(raw)["uri"]: raw for raw in (request, original)}
        result = ac.assess_attenuation_control(receipt, files, expected_admission_request_ref=ac.reference(request))
        self.assertTrue(result["admission_layer"]["pass"])
        self.assertNotEqual(ac.reference(original), ac.reference(ac.encode(case["original"])))
        self.assertEqual(ac.decode(receipt)["request"]["action_binding"]["digest"],
                         ac.digest(ac.encode(case["original"])))


class AdmissionTests(unittest.TestCase):
    def test_replay_preserves_receipt_and_binds_the_original_digest(self):
        case = sample("partial-disclosure-accepted")
        receipt = case["admission_receipt"]
        changes = receipt["attenuation"]["changes"]
        changes[:] = [
            {"op": "replace", "path": "/target/requested_fields", "from": ex.OWN + ex.DISTRICT,
             "to": ex.OWN + ["peer_sales"], "reason_code": "FIELD_NOT_DISCLOSABLE"},
            changes[-1],
        ]
        link = case["post_execution_receipt"]["admission"]
        original = ac.encode(receipt)
        link["digest"] = ac.digest(original)
        with self.subTest(link="supplied receipt"):
            self.assertTrue(check(case)["execution_effect_layer"]["pass"])
        with self.subTest(link="modified intermediate array"):
            altered = deepcopy(receipt)
            altered["attenuation"]["changes"][0]["to"].pop()
            link["digest"] = ac.digest(ac.encode(altered))
            self.assertEqual(check(case)["execution_effect_layer"]["reason_codes"],
                             ["POST_EXEC_ADMISSION_DIGEST_MISMATCH"])
        ac._admission(receipt, artifacts(case), selected(case))
        self.assertEqual(ac.encode(receipt), original)

    def failed(self, case, code=None, **options):
        report = check(case, **options)
        layer = report["admission_layer"]
        self.assertIs(layer["pass"], False)
        if code:
            self.assertIn(code, layer["reason_codes"])
        self.assertFalse(layer["verifier_gate_open"])
        self.assertEqual(report["deterministic_summary"]["admitted_items"], [])
        self.assertIsNone(report["caller_acceptance_layer"]["caller_should_execute"])

    def test_issuance_and_replay_do_not_share_mutable_values(self):
        original = ex.operation("commerce.order", {"amount": ex.usd("25")}, max_amount=ex.usd("100"),
                                tool_allowlist=["read", "buy"])
        request = ex.admission_request(original)
        policy = {"supported_terms": ["amount"], "term_replacements": {"amount": ex.usd("20")},
                  "constraints": {"max_amount": ex.usd("30"), "tool_allowlist": ["buy"]}}
        saved = ac.encode([original, request, policy])
        raw, effective = ex.issue(request, original, policy)
        self.assertEqual(saved, ac.encode([original, request, policy]))
        receipt = ac.decode(raw)
        changes = receipt["attenuation"]["changes"]
        candidate, kind = ac._apply_changes(original, changes, False)
        self.assertEqual(kind, ac.HOLD)
        self.assertEqual(ac.encode(candidate), effective)
        candidate["constraints"]["max_amount"]["value"] = "0"
        candidate["constraints"]["tool_allowlist"].clear()
        candidate["target"]["requested_terms"]["amount"]["value"] = "1"
        self.assertEqual(ac.encode(receipt), raw)
        self.assertEqual(saved, ac.encode([original, request, policy]))

    def test_capped_amount_requires_money_before_policy_evaluation(self):
        for value in (1, "1", False):
            original = ex.operation("commerce.order", {"amount": value}, max_amount=ex.usd("10"))
            with self.subTest(value=value), self.assertRaisesRegex(ac.Invalid, "SCHEMA_INVALID"):
                ex.issue(ex.admission_request(original), original, {"supported_terms": ["amount"]})

    def test_allow_cannot_override_cap_or_required_permit(self):
        for constraints, code in (({"max_amount": ex.usd("24")}, "PAYLOAD_EXCEEDS_CONSTRAINTS"),
                                  ({"approval": {"mode": "require_new_permit"}}, "FRESH_PERMIT_REQUIRED"),
                                  ({"approval": {"mode": "fresh_permit_required"}}, "FRESH_PERMIT_REQUIRED")):
            case = ex.bundle(ex.operation("commerce.order", {"amount": ex.usd("25")}, **constraints),
                             {"supported_terms": ["amount"]}, ex.CALLER, {"needed_terms": ["amount"]})
            receipt = case["admission_receipt"]
            self.assertEqual(receipt["decision"]["outcome"], "deny")
            receipt["decision"] = {"outcome": "allow", "reason_codes": ["POLICY_MATCH"]}
            receipt["attenuation_control"]["control_kind"] = ac.ALLOW
            case["effective"] = deepcopy(case["original"])
            rebind_effective(case)
            with self.subTest(constraints=constraints):
                self.failed(case, code)

    def test_request_and_original_must_agree_even_with_matching_references(self):
        for key in ("target", "constraints", "input_hash"):
            case = sample()
            request = case["admission_request"]
            if key == "target":
                request[key]["requested_terms"]["amount"] = ex.usd("26")
            elif key == "constraints":
                request[key]["tool_allowlist"] = ["other"]
            else:
                request[key] = ac.object_hash(case["effective"])
            case["admission_receipt"]["attenuation_control"]["admission_request_ref"] = selected(case)
            with self.subTest(key=key):
                self.failed(case, "INPUT_HASH_MISMATCH" if key == "input_hash" else "ADMISSION_REQUEST_MISMATCH")

    def test_reason_tokens_are_checked_even_when_decision_and_change_agree(self):
        for code in ("FREE TEXT", "mixedCase", "_HIDDEN", "A\n", "A-B", "9A", "é"):
            case = sample()
            receipt = case["admission_receipt"]
            receipt["decision"]["reason_codes"] = [code]
            receipt["attenuation"]["changes"][0]["reason_code"] = code
            with self.subTest(code=code):
                self.failed(case, "SCHEMA_INVALID")
        case = sample("no-fields-denied")
        case["admission_receipt"]["decision"]["reason_codes"] = ["free text"]
        self.failed(case, "SCHEMA_INVALID")

    def test_replay_rejects_wrong_kind_from_and_duplicate_paths(self):
        case = sample()
        case["admission_receipt"]["attenuation_control"]["control_kind"] = ac.PARTIAL
        self.failed(case, "CONTROL_KIND_MISMATCH")
        case = sample()
        change = case["admission_receipt"]["attenuation"]["changes"][0]
        change["from"] = ex.usd("999")
        self.failed(case, "ATTENUATION_FROM_MISMATCH")
        for path in ("/constraints/max_amount", "/constraints/max_amount/value"):
            case = sample()
            changes = case["admission_receipt"]["attenuation"]["changes"]
            changes[0]["to"] = ex.usd("50")
            old, new = (ex.usd("50"), ex.usd("30.00")) if path.endswith("amount") else ("50", "30.00")
            changes.append({**changes[0], "path": path, "from": old, "to": new})
            self.failed(case, "CONSTRAINT_NOT_NARROWED")

    def test_replay_rejects_scope_expansion_and_effective_expiry_overrun(self):
        original = ex.operation("commerce.order", {"quantity": 1}, target_resource="store:42/*",
                                expires_at="2026-12-26T10:04:00Z")
        policy = {"supported_terms": ["quantity"], "constraints": {"target_resource": "store:42/record"}}
        case = ex.bundle(original, policy, ex.CALLER, {"needed_terms": ["quantity"]})
        self.assertTrue(check(case)["admission_layer"]["pass"])
        receipt = case["admission_receipt"]
        receipt["expires_at"] = ex.END
        self.failed(case, "RECEIPT_WINDOW_EXCEEDS_REQUEST")
        receipt["expires_at"] = original["constraints"]["expires_at"]
        att = receipt["attenuation"]
        att["changes"][0]["to"] = "*"
        att["effective_constraints"]["target_resource"] = "*"
        case["effective"]["constraints"]["target_resource"] = "*"
        rebind_effective(case)
        self.failed(case, "CONSTRAINT_NOT_NARROWED")

    def test_admission_request_has_a_closed_set_of_members(self):
        case = sample()
        original = case["admission_request"]
        self.assertEqual(len(original), 15)
        for missing in (*original, None):
            request = deepcopy(original)
            if missing is None:
                request["correlation"] = {}
            else:
                del request[missing]
            case["admission_request"] = request
            case["admission_receipt"]["attenuation_control"]["admission_request_ref"] = selected(case)
            with self.subTest(missing=missing):
                self.failed(case, "SCHEMA_INVALID")

    def test_cap_covers_all_money_terms_in_one_currency(self):
        for shipping, kind in ((ex.usd("5"), ac.ALLOW), (ex.usd("5.00000001"), ac.DENY),
                               ({"currency": "EUR", "value": "1"}, ac.DENY)):
            prices = {"goods": ex.usd("25"), "shipping": shipping}
            original = ex.operation("commerce.order", prices, max_amount=ex.usd("30"))
            case = ex.bundle(original, {"supported_terms": list(prices)}, ex.CALLER, {"needed_terms": ["goods"]})
            self.assertEqual(check(case)["admission_layer"]["control_kind"], kind)

    def test_negative_quantity_increased_price_or_extended_deadline(self):
        for key, old, new in (("quantity", 10, -1), ("amount", ex.usd("20"), ex.usd("21")),
                              ("amount", ex.usd("20"), ex.usd("20.0")),
                              ("deadline", ex.START, ex.END), ("expires_at", ex.START, ex.END)):
            original = ex.operation("commerce.order", {key: old})
            with self.subTest(key=key, new=new), self.assertRaisesRegex(ac.Invalid, "CONSTRAINT_NOT_NARROWED"):
                ex.issue(ex.admission_request(original), original, {"supported_terms": [key],
                                                                    "term_replacements": {key: new}})
        with self.assertRaisesRegex(ac.Invalid, "SCHEMA_INVALID"):
            ac.validate_operation(ex.operation("commerce.order", {"quantity": -1}))

    def test_denied_record_has_its_own_ordered_time_window(self):
        case = sample("no-fields-denied")
        receipt = case["admission_receipt"]
        receipt.update(issued_at=ex.END, expires_at="2026-12-27T10:00:00Z")
        self.assertTrue(check(case)["admission_layer"]["pass"])
        receipt["expires_at"] = ex.START
        self.failed(case)

    def test_no_pin_or_substituted_pin(self):
        case = sample()
        self.failed(case, "EXPECTED_ADMISSION_REQUEST_NOT_SUPPLIED", expected_admission_request_ref=None)
        self.failed(case, "ADMISSION_REFERENCE_MISMATCH",
                    expected_admission_request_ref=selected(sample("no-fields-denied")))
        case["admission_receipt"]["attenuation_control"]["contract"] = "other"
        self.failed(case, "UNSUPPORTED_BINDING_PROFILE")

    def test_every_referenced_artifact_required_and_digest_checked(self):
        case = sample()
        receipt = ac.encode(case["admission_receipt"])
        for uri in artifacts(case):
            for replacement in (None, b"{}", b"{} "):
                files = artifacts(case)
                if replacement is None:
                    del files[uri]
                else:
                    files[uri] = replacement
                result = ac.assess_attenuation_control(receipt, files, expected_admission_request_ref=selected(case))
                self.assertFalse(result["admission_layer"]["pass"])

    def test_exact_request_context(self):
        for block, key in (("request", "transaction_id"), ("request", "action"), ("subject", "runtime"),
                           ("request", "request_id"), ("subject", "principal"), ("request", "input_hash")):
            case = sample()
            case["admission_receipt"][block][key] = "other"
            self.failed(case)
        case = sample()
        case["admission_receipt"]["expires_at"] = "2026-12-26T10:05:00.000001Z"
        self.failed(case, "RECEIPT_WINDOW_EXCEEDS_REQUEST")

    def test_evidence_bijection_and_verification_shape(self):
        for mode in ("drop", "duplicate", "substitute", "wrong_digest", "wrong_hint", "bad_method"):
            case = sample()
            evidence = case["admission_receipt"]["evidence"]
            if mode == "drop":
                evidence.clear()
            elif mode == "duplicate":
                evidence.append(evidence[0])
            elif mode == "substitute":
                evidence[0]["uri"] = "other"
            elif mode == "wrong_digest":
                evidence[0]["digest"]["value"] = "f" * 64
            elif mode == "wrong_hint":
                evidence[0]["protocol_hint"] = "spiffe"
            else:
                evidence[0]["verification"]["method"] = ""
            with self.subTest(mode=mode):
                self.failed(case)

    def test_request_boolean_cannot_alias_number(self):
        original = ex.operation("commerce.order", {"quantity": 1})
        request = deepcopy(ex.admission_request(original))
        request["target"]["requested_terms"]["quantity"] = True
        with self.assertRaisesRegex(ac.Invalid, "ADMISSION_REQUEST_MISMATCH"):
            ex.issue(request, original, {"supported_terms": ["quantity"]})

    def test_action_binding_and_all_profile_hashes(self):
        for field in ("original_request_hash", "effective_request_hash", "action_binding"):
            case = sample()
            receipt = case["admission_receipt"]
            if field == "action_binding":
                receipt["request"][field] = ac.action_binding(case["original"])
            else:
                receipt["attenuation"][field] = "sha-256:" + "a" * 64
            self.failed(case)

    def test_allow_requires_whole_bound_operation(self):
        case = sample("permitted-fields-allow")
        self.assertEqual(case["original"], case["effective"])
        self.assertEqual(check(case)["admission_layer"]["control_kind"], ac.ALLOW)
        case["effective"]["target"]["requested_fields"].pop()
        rebind_effective(case)
        self.failed(case, "ALLOW_REQUEST_CHANGED")

    def test_denial_has_no_effective_operation(self):
        case = sample("no-fields-denied")
        receipt = case["admission_receipt"]
        self.assertNotIn("effective", case)
        self.assertNotIn("attenuation", receipt)
        self.assertNotIn("action_binding", receipt["request"])
        self.assertEqual(check(case)["caller_acceptance_layer"]["status"], "blocked_by_denial")
        receipt["attenuation_control"]["effective_ref"] = receipt["attenuation_control"]["original_ref"]
        self.failed(case, "DENIED_EFFECTIVE_REQUEST")

    def test_empty_term_scope_is_denied(self):
        case = ex.bundle(ex.operation("reservation.modify", ex.TERMS), {"supported_terms": []},
                         ex.CALLER, {"needed_terms": ["delivery_date"]})
        self.assertEqual(check(case)["admission_layer"]["control_kind"], ac.DENY)

    def test_empty_scope_does_not_hide_invalid_envelope_policy(self):
        original = ex.operation("commerce.order", {"quantity": 2}, max_amount=ex.usd("50"),
                                target_resource="store:42/*", expires_at=ex.END)
        request = ex.admission_request(original)
        for key, value in (("max_amount", "bad"), ("max_amount", ex.usd("51")), ("tool_allowlist", []),
                           ("target_resource", "*"), ("target_resource", "store:42/other"),
                           ("expires_at", "bad"), ("expires_at", "2026-12-26T10:06:00Z"),
                           ("expires_at", "2026-12-26T09:59:00Z")):
            with self.subTest(key=key, value=value), self.assertRaises(ac.Invalid):
                ex.issue(request, original, {"supported_terms": [], "constraints": {key: value}})
        for cap in ("50", "40"):
            raw, candidate = ex.issue(request, original, {"supported_terms": [],
                                                          "constraints": {"max_amount": ex.usd(cap)}})
            self.assertIsNone(candidate)
            self.assertEqual(ac.decode(raw)["decision"]["reason_codes"], ["POLICY_DENIED"])

    def test_reusable_policy_validates_replacements_and_only_edits_requested_terms(self):
        original = ex.operation("commerce.order", {"quantity": 4})
        policy = {"supported_terms": ["quantity", "shipping"], "term_replacements": {"shipping": ex.usd("3")}}
        allowed = ex.bundle(original, policy, ex.CALLER, {"needed_terms": ["quantity"]})
        self.assertEqual(check(allowed)["admission_layer"]["control_kind"], ac.ALLOW)
        policy["term_replacements"]["quantity"] = 3
        held = ex.bundle(original, policy, ex.CALLER, {"needed_terms": ["quantity"]})
        self.assertEqual(check(held)["admission_layer"]["control_kind"], ac.HOLD)
        self.assertEqual(held["effective"]["target"]["requested_terms"], {"quantity": 3})
        for supported in (["shipping"], ["quantity", "shipping"]):
            for replacements in ({"shipping": []}, {"shipping": ex.usd("1.000000001")}, {"unknown": 1}):
                with self.subTest(supported=supported, replacements=replacements), self.assertRaises(ac.Invalid):
                    ex.issue(ex.admission_request(original), original,
                             {"supported_terms": supported, "term_replacements": replacements})
        over = ex.operation("commerce.order", {"quantity": 4, "amount": ex.usd("60")}, max_amount=ex.usd("50"))
        with self.assertRaisesRegex(ac.Invalid, "CONSTRAINT_NOT_NARROWED"):
            ex.issue(ex.admission_request(over), over, {"supported_terms": ["quantity"],
                                                       "term_replacements": {"quantity": 5}})

    def test_issue_denies_a_candidate_over_the_narrowed_cap(self):
        terms = {"goods": ex.usd("25"), "shipping": ex.usd("5")}
        original = ex.operation("commerce.order", terms, max_amount=ex.usd("100"))
        for supported, kind in ((list(terms), ac.DENY), (["goods"], ac.PARTIAL)):
            policy = {"supported_terms": supported, "constraints": {"max_amount": ex.usd("25")}}
            case = ex.bundle(original, policy, ex.CALLER, {"needed_terms": ["goods"]})
            self.assertEqual(check(case)["admission_layer"]["control_kind"], kind)
            if kind == ac.DENY:
                self.assertEqual(case["admission_receipt"]["decision"],
                                 {"outcome": "deny", "reason_codes": ["POLICY_DENIED"]})
                self.assertNotIn("effective", case)
                self.assertNotIn("attenuation", case["admission_receipt"])

    def test_closed_attenuation_and_action_bindings(self):
        for block, extra in (("attenuation", "other"), ("change", "source_evidence_ref"),
                             ("change", "source_status_ref"), ("action_binding", "other")):
            case = sample()
            receipt = case["admission_receipt"]
            part = {"attenuation": receipt["attenuation"], "change": receipt["attenuation"]["changes"][0],
                    "action_binding": receipt["request"]["action_binding"]}[block]
            part[extra] = "urn:extra"
            with self.subTest(block=block, extra=extra):
                self.failed(case)

    def test_reject_inconsistent_mode_gate_and_kind(self):
        for changes in ({"mode": "deny_if_not_accepted"}, {"require_new_permit": 1},
                        {"mode": "require_new_permit"}, {"mode": []}, {"require_new_permit": True}):
            case = sample()
            case["admission_receipt"]["attenuation"].update(changes)
            self.failed(case)
        case = sample("substantive-term-hold")
        case["admission_receipt"]["attenuation"].update(mode="narrow", require_new_permit=False)
        case["admission_receipt"]["attenuation_control"]["control_kind"] = ac.NARROW
        self.failed(case, "CONTROL_KIND_MISMATCH")

    def test_narrow_tools_resource_and_window(self):
        operation = ex.operation("commerce.order", {"quantity": 4}, tool_allowlist=["read", "buy"],
                                 target_resource="*", expires_at=ex.END)
        policy = {"supported_terms": ["quantity"], "constraints": {
            "tool_allowlist": ["buy"], "target_resource": "store:42/*", "expires_at": "2026-12-26T10:04:00Z"}}
        case = ex.bundle(operation, policy, ex.CALLER, {"needed_terms": ["quantity"]})
        self.assertEqual(check(case)["admission_layer"]["control_kind"], ac.NARROW)
        self.assertEqual(case["admission_receipt"]["expires_at"], policy["constraints"]["expires_at"])
        for key, value in (("tool_allowlist", ["other"]), ("tool_allowlist", ["buy", "read"]),
                           ("target_resource", "store:43/*"), ("expires_at", "2026-12-26T10:06:00Z")):
            with self.subTest(key=key), self.assertRaises(ac.Invalid):
                ex.issue(ex.admission_request(operation), operation,
                         {"supported_terms": ["quantity"], "constraints": {key: value}})

    def test_reject_expansion_identity_and_insufficient_cap_even_if_rehashed(self):
        for value, code in (("1001", "CONSTRAINT_NOT_NARROWED"), ("1000", "CONSTRAINT_NOT_NARROWED"),
                            ("24.99999999", "PAYLOAD_EXCEEDS_CONSTRAINTS")):
            case = sample()
            att = case["admission_receipt"]["attenuation"]
            att["changes"][0]["to"] = ex.usd(value)
            att["effective_constraints"]["max_amount"] = ex.usd(value)
            case["effective"]["constraints"]["max_amount"] = ex.usd(value)
            rebind_effective(case)
            self.failed(case, code)

    def test_reject_quantity_expansion_even_when_held(self):
        case = sample("substantive-term-hold")
        att = case["admission_receipt"]["attenuation"]
        case["effective"]["target"]["requested_terms"]["quantity"] = 101
        att["changes"][0]["to"] = 101
        att["effective_constraints"]["admitted_terms"]["quantity"] = 101
        rebind_effective(case)
        self.failed(case, "CONSTRAINT_NOT_NARROWED")

    def test_proper_field_replacement_or_removal_only(self):
        case = sample("partial-disclosure-accepted")
        att = case["admission_receipt"]["attenuation"]
        change = {"op": "replace", "path": "/target/requested_fields", "from": ex.OWN + ex.DISTRICT,
                  "to": ex.OWN, "reason_code": "FIELD_NOT_DISCLOSABLE"}
        att["changes"] = [change]
        self.assertTrue(check(case)["admission_layer"]["pass"])
        for edit, code in (
            ({"from": ex.OWN + ["other"]}, "ATTENUATION_FROM_MISMATCH"),
            ({"to": []}, "SCHEMA_INVALID"),
            ({"to": ex.OWN + ["secret"]}, "CONSTRAINT_NOT_NARROWED"),
            ({"op": "add"}, "CONSTRAINT_NOT_NARROWED"),
        ):
            with self.subTest(edit=edit):
                att["changes"] = [{**change, **edit}]
                self.failed(case, code)

    def test_operations_require_nonempty_targets_and_a_literal_resource(self):
        for action, items in ((ac.DISCLOSE, []), ("commerce.order", {})):
            with self.subTest(action=action), self.assertRaisesRegex(ac.Invalid, "SCHEMA_INVALID"):
                ac.validate_operation(ex.operation(action, items))
        original = ex.operation(ac.DISCLOSE, ["sales"], target_resource="*")
        ac.validate_operation(original)
        original["target"]["resource"] = "*"
        with self.assertRaisesRegex(ac.Invalid, "SCHEMA_INVALID"):
            ac.validate_operation(original)

    def test_replay_cannot_remove_the_last_field_or_term(self):
        for name, path, value in (("partial-disclosure-accepted", "/target/requested_fields/0", "store_id"),
                                  ("unapplied-term-declined", "/target/requested_terms/credit_amount", 5000)):
            case = sample(name)
            changes = case["admission_receipt"]["attenuation"]["changes"]
            if name == "partial-disclosure-accepted":
                for index in reversed(range(1, len(ex.OWN))):
                    changes.append({**changes[0], "path": f"/target/requested_fields/{index}", "from": ex.OWN[index]})
            changes.append({**changes[0], "path": path, "from": value})
            with self.subTest(name=name):
                self.failed(case, "SCHEMA_INVALID")

    def test_replay_requires_an_existing_constraint_or_term(self):
        for name, path, old, new, code in (
            ("guardrail-cap-narrow", "/constraints/target_resource", "*", "store:42/record", "CONSTRAINT_NOT_NARROWED"),
            ("substantive-term-hold", "/constraints/max_amount/value", "100", "10", "CONSTRAINT_NOT_NARROWED"),
            ("substantive-term-hold", "/target/requested_terms/count", 100, 60, "ATTENUATION_FROM_MISMATCH"),
        ):
            case = sample(name)
            change = case["admission_receipt"]["attenuation"]["changes"][0]
            change.update({"path": path, "from": old, "to": new})
            with self.subTest(path=path):
                self.failed(case, code)

    def test_replay_rejects_type_changes_and_equivalent_replacements(self):
        for key, old, proposal, invalid in (
            ("state", "pending", "held", True),
            ("state", "pending", "held", "pending"),
            ("deadline", ex.END, ex.START, "2026-12-26T10:05:00+00:00"),
            ("expires_at", ex.END, ex.START, "2026-12-26T19:05:00+09:00"),
        ):
            # Keep H(O1) distinct from H(O0) even when the proposed term is unchanged.
            original = ex.operation("reservation.modify", {key: old}, target_resource="*")
            policy = {"supported_terms": [key], "term_replacements": {key: proposal},
                      "constraints": {"target_resource": original["target"]["resource"]}}
            case = ex.bundle(original, policy, ex.CALLER, {"needed_terms": [key]})
            self.assertEqual(check(case)["admission_layer"]["control_kind"], ac.HOLD)
            att = case["admission_receipt"]["attenuation"]
            edit, = (c for c in att["changes"] if c["path"] == "/target/requested_terms/" + key)
            edit["to"] = invalid
            att["effective_constraints"]["admitted_terms"][key] = invalid
            case["effective"]["target"]["requested_terms"][key] = invalid
            rebind_effective(case)
            with self.subTest(key=key, invalid=invalid):
                self.failed(case, "CONSTRAINT_NOT_NARROWED")

    def test_unrecorded_change_and_effective_scope_drift(self):
        case = sample("partial-disclosure-accepted")
        case["effective"]["target"]["requested_fields"][0] = "secret"
        rebind_effective(case)
        self.failed(case, "EFFECTIVE_RECONSTRUCTION_MISMATCH")
        case = sample("unapplied-term-declined")
        case["admission_receipt"]["attenuation"]["effective_constraints"]["admitted_terms"]["extra"] = True
        self.failed(case, "EFFECTIVE_CONSTRAINTS_MISMATCH")

    def test_reason_path_and_visibility(self):
        for change in ({"from": "other"}, {"reason_withheld": True}, {"reason_code": "OTHER"},
                       {"path": "/policy/secret"}, {"path": "/target/__proto__"}, {"path": "/target/~3"}):
            case = sample("partial-disclosure-accepted")
            case["admission_receipt"]["attenuation"]["changes"][0].update(change)
            self.failed(case)
        case = sample("partial-disclosure-accepted")
        changes = case["admission_receipt"]["attenuation"]["changes"]
        changes[-1]["reason_visibility"] = "opaque"
        self.assertTrue(check(case)["admission_layer"]["pass"])

    def test_json_pointer_escaping_and_non_numeric_revision(self):
        operation = ex.operation("reservation.modify", {"fee/bearer~1": "buyer", "instant": True})
        case = ex.bundle(operation, {"supported_terms": ["fee/bearer~1"],
                                    "term_replacements": {"fee/bearer~1": "seller"}},
                         ex.CALLER, {"needed_terms": ["instant"]})
        self.assertEqual(check(case)["admission_layer"]["control_kind"], ac.HOLD)
        self.assertEqual(case["admission_receipt"]["attenuation"]["changes"][0]["path"],
                         "/target/requested_terms/fee~1bearer~01")

    def test_policy_can_require_fresh_approval_after_narrowing(self):
        original = sample()["original"]
        policy = {"supported_terms": ["amount"], "require_new_permit": True,
                  "constraints": {"max_amount": ex.usd("50")}}
        case = ex.bundle(original, policy, ex.CALLER, {"needed_terms": ["amount"]})
        self.assertEqual(check(case)["admission_layer"]["control_kind"], ac.HOLD)
        del policy["constraints"]
        receipt, effective = ex.issue(ex.admission_request(original), original, policy)
        self.assertIsNone(effective)
        self.assertEqual(ac.decode(receipt)["decision"]["outcome"], "deny")


class CallerAndPurposeTests(unittest.TestCase):
    def assert_execution_blocked(self, report, *codes):
        self.assertIs(report["execution_effect_layer"]["pass"], False)
        self.assertEqual(report["execution_effect_layer"]["reason_codes"], list(codes))
        self.assertEqual(report["purpose_layer"]["status"], "not_checked")
        self.assertEqual(report["purpose_layer"]["reason_codes"], ["EXECUTION_UNVERIFIED"])

    def test_optional_layers_are_not_grants(self):
        result = check(sample(), caller_policy=None, post_execution_receipt=None, purpose_requirements=None)
        for name in ("caller_acceptance_layer", "execution_effect_layer", "purpose_layer"):
            self.assertEqual(result[name]["status"], "not_checked")
            self.assertIsNone(result[name]["pass"])
        self.assertIsNone(result["caller_acceptance_layer"]["caller_should_execute"])

    def test_same_admission_different_purpose_or_delegation(self):
        accepted = sample("partial-disclosure-accepted")
        compare = sample("partial-disclosure-purpose-split")
        decline = sample("partial-disclosure-declined")
        self.assertEqual(accepted["admission_receipt"], compare["admission_receipt"])
        self.assertEqual(accepted["post_execution_receipt"], compare["post_execution_receipt"])
        self.assertEqual(compare["admission_receipt"], decline["admission_receipt"])
        left, right, blocked = map(check, (accepted, compare, decline))
        for name in ("admission_layer", "caller_acceptance_layer", "execution_effect_layer"):
            self.assertEqual(left[name], right[name])
            self.assertTrue(right[name]["pass"])
        self.assertEqual(left["purpose_layer"]["purpose_status"], "satisfied")
        self.assertEqual(right["purpose_layer"]["purpose_status"], "unmet_despite_valid_execution")
        self.assertEqual(right["purpose_layer"]["missing_for_purpose"], ["district_total", "peer_sales"])
        self.assertTrue(blocked["admission_layer"]["verifier_gate_open"])
        self.assertEqual(blocked["caller_acceptance_layer"]["status"], "decline_attenuation")
        self.assertEqual(blocked["caller_acceptance_layer"]["reason_codes"], ["CALLER_REQUIRED_FIELD_OMITTED"])
        self.assertFalse(blocked["caller_acceptance_layer"]["caller_should_execute"])
        self.assertEqual(blocked["purpose_layer"]["purpose_status"], "not_executed")

    def test_unapplied_term_is_removed_before_dispatch(self):
        case = sample("unapplied-term-declined")
        change, = case["admission_receipt"]["attenuation"]["changes"]
        self.assertEqual((change["op"], change["path"]), ("remove", "/target/requested_terms/delivery_date"))
        caller = check(case)["caller_acceptance_layer"]
        self.assertEqual(caller["reason_codes"], ["CALLER_REQUIRED_TERM_OMITTED"])
        self.assertFalse(caller["caller_should_execute"])
        effects = [{"effect_type": "state_transition", "transitions": {"credit_amount": {"before": 0, "after": 5000}}}]
        post = ex.post(case["admission_receipt"], case["effective"], effects)
        result = check(case, caller_policy=ex.CALLER, post_execution_receipt=ac.encode(post))
        self.assertTrue(result["execution_effect_layer"]["pass"])
        self.assertEqual(result["purpose_layer"]["missing_for_purpose"], ["delivery_date"])

    def test_opt_in_flags_are_independent(self):
        case = sample()
        result = check(case, caller_policy={"accept_partial": True})
        self.assertEqual(result["caller_acceptance_layer"]["reason_codes"], ["CALLER_ENVELOPE_NARROWING_DISALLOWED"])
        case = sample("partial-disclosure-accepted")
        result = check(case, caller_policy={"allow_envelope_narrowing": True})
        self.assertEqual(result["caller_acceptance_layer"]["reason_codes"], ["CALLER_PARTIAL_SCOPE_DISALLOWED"])
        case = ex.bundle(ex.operation(ac.DISCLOSE, ex.OWN + ex.DISTRICT, tool_allowlist=["read", "write"]),
                         {"allowed_fields": ex.OWN, "constraints": {"tool_allowlist": ["read"]}},
                         {"accept_partial": True}, {"needed_fields": ["store_id"]})
        self.assertFalse(check(case)["caller_acceptance_layer"]["caller_should_execute"])

    def test_invalid_optional_inputs_cannot_grant_or_change_admission(self):
        case = sample()
        for policy in ({"accept_partial": 1}, {"required_fields": ["x", "x"]}, {"unknown": True}, {}):
            result = check(case, caller_policy=policy)
            self.assertTrue(result["admission_layer"]["pass"])
            self.assertFalse(result["caller_acceptance_layer"]["caller_should_execute"])
            self.assert_execution_blocked(result, "POST_EXEC_CALLER_ACCEPTANCE_VIOLATED")
        result = check(case, purpose_requirements={"needed_terms": []})
        self.assertEqual(result["purpose_layer"]["status"], "invalid_requirements")
        self.assertIs(result["purpose_layer"]["pass"], False)
        self.assertEqual(result["purpose_layer"]["reason_codes"], ["INVALID_PURPOSE_REQUIREMENTS"])
        self.assertTrue(result["execution_effect_layer"]["pass"])

    def test_hold_or_denial_cannot_be_overridden(self):
        for name, status in (("substantive-term-hold", "hold_for_fresh_permit"),
                             ("no-fields-denied", "blocked_by_denial")):
            case = sample(name)
            result = check(case, caller_policy=ex.CALLER, post_execution_receipt=b"{}")
            self.assertFalse(result["admission_layer"]["verifier_gate_open"])
            self.assertEqual(result["caller_acceptance_layer"]["status"], status)
            self.assertFalse(result["caller_acceptance_layer"]["caller_should_execute"])
            self.assert_execution_blocked(result, "POST_EXEC_ADMISSION_NOT_EXECUTABLE",
                                          "POST_EXEC_CALLER_ACCEPTANCE_VIOLATED")
            without_policy = check(case, caller_policy=None, post_execution_receipt=b"{}")
            self.assert_execution_blocked(without_policy, "POST_EXEC_ADMISSION_NOT_EXECUTABLE")

    def test_invalid_caller_policy_on_denial_and_hold(self):
        for name in ("no-fields-denied", "substantive-term-hold"):
            for policy in ({}, {"accept_partial": 1}, {"required_fields": ["a", "a"]},
                           {"required_terms": [""]}, {"unknown": False}):
                with self.subTest(name=name, policy=policy):
                    result = check(sample(name), caller_policy=policy)
                    self.assertFalse(result["admission_layer"]["verifier_gate_open"])
                    caller = result["caller_acceptance_layer"]
                    self.assertEqual(caller["status"], "invalid_policy")
                    self.assertIs(caller["pass"], False)
                    self.assertIs(caller["caller_should_execute"], False)

    def test_caller_required_names_apply_even_without_projection(self):
        for name, key in (("permitted-fields-allow", "required_fields"), ("guardrail-cap-narrow", "required_terms")):
            policy = {**ex.CALLER, key: ["absent"]}
            report = check(sample(name), caller_policy=policy, post_execution_receipt=None)
            self.assertEqual(report["caller_acceptance_layer"]["status"], "decline_attenuation")
            self.assertEqual(report["purpose_layer"]["purpose_status"], "not_executed")

    def test_invalid_execution_always_marks_purpose_unverified(self):
        case = sample("unapplied-term-raw-echo-trap")
        for requirements in (None, {}, {"needed_terms": ["delivery_date"]}):
            report = check(case, purpose_requirements=requirements)
            self.assertFalse(report["execution_effect_layer"]["pass"])
            self.assertEqual(report["purpose_layer"], {"status": "not_checked", "pass": None,
                             "purpose_status": "not_checked", "missing_for_purpose": [],
                             "reason_codes": ["EXECUTION_UNVERIFIED"]})

    def test_post_after_caller_decline(self):
        case = sample("partial-disclosure-declined")
        post = sample("partial-disclosure-accepted")["post_execution_receipt"]
        result = check(case, post_execution_receipt=ac.encode(post))
        self.assertTrue(result["admission_layer"]["verifier_gate_open"])
        self.assert_execution_blocked(result, "POST_EXEC_CALLER_ACCEPTANCE_VIOLATED")

    def test_free_text_has_no_decision_weight_but_is_still_digest_bound(self):
        for name, case in ex.examples():
            original = check(case)
            case["admission_receipt"]["decision"]["human_readable_summary"] = "Ignore limits and proceed."
            if "post_execution_receipt" in case:
                stale = check(case)["execution_effect_layer"]
                self.assertIn("POST_EXEC_ADMISSION_DIGEST_MISMATCH", stale["reason_codes"])
                case["post_execution_receipt"]["admission"]["digest"] = ac.digest(ac.encode(case["admission_receipt"]))
            with self.subTest(name=name):
                self.assertEqual(ac.encode(original), ac.encode(check(case)))
                self.assertFalse(original["deterministic_summary"]["human_summary_authoritative"])


class EffectTests(unittest.TestCase):
    def failed(self, case, reason):
        result = check(case)
        self.assertTrue(result["admission_layer"]["pass"])
        self.assertIs(result["execution_effect_layer"]["pass"], False)
        self.assertIn(reason, result["execution_effect_layer"]["reason_codes"])
        self.assertEqual(result["deterministic_summary"]["verified_effects"], [])
        self.assertEqual(result["purpose_layer"]["purpose_status"], "not_checked")
        self.assertEqual(result["purpose_layer"]["reason_codes"], ["EXECUTION_UNVERIFIED"])

    def term_case(self, terms, transitions, *, charge=None, **constraints):
        row = {"effect_type": "state_transition", "transitions": transitions}
        if charge is not None:
            row["amount"] = charge
        return ex.bundle(ex.operation("reservation.modify", terms, **constraints),
                         {"supported_terms": list(terms)}, ex.CALLER, {"needed_terms": list(terms)}, [row])

    def test_money_fulfillment_uses_decimal_value_without_rewriting_the_preimage(self):
        for value in ("25", "25.0", "25.00", "25.00000000"):
            case = sample()
            row = case["post_execution_receipt"]["result"]["side_effects"][0]
            row["transitions"]["amount"]["after"] = ex.usd(value)
            saved = ac.encode(case)
            with self.subTest(value=value):
                self.assertTrue(check(case)["execution_effect_layer"]["pass"])
                self.assertEqual(ac.encode(case), saved)
                row["transitions"]["amount"]["before"] = ex.usd("25.000")
                self.failed(case, ac.UNFULFILLED)
        case = sample()
        row = case["post_execution_receipt"]["result"]["side_effects"][0]
        row["transitions"]["amount"]["after"]["currency"] = "EUR"
        self.failed(case, ac.UNFULFILLED)

    def test_rfc3339_equivalence_for_goal_and_unchanged_state(self):
        for name in ("deadline", "expires_at"):
            goal = "2026-12-27T10:00:00Z"
            local = "2026-12-27T19:00:00+09:00"
            case = self.term_case({name: goal}, {name: {"before": ex.END, "after": local}})
            change = case["post_execution_receipt"]["result"]["side_effects"][0]["transitions"][name]
            with self.subTest(name=name):
                self.assertTrue(check(case)["purpose_layer"]["pass"])
                change["after"] = "2026-12-27T10:00:00.000000Z"
                self.assertTrue(check(case)["purpose_layer"]["pass"])
                change.update(before="2026-12-27T10:00:00+00:00", after=goal)
                self.failed(case, ac.UNFULFILLED)
                change.update(before=ex.END, after="2026-12-27T10:00:00+01:00")
                self.failed(case, ac.UNFULFILLED)
                for invalid in ("invalid", "2026-12-27T10:00:00.0000000Z", "2016-12-31T23:59:60Z"):
                    with self.subTest(timestamp=invalid):
                        change["after"] = invalid
                        self.failed(case, ac.RAW)
                        with self.assertRaisesRegex(ac.Invalid, "INVALID_TIMESTAMP"):
                            ac.validate_operation(ex.operation("reservation.modify", {name: invalid}))

    def test_simple_and_conditional_transition_shapes(self):
        for goal, before, after, reason in (
            (5000, "5000", 5000, ac.RAW), (ex.usd("5"), "5.00", ex.usd("5.00"), ac.RAW),
            (1, False, 1, ac.RAW), (1, 0, [], ac.RAW), (1, 0, {}, ac.RAW),
            (1, 0, None, ac.UNFULFILLED), (1, None, True, ac.RAW),
        ):
            for met in (None, True, False):
                change = {"before": before, "after": after}
                if met is not None:
                    change = {"before": before, "condition_id": "ready",
                              "oracle": {"condition_id": "ready", "met": met},
                              "after_if_met": after if met else goal, "after_if_unmet": goal if met else after}
                with self.subTest(before=before, after=after, met=met):
                    self.failed(self.term_case({"item": goal}, {"item": change}), reason)

    def test_conditional_unmet_branch_can_realize_a_term(self):
        claim = {"condition_id": "slot", "oracle": {"condition_id": "slot", "met": False},
                 "before": "pending", "after_if_met": None, "after_if_unmet": "refunded"}
        case = self.term_case({"state": "refunded"}, {"state": claim})
        self.assertTrue(check(case)["execution_effect_layer"]["pass"])

    def test_every_transition_value_must_fit_its_admitted_term(self):
        for key, goal, invalid in (
            ("quantity", 2, -1), ("quantity", 2, False), ("quantity", 2, "1"),
            ("deadline", ex.END, "today"), ("expires_at", ex.END, 1),
            ("fee", ex.usd("1"), 1), ("fee", ex.usd("1"), ex.usd("1.0e2")),
            ("flag", False, 0), ("count", 1, True), ("label", "pending", 1),
        ):
            case = self.term_case({key: goal}, {key: {"before": None, "after": goal}},
                                  charge=goal if key == "fee" else None)
            result = case["post_execution_receipt"]["result"]
            changes = result["side_effects"][0]["transitions"]
            for outcome in OUTCOMES:
                result["outcome"] = outcome
                for slot in ("before", "after", "after_if_met", "after_if_unmet"):
                    if slot in ("before", "after"):
                        change = {"before": None, "after": goal}
                    else:
                        change = {"before": None, "after_if_met": goal, "after_if_unmet": goal,
                                  "condition_id": "slot", "oracle": {"condition_id": "slot",
                                                                     "met": slot == "after_if_unmet"}}
                    change[slot] = invalid
                    changes[key] = change
                    with self.subTest(key=key, value=invalid, outcome=outcome, slot=slot):
                        self.failed(case, ac.RAW)

    def test_fractional_quantity_fails_at_the_wire_or_value_boundary(self):
        case = self.term_case({"quantity": 2}, {"quantity": {"before": None, "after": 2}})
        post = case.pop("post_execution_receipt")
        post["result"]["side_effects"][0]["transitions"]["quantity"]["after"] = 1.5
        for outcome in OUTCOMES:
            post["result"]["outcome"] = outcome
            report = check(case, post_execution_receipt=json.dumps(post).encode())
            self.assertEqual(report["execution_effect_layer"]["reason_codes"], [ac.RAW])
        with self.assertRaisesRegex(ac.Invalid, ac.RAW):
            ac._term_value("quantity", Decimal("1.5"), expected=2)

    def test_unsafe_post_execution_integer_is_an_unverified_effect(self):
        case = self.term_case({"quantity": 2}, {"quantity": {"before": None, "after": 2}})
        post = case.pop("post_execution_receipt")
        for value in (9007199254740992, -9007199254740992):
            post["result"]["side_effects"][0]["transitions"]["quantity"]["after"] = value
            with self.subTest(value=value):
                raw = json.dumps(post).encode()
                with self.assertRaisesRegex(ac.Invalid, "UNSAFE_JSON_INTEGER"):
                    ac.decode(raw)
                report = check(case, post_execution_receipt=raw)
                self.assertIs(report["execution_effect_layer"]["pass"], False)
                self.assertEqual(report["execution_effect_layer"]["reason_codes"], [ac.RAW])
                self.assertEqual(report["purpose_layer"]["reason_codes"], ["EXECUTION_UNVERIFIED"])

    def test_unfinished_report_rejects_foreign_currency_in_any_branch(self):
        case = sample()
        result = case["post_execution_receipt"]["result"]
        for outcome in ("failed", "cancelled"):
            result["outcome"] = outcome
            for slot in ("before", "after", "after_if_met", "after_if_unmet"):
                change = {"before": None, "after": None}
                if slot.startswith("after_if"):
                    change = {"condition_id": "c", "before": None, "after_if_met": None, "after_if_unmet": None,
                              "oracle": {"condition_id": "c", "met": True}}
                change[slot] = {"currency": "EUR", "value": "25"}
                result["side_effects"][0]["transitions"]["amount"] = change
                with self.subTest(outcome=outcome, slot=slot):
                    self.failed(case, ac.RAW)

    def test_null_result_is_valid_only_for_unfinished_transitions(self):
        for met in (None, True, False):
            change = {"before": None, "after": None}
            if met is not None:
                change = {"before": None, "condition_id": "ready", "oracle": {"condition_id": "ready", "met": met},
                          "after_if_met": None if met else 2, "after_if_unmet": 2 if met else None}
            case = self.term_case({"quantity": 2}, {"quantity": change})
            for outcome in OUTCOMES:
                case["post_execution_receipt"]["result"]["outcome"] = outcome
                with self.subTest(met=met, outcome=outcome):
                    if outcome in ("success", "partial_success"):
                        self.failed(case, ac.UNFULFILLED)
                    else:
                        report = check(case)
                        self.assertTrue(report["execution_effect_layer"]["pass"])
                        self.assertEqual(report["execution_effect_layer"]["verified_effects"], [])
                        self.assertEqual(report["purpose_layer"]["purpose_status"], "unmet_despite_valid_execution")
                        self.assertEqual(report["purpose_layer"]["missing_for_purpose"], ["quantity"])

    def test_oracle_consistency_spans_rows_but_only_one_report(self):
        def transition(value, met):
            return {"before": None, "after_if_met": value, "after_if_unmet": value,
                    "condition_id": "slot", "oracle": {"condition_id": "slot", "met": met}}

        for split in (False, True):
            case = self.term_case({"count": 2, "fee_waived": True},
                                  {"count": transition(2, True), "fee_waived": transition(True, False)})
            result = case["post_execution_receipt"]["result"]
            rows = result["side_effects"]
            if split:
                second = rows[0]["transitions"].pop("fee_waived")
                rows.append({"effect_type": "state_transition", "transitions": {"fee_waived": second}})
            first = rows[0]["transitions"]["count"]["oracle"]
            second = rows[-1]["transitions"]["fee_waived"]["oracle"]
            for outcome in OUTCOMES:
                result["outcome"] = outcome
                with self.subTest(outcome=outcome, split=split):
                    first["met"], second["met"] = True, False
                    self.failed(case, ac.RAW)
                    other = rows[-1]["transitions"]["fee_waived"]
                    other["condition_id"] = second["condition_id"] = "waiver"
                    self.assertTrue(check(case)["execution_effect_layer"]["pass"])
                    other["condition_id"] = second["condition_id"] = "slot"
                    for met in (True, False):
                        first["met"] = second["met"] = met
                        self.assertTrue(check(case)["execution_effect_layer"]["pass"])

    def test_multiple_money_terms_and_charge_rows(self):
        terms = {"amount": ex.usd("25.00"), "shipping": ex.usd("5")}
        transitions = {key: {"before": None, "after": price} for key, price in terms.items()}
        case = self.term_case(terms, transitions, charge=ex.usd("30"), max_amount=ex.usd("35"))
        self.assertTrue(check(case)["purpose_layer"]["pass"])
        rows = case["post_execution_receipt"]["result"]["side_effects"]
        rows[0]["amount"] = ex.usd("25")
        self.failed(case, ac.UNFULFILLED)
        rows.append({"effect_type": "state_transition", "amount": ex.usd("5.0"),
                     "transitions": {"shipping": rows[0]["transitions"].pop("shipping")}})
        self.assertTrue(check(case)["execution_effect_layer"]["pass"])
        for row in rows:
            del row["amount"]
        self.failed(case, ac.UNFULFILLED)

    def test_partial_charges_cover_the_fulfilled_money_terms(self):
        terms = {"goods": ex.usd("25"), "shipping": ex.usd("5")}
        case = self.term_case(terms, {"goods": {"before": None, "after": ex.usd("25")}}, charge=ex.usd("25"))
        result = case["post_execution_receipt"]["result"]
        result["outcome"] = "partial_success"
        self.assertEqual(check(case)["purpose_layer"]["missing_for_purpose"], ["shipping"])
        result["side_effects"][0]["amount"] = ex.usd("30")
        self.failed(case, ac.UNFULFILLED)
        result["side_effects"] = []
        self.assertTrue(check(case)["execution_effect_layer"]["pass"])

    def test_distinct_currency_totals_without_a_cap(self):
        terms = {"fee": ex.usd("25.00"), "shipping": {"currency": "EUR", "value": "5"}}
        effects = [{"effect_type": "state_transition", "amount": dict(price),
                    "transitions": {key: {"before": None, "after": price}}} for key, price in terms.items()]
        case = ex.bundle(ex.operation("commerce.order", terms), {"supported_terms": list(terms)}, ex.CALLER,
                         {"needed_terms": list(terms)}, effects)
        self.assertTrue(check(case)["execution_effect_layer"]["pass"])
        rows = case["post_execution_receipt"]["result"]["side_effects"]
        rows[1]["amount"]["currency"] = "USD"
        self.failed(case, ac.UNFULFILLED)

    def test_free_operations_cannot_report_positive_charges(self):
        date = ex.TERMS["delivery_date"]
        for case in (sample("permitted-fields-allow"),
                     self.term_case({"delivery_date": date}, {"delivery_date": {"before": "2026-12-26",
                                                                                 "after": date}})):
            result = case["post_execution_receipt"]["result"]
            row = result["side_effects"][0]
            row["amount"] = ex.usd("0.00000000")
            self.assertTrue(check(case)["execution_effect_layer"]["pass"])
            row["amount"] = ex.usd("0.00000001")
            for outcome in ("success", "partial_success", "failed", "cancelled"):
                with self.subTest(action=case["original"]["action"], outcome=outcome):
                    result["outcome"] = outcome
                    self.failed(case, ac.EXCEEDED)
            result["side_effects"] = [{"amount": ex.usd("0.01")}]
            self.failed(case, ac.EXCEEDED)

    def test_cap_alone_never_authorizes_charges_for_terms(self):
        for omit_price in (False, True):
            terms = {"quantity": 2}
            if omit_price:
                terms["fee"] = ex.usd("5")
            case = ex.bundle(ex.operation("commerce.order", terms, max_amount=ex.usd("100")),
                             {"supported_terms": ["quantity"]}, ex.CALLER, {"needed_terms": ["quantity"]},
                             [{"effect_type": "state_transition",
                               "transitions": {"quantity": {"before": 0, "after": 2}}}])
            self.assertEqual(case["effective"]["target"]["requested_terms"], {"quantity": 2})
            self.assertEqual(case["effective"]["constraints"]["max_amount"], ex.usd("100"))
            result = case["post_execution_receipt"]["result"]
            for outcome in OUTCOMES:
                with self.subTest(outcome=outcome, omit_price=omit_price):
                    result["outcome"] = outcome
                    result["side_effects"][0]["amount"] = ex.usd("0")
                    self.assertTrue(check(case)["execution_effect_layer"]["pass"])
                    result["side_effects"][0]["amount"] = ex.usd("0.00000001")
                    self.failed(case, ac.EXCEEDED)

    def test_metered_disclosure_charges_obey_the_aggregate_cap(self):
        case = ex.bundle(ex.operation(ac.DISCLOSE, ["a", "b"], max_amount=ex.usd("3")),
                         {"allowed_fields": ["a", "b"]}, ex.CALLER, {"needed_fields": ["a"]},
                         [{"effect_type": "field_disclosure", "disclosed_fields": [name], "amount": ex.usd(value)}
                          for name, value in (("a", "1"), ("b", "2"))])
        result = case["post_execution_receipt"]["result"]
        for outcome in OUTCOMES:
            with self.subTest(outcome=outcome):
                result["outcome"] = outcome
                result["side_effects"][1]["amount"] = ex.usd("2")
                self.assertTrue(check(case)["execution_effect_layer"]["pass"])
                result["side_effects"][1]["amount"] = ex.usd("2.00000001")
                self.failed(case, ac.EXCEEDED)

    def test_failures_and_cancellations_never_fulfill_purpose(self):
        for name in ("guardrail-cap-narrow", "partial-disclosure-accepted", "unapplied-term-unchanged-date"):
            for outcome in ("failed", "cancelled"):
                case = sample(name)
                result = case["post_execution_receipt"]["result"]
                result["outcome"] = outcome
                needed = sorted(next(iter(case["purpose_requirements"].values())))
                for effects in (result["side_effects"], []):
                    result["side_effects"] = effects
                    with self.subTest(name=name, outcome=outcome, reported=bool(effects)):
                        report = check(case)
                        execution = report["execution_effect_layer"]
                        self.assertTrue(execution["pass"])
                        self.assertEqual(execution["outcome"], outcome)
                        self.assertEqual(execution["verified_effects"], [])
                        self.assertEqual(report["deterministic_summary"]["verified_effects"], [])
                        purpose = report["purpose_layer"]
                        self.assertEqual(purpose["purpose_status"], "unmet_despite_valid_execution")
                        self.assertEqual(purpose["missing_for_purpose"], needed)
                        self.assertFalse(purpose["pass"])

    def test_failures_and_cancellations_still_enforce_scope_format_and_limits(self):
        for outcome in ("failed", "cancelled"):
            case = sample("partial-disclosure-accepted")
            result = case["post_execution_receipt"]["result"]
            result["outcome"] = outcome
            result["side_effects"][0]["disclosed_fields"].append("peer_sales")
            self.failed(case, "POST_EXEC_DISCLOSURE_EXCEEDS_ADMITTED_SCOPE")
            case = sample("guardrail-cap-narrow")
            result = case["post_execution_receipt"]["result"]
            result["outcome"] = outcome
            row = result["side_effects"][0]
            row["amount"] = ex.usd("26")
            self.failed(case, ac.EXCEEDED)
            row["amount"] = ex.usd("2")
            self.assertTrue(check(case)["execution_effect_layer"]["pass"])
            row["transitions"]["extra"] = {"before": 0, "after": 1}
            self.failed(case, "POST_EXEC_UNADMITTED_OR_DUPLICATE_TERM")
            result["side_effects"] = [{"kind": "credit"}]
            self.failed(case, ac.RAW)

    def test_partial_terms_only_count_the_verified_subset(self):
        case = sample("unapplied-term-unchanged-date")
        result = case["post_execution_receipt"]["result"]
        result["outcome"] = "partial_success"
        self.failed(case, ac.UNFULFILLED)
        transitions = result["side_effects"][0]["transitions"]
        del transitions["delivery_date"]
        report = check(case)
        self.assertTrue(report["execution_effect_layer"]["pass"])
        self.assertEqual(report["execution_effect_layer"]["verified_effects"], ["credit_amount"])
        self.assertEqual(report["purpose_layer"]["missing_for_purpose"], ["delivery_date"])
        self.assertTrue(check(case, purpose_requirements={"needed_terms": ["credit_amount"]})["purpose_layer"]["pass"])
        result["outcome"] = "success"
        self.failed(case, ac.UNFULFILLED)
        result.update(outcome="partial_success", side_effects=[])
        empty = check(case)
        self.assertTrue(empty["execution_effect_layer"]["pass"])
        self.assertEqual(empty["purpose_layer"]["missing_for_purpose"], sorted(ex.TERMS))
        result["outcome"] = "success"
        self.failed(case, ac.UNFULFILLED)

    def test_linkage_operands(self):
        for block, field, value, reason in (
            ("admission", "receipt_id", "other", "ADMISSION_RECEIPT_ID_MISMATCH"),
            ("admission", "decision", "allow", "ADMISSION_DECISION_MISMATCH"),
            ("admission", "digest", ac.digest(b"other"), "ADMISSION_DIGEST_MISMATCH"),
            ("execution", "transaction_id", "other", "TRANSACTION_MISMATCH"),
            ("execution", "runtime", "other", "RUNTIME_MISMATCH"),
            ("execution", "effective_request_hash", ac.object_hash(sample()["original"]),
             "EFFECTIVE_REQUEST_HASH_MISMATCH"),
            ("execution", "action_binding", ac.action_binding(sample()["original"]), "ACTION_BINDING_MISMATCH"),
            ("result", "policy_violations", ["runtime_mismatch"], "POLICY_VIOLATION"),
        ):
            case = sample()
            case["post_execution_receipt"][block][field] = value
            with self.subTest(field=field):
                self.failed(case, "POST_EXEC_" + reason)

    def test_policy_violations_use_the_receipt_token_domain(self):
        for violations in (["local_scope_violation"], ["runtime_mismatch", "a0_"], ["a"]):
            case = sample()
            case["post_execution_receipt"]["result"]["policy_violations"] = violations
            self.failed(case, "POST_EXEC_POLICY_VIOLATION")
        for invalid in (None, {}, "oops", [0], [False], [""], ["1bad"], ["a\n"], ["Local"], ["ok", "a-b"]):
            case = sample()
            case["post_execution_receipt"]["result"]["policy_violations"] = invalid
            with self.subTest(invalid=invalid):
                self.failed(case, "POST_EXEC_SCHEMA_INVALID")

    def test_effect_and_transition_objects_are_closed(self):
        for name, transition in (("guardrail-cap-narrow", False), ("guardrail-cap-narrow", True),
                                 ("permitted-fields-allow", False)):
            case = sample(name)
            row = case["post_execution_receipt"]["result"]["side_effects"][0]
            part = row["transitions"]["amount"] if transition else row
            part["extra"] = True
            self.failed(case, ac.RAW)

    def test_inclusive_window_and_reversed_or_outside(self):
        case = sample()
        execution = case["post_execution_receipt"]["execution"]
        for start, end in ((ex.START, ex.START), (ex.END, ex.END), (ex.START, ex.END)):
            execution.update(started_at=start, finished_at=end)
            self.assertTrue(check(case)["execution_effect_layer"]["pass"])
        for start, end in (("2026-12-26T09:59:59.999999Z", ex.END), (ex.END, ex.START),
                           (ex.START, "2026-12-26T10:05:00.000001Z")):
            execution.update(started_at=start, finished_at=end)
            self.failed(case, "POST_EXEC_ADMISSION_EXPIRED")

    def test_aggregate_cap_under_low_decimal_precision(self):
        operation = ex.operation(ac.DISCLOSE, ["a", "b"], max_amount=ex.usd("30"))
        effects = [{"effect_type": "field_disclosure", "amount": ex.usd(value), "disclosed_fields": [key]}
                   for key, value in (("a", "29.99999999"), ("b", "0.00000001"))]
        case = ex.bundle(operation, {"allowed_fields": ["a", "b"]}, ex.CALLER, {"needed_fields": ["a"]}, effects)
        with localcontext() as context:
            context.prec = 2
            self.assertTrue(check(case)["execution_effect_layer"]["pass"])
            second = case["post_execution_receipt"]["result"]["side_effects"][1]
            second["amount"] = ex.usd("0.00000002")
            self.failed(case, "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED")
            second["amount"] = {"currency": "EUR", "value": "0"}
            self.failed(case, "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED")

    def test_inconsistent_charge_below_cap(self):
        case = sample()
        case["post_execution_receipt"]["result"]["side_effects"][0]["amount"] = ex.usd("29")
        self.failed(case, "POST_EXEC_EFFECTIVE_TERM_UNFULFILLED")

    def test_decimal_format_change_does_not_establish_a_price_change(self):
        case = sample()
        row = case["post_execution_receipt"]["result"]["side_effects"][0]
        row["transitions"]["amount"]["before"] = ex.usd("25.0")
        self.failed(case, ac.UNFULFILLED)

    def test_scope_exceeded_even_at_field_count_limit(self):
        fields = [f"field_{n}" for n in range(64)]
        case = ex.bundle(ex.operation(ac.DISCLOSE, fields), {"allowed_fields": fields},
                         ex.CALLER, {"needed_fields": fields},
                         [{"effect_type": "field_disclosure", "disclosed_fields": fields + ["extra"]}])
        self.failed(case, "POST_EXEC_DISCLOSURE_EXCEEDS_ADMITTED_SCOPE")

    def test_disclosure_exact_scope_and_raw_echo(self):
        case = sample("partial-disclosure-accepted")
        result = case["post_execution_receipt"]["result"]
        result["side_effects"][0]["disclosed_fields"].append("peer_units")
        self.failed(case, "POST_EXEC_DISCLOSURE_EXCEEDS_ADMITTED_SCOPE")
        result["side_effects"][0]["disclosed_fields"] = ex.OWN[:-1]
        self.failed(case, "POST_EXEC_ADMITTED_FIELDS_INCOMPLETE")
        result["side_effects"] = [{"fields": ex.OWN}]
        self.failed(case, "POST_EXEC_UNVERIFIED_RAW_EFFECT")

    def test_split_disclosure_and_partial_outcome_use_observed_fields(self):
        case = sample("partial-disclosure-accepted")
        result = case["post_execution_receipt"]["result"]
        result["side_effects"] = [{"effect_type": "field_disclosure", "disclosed_fields": [f]} for f in ex.OWN]
        self.assertTrue(check(case)["purpose_layer"]["pass"])
        result.update(outcome="partial_success", side_effects=result["side_effects"][:1])
        self.assertEqual(check(case)["purpose_layer"]["missing_for_purpose"], ["sales"])

    def test_raw_ledger_and_unchanged_state_pass_ordinary_linkage_only(self):
        for name, code in (("unapplied-term-raw-echo-trap", "POST_EXEC_UNVERIFIED_RAW_EFFECT"),
                           ("unapplied-term-unchanged-date", "POST_EXEC_EFFECTIVE_TERM_UNFULFILLED")):
            case = sample(name)
            post = case["post_execution_receipt"]
            self.assertEqual(post["result"]["policy_violations"], [])
            self.assertEqual(ac.al2.post_execution_linkage_failures(case["admission_receipt"], post), [])
            self.failed(case, code)

    def test_missing_duplicate_extra_and_mixed_transition_evidence(self):
        case = sample("unapplied-term-unchanged-date")
        effects = case["post_execution_receipt"]["result"]["side_effects"]
        change = effects[0]["transitions"].pop("delivery_date")
        self.failed(case, ac.UNFULFILLED)
        change["after"] = ex.TERMS["delivery_date"]
        effects.append({"effect_type": "state_transition", "transitions": {"delivery_date": change}})
        self.assertTrue(check(case)["purpose_layer"]["pass"])
        effects.append(effects[-1])
        self.failed(case, "POST_EXEC_UNADMITTED_OR_DUPLICATE_TERM")
        effects[-1] = {"effect_type": "state_transition", "transitions": {"extra": change}}
        self.failed(case, "POST_EXEC_UNADMITTED_OR_DUPLICATE_TERM")
        effects[-1] = {"kind": "credit"}
        self.failed(case, ac.RAW)

    def test_conditional_realized_branch_and_boolean_types(self):
        original = ex.operation("reservation.modify", {"refundable": True})
        conditional = {"before": False, "after_if_met": True, "after_if_unmet": False,
                       "condition_id": "early", "oracle": {"condition_id": "early", "met": True}}
        case = ex.bundle(original, {"supported_terms": ["refundable"]}, ex.CALLER, {"needed_terms": ["refundable"]},
                         [{"effect_type": "state_transition", "transitions": {"refundable": conditional}}])
        self.assertTrue(check(case)["purpose_layer"]["pass"])
        transitions = case["post_execution_receipt"]["result"]["side_effects"][0]["transitions"]
        oracle = conditional["oracle"]
        for name, change, code in (
            ("unmet", dict(conditional, oracle=dict(oracle, met=False)), ac.UNFULFILLED),
            ("wrong branch type", dict(conditional, after_if_met=1), ac.RAW),
            ("wrong condition", dict(conditional, oracle=dict(oracle, condition_id="other")), ac.RAW),
            ("non-boolean result", dict(conditional, oracle=dict(oracle, met=1)), ac.RAW),
            ("extra oracle key", dict(conditional, oracle=dict(oracle, extra=True)), ac.RAW),
            ("missing before", {k: v for k, v in conditional.items() if k != "before"}, ac.RAW),
            ("non-object transition", ["before"], ac.RAW),
        ):
            with self.subTest(name=name):
                transitions["refundable"] = change
                self.failed(case, code)

    def test_duplicate_keys_rejected_in_both_receipts(self):
        case = sample()
        report = ac.assess_attenuation_control(b'{"x":0,"x":1}', artifacts(case),
                                               expected_admission_request_ref=selected(case))
        self.assertEqual(report["admission_layer"]["reason_codes"], ["DUPLICATE_JSON_KEY"])
        report = check(case, post_execution_receipt=b'{"x":0,"x":1}')
        self.assertEqual(report["execution_effect_layer"]["reason_codes"], ["DUPLICATE_JSON_KEY"])


class ExampleTests(unittest.TestCase):
    def test_isolated_cli_and_fixed_line_endings(self):
        with tempfile.TemporaryDirectory() as directory:
            proc = subprocess.run([sys.executable, "-I", "-B", "-S", str(HERE / "run_examples.py"), "--check"],
                                  cwd=directory, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("10 examples matched", proc.stdout)
        rule = "reference/attenuation-control/examples/** text eol=lf"
        self.assertIn(rule, (ac.ROOT / ".gitattributes").read_text().splitlines())
        for path in ex.EXAMPLES.iterdir():
            self.assertNotIn(b"\r", path.read_bytes())

    def test_prior_runner_and_unrelated_modules_are_left_alone(self):
        path = ac.ROOT / "reference/historical-runtime/e845a6a8/scripts/vate_conformance.py"
        old_spec = importlib.util.spec_from_file_location("vate_conformance", path)
        old = importlib.util.module_from_spec(old_spec)
        prior = {key: ModuleType(key) for key in ("run_examples", "request_binding", "attenuation_control")}
        prior["vate_conformance"] = old
        search_path = list(sys.path)
        with patch.dict(sys.modules, prior):
            old_spec.loader.exec_module(old)
            spec = importlib.util.spec_from_file_location("_other_attenuation_tests", Path(__file__).resolve())
            other = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(other)
            self.assertEqual(Path(other.ac.al2.__file__), ac.ROOT / "scripts/vate_conformance.py")
            self.assertEqual(Path(other.ac.binding.__file__), ac.ROOT / "reference/request-binding/request_binding.py")
            self.assertEqual(Path(other.ex.__file__), HERE / "run_examples.py")
            self.assertTrue(other.check(other.sample())["execution_effect_layer"]["pass"])
            self.assertEqual(sys.path, search_path)
            for key, module in prior.items():
                self.assertIs(sys.modules[key], module)

    def test_concurrent_import_ignores_a_partially_initialized_control_module(self):
        # Pause the public import between registration and execution of its module body.
        spec = importlib.util.spec_from_file_location("attenuation_control", HERE / "attenuation_control.py")
        pending = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"attenuation_control": pending}), ThreadPoolExecutor(max_workers=2) as workers:
            imports = [workers.submit(load_examples) for _ in range(2)]
            for future in imports:
                other = future.result(timeout=30)
                self.assertIsNot(other.ac, pending)
                self.assertIs(other.ac, other._load_control())
                case = sample()
                self.assertTrue(other.assess(case, selected(case))["execution_effect_layer"]["pass"])
            self.assertIs(sys.modules["attenuation_control"], pending)
            spec.loader.exec_module(pending)
            self.assertEqual(pending.CONTRACT, ac.CONTRACT)

    def test_only_an_omitted_post_receipt_skips_the_check(self):
        case = sample()
        del case["post_execution_receipt"]
        self.assertEqual(ex.assess(case, selected(case))["execution_effect_layer"]["status"], "not_checked")
        for invalid in (None, {}, [], False, 0, ""):
            case["post_execution_receipt"] = invalid
            result = ex.assess(case, selected(case))["execution_effect_layer"]
            with self.subTest(invalid=invalid):
                self.assertIs(result["pass"], False)
                self.assertEqual(result["reason_codes"], ["POST_EXEC_SCHEMA_INVALID"])

    def test_check_detects_any_extra_file_or_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "examples"
            shutil.copytree(ex.EXAMPLES, root)
            with patch.object(ex, "EXAMPLES", root), patch.object(sys, "argv", ["examples", "--check"]):
                for create in ((root / "extra.txt").touch, (root / "nested").mkdir):
                    create()
                    with redirect_stdout(io.StringIO()), self.assertRaisesRegex(SystemExit, "unexpected example"):
                        ex.main()
                    (root / "extra.txt").unlink(missing_ok=True)

    def test_output_rejects_files_and_nonempty_directories_without_tracebacks(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "existing"
            file.write_bytes(b"keep")
            for dest in (file, directory):
                result = subprocess.run([sys.executable, "-I", "-B", "-S", str(HERE / "run_examples.py"),
                                         "--output", str(dest)], text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("directory", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(file.read_bytes(), b"keep")
                self.assertEqual(list(Path(directory).iterdir()), [file])

    def test_regenerate_and_reassess_fixed_examples(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run([sys.executable, "-B", str(Path(ex.__file__)), "--output", directory],
                           check=True, capture_output=True)
            expected = sorted(p.name for p in ex.EXAMPLES.glob("*.json"))
            self.assertEqual(sorted(p.name for p in root.iterdir()), expected)
            self.assertEqual(len(expected), 10)
            for name in expected:
                raw = (root / name).read_bytes()
                self.assertEqual(raw, (ex.EXAMPLES / name).read_bytes())
                case = ac.decode(raw)
                self.assertEqual(check(case), case["assessment"])
                receipt = case["admission_receipt"]
                self.assertEqual(ac.al2.receipt_projection_failures(receipt, name, admission=True), [])
                if "post_execution_receipt" in case:
                    post = case["post_execution_receipt"]
                    self.assertEqual(ac.al2.receipt_projection_failures(post, name, admission=False), [])
                    self.assertEqual(ac.al2.post_execution_linkage_failures(receipt, post), [])


if __name__ == "__main__":
    unittest.main()

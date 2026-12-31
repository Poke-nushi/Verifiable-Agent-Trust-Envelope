"""Exercise selection, predecessor state, observation loss and strict comparison."""

import base64
from collections import defaultdict
from collections.abc import Mapping
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().with_name("lineage_comparison.py")
spec = importlib.util.spec_from_file_location("_lineage_vectors", SCRIPT.with_name("parity_vectors.py"))
pv = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pv)
lc = pv.lc
ac, ex = lc.ac, lc.ex
RESOLVED = "C04"
DRIFT = "C05"
STALE = "C06"
INDEPENDENT = "C07"
OPEN = "C08"
ACCEPTED = "C01"
SPLIT = "C02"
SILENT = "C03"
PARTIAL = "C09"
OVER = "C10"
FREE = "C11"
ECHO = "C12"
PENDING = "C13"
DECLINED = "C14"


def selected(raw):
    return {"permit_bytes": raw, "authorized_permit_ref": ac.reference(raw)}


class LineageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = lc.scenarios()["cases"]

    def assert_lineage(self, status, code=None, name=RESOLVED, **changes):
        report = lc.assess_hold_lineage(**{**lc.inputs(self.cases[name]), **changes})
        self.assertEqual(report["lineage_layer"], {"lineage_status": status, "pass": code is None,
                                                   "reason_codes": [] if code is None else [code]})
        return report["assessment"]

    def test_semantic_vectors(self):
        names = set()
        for name, case, layer, code in pv.semantic_cases(self.cases):
            with self.subTest(name=name):
                self.assertNotIn(name, names)
                names.add(name)
                result = lc.read_case(case)
                actual = result["lineage_layer"] if layer == "lineage_layer" else result["assessment"][layer]
                self.assertIs(actual["pass"], code is None)
                self.assertEqual(actual["reason_codes"], [code] if code else [])
                if layer == "lineage_layer":
                    self.assertIs(lc.reader_decision(result)["should_execute"], code is None)
                    if name.startswith(("held/", "uncapped/", "prior/orphan-", "selector/")):
                        self.assertTrue(result["assessment"]["admission_layer"]["pass"])
                        full, _ = lc.ledger_inputs(case)
                        self.assertEqual(lc.plain_ledger_full(full), lc.reader_decision(result))
        self.assertIn("selector/prior_attempt_state", names)

    def test_artifacts_are_read_once_including_shared_allow_references(self):
        class Once(Mapping):
            def __init__(self, data):
                self.data, self.read = data, set()

            def __len__(self):
                return len(self.data)

            def __iter__(self):
                return iter(self.data)

            def __getitem__(self, key):
                if key in self.read:
                    raise AssertionError("second artifact read")
                self.read.add(key)
                return self.data[key]

        args = lc.inputs(self.cases[RESOLVED])
        for key in ("artifacts", "prior_artifacts"):
            args[key] = Once(args[key])
        self.assertEqual(lc.assess_hold_lineage(**args), lc.read_case(self.cases[RESOLVED]))
        for key in ("artifacts", "prior_artifacts"):
            self.assertEqual(args[key].read, args[key].data.keys())

    def test_missing_artifacts_do_not_invoke_a_default_factory(self):
        args = lc.inputs(self.cases[ACCEPTED])
        pin = args["expected_admission_request_ref"]
        for table, code in ((defaultdict(bytes), "ARTIFACT_NOT_SUPPLIED"),
                            (defaultdict(bytes, {pin["uri"]: None}), "SCHEMA_INVALID")):
            before = dict(table)
            report = ac.assess_attenuation_control(args["admission_receipt_bytes"], table,
                                                   expected_admission_request_ref=pin)
            self.assertEqual(report["admission_layer"]["reason_codes"], [code])
            self.assertEqual(table, before)

    def test_numeric_options_never_grant_permission_or_purpose(self):
        for number in (0, -0.0, 1, 1.0):
            with self.subTest(number=number):
                args = lc.inputs(self.cases[ACCEPTED])
                checked = ac.assess_attenuation_control
                receipt = args.pop("admission_receipt_bytes")
                caller = checked(receipt, **{**args, "caller_policy": {"accept_partial": number}})
                self.assertEqual(caller["caller_acceptance_layer"]["reason_codes"], ["INVALID_CALLER_POLICY"])
                goal = checked(receipt, **{**args, "purpose_requirements": {"needed_fields": [number]}})
                self.assertEqual(goal["purpose_layer"]["reason_codes"], ["SCHEMA_INVALID"])
                self.assertIs(goal["purpose_layer"]["pass"], False)

    def test_permit_selection_is_external_and_byte_exact(self):
        raw = ac.encode(self.cases[RESOLVED]["permit"])
        for changes in ({"authorized_permit_ref": None}, {"permit_bytes": None}, {"permit_bytes": b" " + raw},
                        {"authorized_permit_ref": ac.reference(b"{}")}, {"authorized_permit_ref": {}}):
            self.assert_lineage(lc.UNCONFIRMED, "PERMIT_NOT_SELECTED", **changes)
        for invalid in (b'{"x":1,"x":2}', b"[]", b"1e0", b"9007199254740992", raw[:-1] + b',"extra":0}'):
            self.assert_lineage(lc.UNCONFIRMED, "PERMIT_SCHEMA_INVALID", **selected(invalid))
        self.assert_lineage(lc.RESOLVED, **selected(b"\n" + raw))

    def test_permit_window_subject_preimage_and_cap(self):
        permit = self.cases[RESOLVED]["permit"]
        for field, value, code in (
            *((k, "other", "PERMIT_SUBJECT_MISMATCH") for k in lc.SUBJECT),
            ("issued_at", "2026-12-26T10:00:59.999999Z", "PERMIT_BEFORE_HOLD"),
            ("issued_at", "2026-12-26T10:02:00.000001Z", "PERMIT_AFTER_SUBMISSION"),
            ("expires_at", "2026-12-26T10:04:59.999999Z", "SUBMISSION_OUTLASTS_PERMIT"),
            ("approved_operation_hash", ac.object_hash({}), "PERMIT_OPERATION_MISMATCH"),
            ("approved_operation_hash", permit["approved_operation_hash"] + "\n", "PERMIT_SCHEMA_INVALID"),
            ("approved_max_amount", ex.usd("30.00000001"), "PERMIT_AMOUNT_MISMATCH"),
            ("approved_max_amount", ex.usd("29.99999999"), "PERMIT_AMOUNT_MISMATCH"),
            ("approved_max_amount", {"currency": "EUR", "value": "30"}, "PERMIT_AMOUNT_MISMATCH"),
        ):
            with self.subTest(field=field, value=value):
                self.assert_lineage(lc.UNCONFIRMED, code, **selected(ac.encode({**permit, field: value})))
        for issued in ("2026-12-26T11:01:00+01:00", lc.SUBMITTED):
            self.assert_lineage(lc.RESOLVED, **selected(ac.encode({**permit, "issued_at": issued})))
        self.assert_lineage(lc.RESOLVED, **selected(ac.encode({k: v for k, v in permit.items() if k != "approved_max_amount"})))

    def test_named_hold_requires_raw_prior_receipt_and_bound_artifacts(self):
        raw = lc.inputs(self.cases[RESOLVED])["prior_admission_receipt_bytes"]
        for missing in (None, raw + b"\n", "invalid"):
            self.assert_lineage(lc.MISMATCH, "HOLD_REFERENCE_MISMATCH", prior_admission_receipt_bytes=missing)
        for changes in ({"prior_artifacts": {}}, {"prior_expected_admission_request_ref": None}):
            self.assert_lineage(lc.MISMATCH, "NOT_A_HOLD", **changes)
        self.assert_lineage(lc.MISMATCH, "PRIOR_ATTEMPT_STATE_UNCONFIRMED", prior_attempt_state="confirmed_unused_or_closed")

    def test_hold_target_and_subject_are_rechecked_even_on_reselected_permit(self):
        case = self.cases[RESOLVED]
        for key, value in (("quantity", 59), ("delivery_date", "2027-01-16"), ("goods", ex.usd("24"))):
            op = deepcopy(case["original"])
            op["target"]["requested_terms"][key] = value
            attempt = lc._attempt(op, {"supported_terms": list(op["target"]["requested_terms"])}, "ucp")
            permit = {**case["permit"], "approved_operation_hash": ac.object_hash(op)}
            self.assert_lineage(lc.MISMATCH, "PERMIT_CANDIDATE_MISMATCH", **lc.attempt_inputs(attempt),
                                **selected(ac.encode(permit)))
        original = case["prior"]["original"]
        req = deepcopy(case["prior"]["admission_request"])
        req["principal"] = "another-principal"
        raw, _ = ac.issue_admission(ac.encode(req), ac.encode(original),
                                    receiver_policy={**ex.POLICY, "supported_terms": list(original["target"]["requested_terms"]),
                                                     "constraints": {"max_amount": ex.usd("30.00")},
                                                     "term_replacements": {"quantity": 60}},
                                    issued_at=lc.ISSUED, receipt_id="r", verifier_id="v")
        prior = {**case["prior"], "admission_request": req, "admission_receipt": ac.decode(raw),
                 "expected_admission_request_ref": ac.reference(ac.encode(req))}
        permit = {**case["permit"], "resolves_hold_receipt_ref": ac.reference(raw)}
        self.assert_lineage(lc.UNCONFIRMED, "PERMIT_SUBJECT_MISMATCH", **selected(ac.encode(permit)),
                            **{"prior_" + k: v for k, v in lc.attempt_inputs(prior).items()})

    def test_independent_permit_needs_no_denial_but_cannot_override_open_gate(self):
        self.assert_lineage(lc.INDEPENDENT, name=INDEPENDENT)
        self.assert_lineage(lc.INDEPENDENT, name=OPEN, prior_attempt_state="confirmed_unused_or_closed")
        for state in (None, "not_executable", "unresolved_open"):
            self.assert_lineage(lc.OPEN, "UNFENCED_EXECUTABLE_PREDECESSOR", OPEN, prior_attempt_state=state)
        self.assert_lineage(lc.OPEN, "UNFENCED_EXECUTABLE_PREDECESSOR", INDEPENDENT, prior_attempt_state="unresolved_open")
        self.assert_lineage(lc.INDEPENDENT, **selected(ac.encode(self.cases[INDEPENDENT]["permit"])))
        denied = lc._attempt(self.cases[RESOLVED]["original"], {"supported_terms": []}, "ucp", prior=True)
        prior = {"prior_" + k: v for k, v in lc.attempt_inputs(denied).items()}
        permit = {**self.cases[RESOLVED]["permit"], "resolves_hold_receipt_ref": ac.reference(prior["prior_admission_receipt_bytes"])}
        self.assert_lineage(lc.MISMATCH, "NOT_A_HOLD", **prior, **selected(ac.encode(permit)))
        self.assert_lineage(lc.INDEPENDENT, name=INDEPENDENT, prior_attempt_state="not_executable", **prior)

    def test_successor_gate_and_caller_have_distinct_effects(self):
        op = self.cases[RESOLVED]["original"]
        allowed = list(op["target"]["requested_terms"])
        for policy in ({"supported_terms": []}, {"supported_terms": allowed, "term_replacements": {"quantity": 30}},
                       {"supported_terms": ["quantity"]}):
            attempt = lc._attempt(op, policy, "ucp")
            self.assert_lineage(lc.MISMATCH, "SUCCESSOR_NOT_EXECUTABLE", **lc.attempt_inputs(attempt))
        attempt = lc._attempt(op, {"supported_terms": allowed, "constraints": {"max_amount": ex.usd("25.00")}}, "ucp")
        self.assert_lineage(lc.RESOLVED, post_execution_receipt=None, **lc.attempt_inputs(attempt))
        report = self.assert_lineage(lc.RESOLVED, caller_policy={"required_terms": ["shipping"]})
        self.assertFalse(report["caller_acceptance_layer"]["caller_should_execute"])
        self.assertEqual(report["execution_effect_layer"]["reason_codes"], ["POST_EXEC_CALLER_ACCEPTANCE_VIOLATED"])


class ComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = lc.scenarios()["cases"]
        cls.report = lc.check()

    def test_fixed_decisions(self):
        success = lc.decision(True, True, True)
        rejected = lc.decision(True, False)
        blocked = lc.decision(False)
        expected = {ACCEPTED: success, SPLIT: lc.decision(True, True, False), SILENT: rejected,
                    RESOLVED: success, DRIFT: blocked, STALE: blocked, INDEPENDENT: success, OPEN: blocked,
                    PARTIAL: success, OVER: rejected, FREE: rejected, ECHO: rejected,
                    PENDING: lc.decision(True), DECLINED: blocked}
        self.assertEqual(expected.keys(), self.cases.keys())
        self.assertEqual(self.report["summary"], {"plain_ledger_full_matches": 14, "plain_ledger_conventional": {
            "false_executions": 4, "false_report_acceptances": 2, "false_rejections": 0, "insufficient_purpose": 5}})
        errors = {SILENT: "POST_EXEC_ADMITTED_FIELDS_INCOMPLETE", OVER: ac.UNFULFILLED, FREE: ac.EXCEEDED,
                  ECHO: ac.RAW, DECLINED: "POST_EXEC_CALLER_ACCEPTANCE_VIOLATED"}
        lineage = {RESOLVED: (lc.RESOLVED, []), DRIFT: (lc.MISMATCH, ["PERMIT_CANDIDATE_MISMATCH"]),
                   STALE: (lc.UNCONFIRMED, ["PERMIT_BEFORE_HOLD"]), INDEPENDENT: (lc.INDEPENDENT, []),
                   OPEN: (lc.OPEN, ["UNFENCED_EXECUTABLE_PREDECESSOR"]), PENDING: (lc.RESOLVED, [])}
        for key, row in self.report["cases"].items():
            with self.subTest(key=key):
                self.assertEqual(row["decision"], expected[key])
                self.assertEqual(row["plain_ledger_full"], expected[key])
                conventional = row["plain_ledger_conventional"]
                self.assertEqual(row["slug"], lc.SLUGS[key])
                self.assertEqual(conventional["false_rejections"], [])
                self.assertEqual(conventional["false_pass"], ["accept_report"] if key in (SILENT, ECHO) else
                                 ["should_execute"] if expected[key] == blocked else [])
                self.assertEqual(conventional["insufficient"], ["purpose_satisfied"] if expected[key]["accept_report"] else [])
                self.assertTrue(conventional["required_additional_observation"])
                reader = row["vate"]
                self.assertEqual(reader["assessment"]["execution_effect_layer"]["reason_codes"],
                                 [errors[key]] if key in errors else [])
                layer = reader["lineage_layer"]
                self.assertEqual((layer["lineage_status"], layer["reason_codes"]) if layer else None, lineage.get(key))

    def test_same_observations_different_questions(self):
        accepted, limited = lc.ledger_inputs(self.cases[ACCEPTED])
        self.assertEqual(limited, lc.ledger_inputs(self.cases[SPLIT])[1])
        self.assertEqual(limited, lc.ledger_inputs(self.cases[SILENT])[1])
        self.assertEqual(lc.plain_ledger_full(accepted), lc.decision(True, True, True))
        accepted["purpose"] = {"needed_fields": ["district_total"]}
        self.assertEqual(lc.plain_ledger_full(accepted), lc.decision(True, True, False))
        self.assertEqual(lc.ledger_inputs(self.cases[STALE])[1], lc.ledger_inputs(self.cases[OPEN])[1])
        changed = deepcopy(self.cases[ACCEPTED])
        changed["admission_request"]["transaction_id"] = "another-order"
        with self.assertRaisesRegex(ValueError, "selected request"):
            lc.ledger_inputs(changed)

    def assert_full(self, case, expected):
        full, limited = lc.ledger_inputs(case)
        self.assertEqual(lc.reader_decision(lc.read_case(case)), expected)
        self.assertEqual(lc.plain_ledger_full(full), expected)
        return limited

    def test_null_prior_options_do_not_claim_a_predecessor(self):
        case = {**self.cases[INDEPENDENT], "prior_artifacts": None, "prior_expected_admission_request_ref": None}
        self.assert_full(case, lc.decision(True, True, True))

    def test_invalid_purpose_is_unavailable_even_when_the_gate_is_open(self):
        for name, accepted in ((PENDING, None), (RESOLVED, True)):
            case = {**self.cases[name], "purpose_requirements": {}}
            self.assertEqual(lc.read_case(case)["assessment"]["purpose_layer"]["status"], "invalid_requirements")
            self.assert_full(case, lc.decision(True, accepted))

    def test_reauthorization_with_further_narrowing_or_implicit_price_limits(self):
        base = pv.bounded_hold(self.cases[RESOLVED])
        self.assert_full(base, lc.decision(True))
        narrowed = pv.successor(base, base["original"], constraints={
            "max_amount": ex.usd("25"), "tool_allowlist": ["read"],
            "target_resource": "store:42/record", "expires_at": "2026-12-26T10:03:00Z"})
        self.assert_full(narrowed, lc.decision(True))
        edit = narrowed["admission_receipt"]["attenuation"]["changes"][1]
        self.assertEqual(edit["path"], "/constraints/max_amount")
        edit.update(path="/constraints/max_amount/value", **{"from": "30.00", "to": "25"})
        self.assert_full(narrowed, lc.decision(True))
        narrowed["caller_policy"]["allow_envelope_narrowing"] = False
        self.assert_full(narrowed, lc.decision(False))
        for name in (RESOLVED, INDEPENDENT):
            op = deepcopy(self.cases[name]["original"])
            del op["constraints"]["max_amount"]
            uncapped = pv.successor(self.cases[name], op)
            for limit, allowed in (("25", True), ("24.99999999", False)):
                pv._select(uncapped, approved_max_amount=ex.usd(limit))
                self.assert_full(uncapped, lc.decision(allowed))

    def test_semantic_equivalence_and_unchanged_transitions(self):
        terms = {"goods": ex.usd("25.00"), "deadline": "2027-01-01T00:00:00.000001Z"}
        op = ex.operation("commerce.order", terms)
        case = pv.bundle(op, {"supported_terms": list(terms)}, ex.CALLER, {"needed_terms": list(terms)})
        realized = {"goods": ex.usd("25"), "deadline": "2027-01-01T09:00:00.000001+09:00"}
        for key in (None, "goods", "deadline"):
            effect = lc._state(realized, ex.usd("25"))
            if key:
                effect["transitions"][key]["before"] = terms[key]
            lc._report(case, [effect])
            # The bundle starts at 10:00 and remains valid through 10:05.
            self.assert_full(case, lc.decision(True, False) if key else lc.decision(True, True, True))

    def test_incomplete_reports_never_credit_purpose(self):
        for outcome in ("failed", "cancelled"):
            for name in (ACCEPTED, PARTIAL):
                case = deepcopy(self.cases[name])
                result = case["post_execution_receipt"]["result"]
                result["outcome"] = outcome
                self.assert_full(case, lc.decision(True, True, False))
                if name == PARTIAL:
                    for value, valid in (("0", True), ("30", True), ("30.00000001", False)):
                        result["side_effects"][0]["amount"] = ex.usd(value)
                        self.assert_full(case, lc.decision(True, valid, False if valid else None))

    def test_escaped_term_names_and_per_currency_charges(self):
        prices = {"a~/b": ex.usd("1.25"), "a~1/b": ex.usd("2.75"), "a/b": ex.usd("8"),
                  "tax": {"currency": "JPY", "value": "4"}}
        retained = {key: value for key, value in prices.items() if key != "a/b"}
        terms = {**prices, "remove/~01": 1, "remove~1/": "no"}
        case = pv.bundle(ex.operation("commerce.order", terms), {"supported_terms": list(retained)},
                         ex.CALLER, {"needed_terms": list(retained)},
                         [lc._state({key: value}, value) for key, value in retained.items()])
        limited = self.assert_full(case, lc.decision(True, True, True))
        self.assertEqual(limited["summary"]["charged"], {"USD": "4.00", "JPY": "4"})
        self.assertTrue(lc.plain_ledger_conventional(limited)["accept_report"])
        limited["summary"]["charged"] = {"USD": "3", "JPY": "5"}
        self.assertFalse(lc.plain_ledger_conventional(limited)["accept_report"])
        case = deepcopy(self.cases[FREE])
        case["post_execution_receipt"]["result"]["side_effects"][0]["amount"] = ex.usd("0.00000000")
        limited = self.assert_full(case, lc.decision(True, True, True))
        self.assertEqual(limited["summary"]["charged"], {"USD": "0.00000000"})
        self.assertTrue(lc.plain_ledger_conventional(limited)["accept_report"])

    def test_totals_can_exceed_the_width_of_an_individual_amount(self):
        prices = {key: ex.usd("999999999999999999.99999999") for key in ("goods", "shipping")}
        case = pv.bundle(ex.operation("commerce.order", prices), {"supported_terms": list(prices)},
                         ex.CALLER, {"needed_terms": list(prices)},
                         [lc._state({key: value}, value) for key, value in prices.items()])
        limited = self.assert_full(case, lc.decision(True, True, True))
        self.assertEqual(limited["summary"]["charged"], {"USD": "1999999999999999999.99999998"})
        self.assertTrue(lc.plain_ledger_conventional(limited)["accept_report"])
        limited["summary"]["charged"]["USD"] = "1999999999999999999.99999997"
        self.assertFalse(lc.plain_ledger_conventional(limited)["accept_report"])

    def test_count_false_rejections_separately_from_missing_answers(self):
        for returned, rejected in ((lc.decision(False), ["should_execute"]),
                                   (lc.decision(True, False), ["accept_report"])):
            with patch.object(lc, "plain_ledger_conventional", return_value=returned):
                result = lc.compare_ledgers(self.cases[ACCEPTED], lc.decision(True, True, True))
                conventional = result["plain_ledger_conventional"]
                self.assertEqual(conventional["false_rejections"], rejected)
                self.assertIn("purpose_satisfied", conventional["insufficient"])

    def test_controls_recompute_without_reader_or_case_id(self):
        with patch.object(lc, "read_case", side_effect=AssertionError), patch.object(ac, "assess_attenuation_control", side_effect=AssertionError):
            for name, row in self.report["cases"].items():
                full, conventional = lc.ledger_inputs(self.cases[name])
                self.assertEqual(lc.plain_ledger_full(full), row["plain_ledger_full"])
                self.assertEqual(lc.plain_ledger_conventional(conventional)["accept_report"],
                                 row["plain_ledger_conventional"]["accept_report"])
            full, limited = lc.ledger_inputs(self.cases[OVER])
            full["result"]["side_effects"][0]["amount"] = ex.usd("25.00")
            self.assertTrue(lc.plain_ledger_full(full)["accept_report"])
            limited["summary"]["charged"]["USD"] = "35.01"
            self.assertFalse(lc.plain_ledger_conventional(limited)["accept_report"])
            limited["scope"] = "different"
            self.assertFalse(lc.plain_ledger_conventional(limited)["should_execute"])

    def test_conditional_completion_and_raw_echo_have_the_same_final_row(self):
        case = deepcopy(self.cases[ECHO])
        terms = case["effective"]["target"]["requested_terms"]
        transitions = {
            key: {"before": None, "condition_id": "slot-available",
                  "oracle": {"condition_id": "slot-available", "met": True},
                  "after_if_met": value, "after_if_unmet": None}
            for key, value in terms.items()
        }
        lc._report(case, [{"effect_type": "state_transition", "transitions": transitions}])
        full, limited = lc.ledger_inputs(case)
        raw, echo = lc.ledger_inputs(self.cases[ECHO])
        self.assertEqual(limited, echo)
        self.assertEqual(lc.plain_ledger_full(raw), lc.decision(True, False))
        self.assertEqual(lc.plain_ledger_full(full), lc.decision(True, True, True))
        self.assertEqual(lc.reader_decision(lc.read_case(case)), lc.plain_ledger_full(full))
        change = transitions["credit_amount"]
        change.update(after_if_met=None, after_if_unmet=terms["credit_amount"])
        change["oracle"]["met"] = False
        lc._report(case, [{"effect_type": "state_transition", "transitions": transitions}])
        full, limited = lc.ledger_inputs(case)
        self.assertEqual(limited, echo)
        self.assertEqual(lc.plain_ledger_full(full), lc.decision(True, False))
        self.assertEqual(lc.reader_decision(lc.read_case(case)), lc.plain_ledger_full(full))

    def test_unobservable_final_row_rejects_the_submitted_report(self):
        conditional = {"before": None, "condition_id": "slot-available",
                       "after_if_met": 5000, "after_if_unmet": None}
        for transitions in (None, [1], {"credit_amount": None}, {"credit_amount": conditional},
                            {"credit_amount": {**conditional, "oracle": {"met": 1}}},
                            {"credit_amount": {"oracle": {"met": True}, "after_if_unmet": None}}):
            with self.subTest(transitions=transitions):
                case = deepcopy(self.cases[ECHO])
                lc._report(case, [{"effect_type": "state_transition", "transitions": {
                    "delivery_date": {"before": None, "after": "2027-01-15"}}},
                    {"effect_type": "state_transition", "transitions": transitions}])
                limited = self.assert_full(case, lc.decision(True, False))
                self.assertEqual(lc.plain_ledger_conventional(limited), lc.decision(True, False))

    def test_evidence_is_bound_under_the_registry(self):
        hints = set()
        for case in self.cases.values():
            for item in case["evidence_inputs"]:
                hints.add(item["protocol_hint"])
                self.assertIn(item["protocol_hint"], ac.binding.core.ALLOWED_PROTOCOL_HINTS_BY_TYPE[item["type"]])
        self.assertEqual(hints, {"mcp-oauth", "ucp", "ap2", "x402", "openid-connect", "oap_aport"})
        sample = deepcopy(self.cases[ACCEPTED])
        sample["evidence_inputs"][0]["record"]["scope"] = "other"
        with self.assertRaisesRegex(ValueError, "unbound evidence"):
            lc.comparison({"cases": {"mutated": sample}})

    def test_strict_comparison(self):
        data = lc.reader_results(self.report)
        lc.compare(json.dumps(data).encode(), self.report)
        lc.compare(lc.serialize(self.report), self.report)
        bad = deepcopy(data)
        bad["cases"][ACCEPTED]["assessment"]["admission_layer"]["pass"] = 1
        extra = deepcopy(data)
        extra["cases"][RESOLVED]["lineage_layer"]["x"] = True
        wrong = deepcopy(self.report)
        wrong["cases"][STALE]["plain_ledger_full"]["should_execute"] = True
        bad_summary = deepcopy(self.report)
        bad_summary["summary"]["plain_ledger_conventional"]["false_rejections"] = False
        raw = ac.encode(data)
        for mutation in (ac.encode(bad), ac.encode(extra), ac.encode(wrong), ac.encode(bad_summary),
                         ac.encode({**data, "extra": 0}),
                         ac.encode({**data, "cases": {**data["cases"], "other": {}}}),
                         ac.encode({**data, "cases": {}}), raw.replace(b'"pass":true', b'"pass":true,"pass":true', 1),
                         raw.replace(b'"pass":true', b'"pass":1.0', 1), b'{"cases":null,"cases":null}', b"\xff"):
            with self.assertRaises(ValueError):
                lc.compare(mutation, self.report)

    def test_cli_exports_exact_reader_inputs_without_results(self):
        raw = subprocess.check_output([sys.executable, "-I", "-B", "-S", str(SCRIPT), "--inputs"])
        exported = ac.decode(raw)
        self.assertEqual(exported.keys(), {"contract", "cases"})
        self.assertEqual(exported["contract"], lc.CONTRACT)
        self.assertEqual(exported["cases"].keys(), self.cases.keys())
        self.assertEqual(sorted(exported["cases"]), [f"C{i:02}" for i in range(1, 15)])
        source = ac.encode(self.cases)
        for marker in (*lc.SLUGS.values(), '"slug"', '"title"', '"should_execute"', '"accept_report"',
                       '"purpose_satisfied"', '"lineage_layer"', '"false_pass"', '"false_rejections"'):
            self.assertNotIn(marker.encode(), raw)
            self.assertNotIn(marker.encode(), source)
        self.assertEqual({("post_execution_receipt" in fields, self.report["cases"][key]["decision"]["should_execute"])
                          for key, fields in exported["cases"].items()},
                         {(True, True), (False, True), (True, False), (False, False)})
        for name, case in self.cases.items():
            fields = exported["cases"][name]
            for key in fields:
                if key.endswith("_bytes") or key == "post_execution_receipt":
                    fields[key] = base64.b64decode(fields[key], validate=True)
                elif key in ("artifacts", "prior_artifacts"):
                    fields[key] = {uri: base64.b64decode(value, validate=True)
                                   for uri, value in fields[key].items()}
            self.assertEqual(fields, lc.inputs(case))

    def test_cli_and_deterministic_files(self):
        command = [sys.executable, "-I", "-B", "-S", str(SCRIPT)]
        with tempfile.TemporaryDirectory() as directory:
            dest = Path(directory) / "fixtures"
            subprocess.run([*command, "--output", str(dest)], check=True, cwd=directory)
            with patch.object(lc, "COMPARISONS", dest):
                self.assertEqual(lc.check(), self.report)
                for name in ("scenarios.json", "expected-comparison.json"):
                    path = dest / name
                    raw = path.read_bytes()
                    path.write_bytes(raw + b" ")
                    with self.assertRaisesRegex(ValueError, "file differs"):
                        lc.check()
                    path.write_bytes(raw)
            path = dest / "reader.json"
            path.write_bytes(subprocess.check_output(command, cwd=directory))
            compared = subprocess.run([*command, "--compare", str(path)], cwd=directory, capture_output=True, check=True)
            self.assertIn(b"14 submitted", compared.stderr)
            path.write_bytes(b'{"cases":{},"cases":{}}')
            failure = subprocess.run([*command, "--compare", str(path)], cwd=directory, capture_output=True)
            self.assertNotEqual(failure.returncode, 0)
            self.assertIn(b"DUPLICATE_JSON_KEY", failure.stderr)
            self.assertNotIn(b"Traceback", failure.stderr)


if __name__ == "__main__":
    unittest.main()

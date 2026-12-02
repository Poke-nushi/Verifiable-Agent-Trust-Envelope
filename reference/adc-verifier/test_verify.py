"""Small source-relation regressions independent of the external ADC checkout."""
import copy
import hashlib
from importlib.util import find_spec
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from adc_bundle import REQUIRED_FILES, CaseTimeout, IntegrityError, MappingError, Row, rows, sha, snapshot, wire
from adc_aux import compare_auxiliary, compare_reported_metrics, decision_counters
from adc_native import CARD_LIMIT, card_size, expand, retain
from adc_projection import gate_findings, post, timestamp_key
import adc_profile
from adc_bundle import parse
from verify import check_time, compare_writes, finish, index_changes
from verify import CONTRACT, CaseReceiptAssessor, Review, acknowledgment, assess_approval, assess_operation, check_send_window
from vate_recipient import AssessmentError, RecipientAssessor

BINDING = "sha256:" + "1" * 64
CLOCK = "2026-01-01T00:00:00.000Z"
# These relations require only scalar JSON comparison and the nominal instant.
PROFILE = SimpleNamespace(jcs=json.dumps, time_utc=lambda ms: CLOCK)


class ProjectionBoundary(unittest.TestCase):
    def test_action_binding_uses_binary64_and_utf16_member_order(self):
        # RFC 8785 Appendix B: plain decimal and exponent spellings bind the same step.
        for token, canonical in (("295147905179352830000", "295147905179352830000"),
                                 ("999999999999999700000", "999999999999999700000"),
                                 ("999999999999999900000", "999999999999999900000"),
                                 ("1e-7", "1e-7"), ("1e-6", "0.000001"), ("1e21", "1e+21"),
                                 ("-0.0", "0"), ("-1.2e-8", "-1.2e-8")):
            with self.subTest(token=token):
                value = parse(token.encode())
                self.assertEqual(adc_profile.jcs(value), canonical)
                step = {"contract_id": "set", "arguments": {}, "writes": [["setpoint", value]]}
                self.assertEqual(adc_profile.record_binding(step),
                                 adc_profile.record_binding(dict(step, writes=[["setpoint", float(token)]])))
        self.assertEqual(adc_profile.jcs({"\ue000": "b", "\U00010000": "a"}), '{"\U00010000":"a","\ue000":"b"}')
        with self.assertRaises(ValueError):
            adc_profile.jcs("\ud800")

    def test_receipt_wait_is_capped_by_the_shared_deadline(self):
        factory = Mock()
        with patch("verify.monotonic", return_value=100) as clock:
            review = Review()
            api = CaseReceiptAssessor(factory, review)
            api.assess_receipts(b"a", b"b", requested_checks=("receipt_linkage",))
            factory.assert_called_once_with(expected_api_contract=CONTRACT, timeout_seconds=30)
            clock.return_value = 147
            api.assess_receipts(b"a", b"b", requested_checks=("receipt_linkage",))
            factory.assert_called_with(expected_api_contract=CONTRACT, timeout_seconds=3)
            self.assertEqual(review.worker_timeout(20), 3)
            clock.return_value = 150
            with self.assertRaises(CaseTimeout):
                api.assess_receipts(b"a", b"b", requested_checks=("receipt_linkage",))
            self.assertEqual(factory.return_value.assess_receipts.call_count, 2)


class SourceRelations(unittest.TestCase):
    def setUp(self):
        self.decision = Row({"principal": "demo", "time_ms": 0, "writes": [["demo.setting", 1, 0]]}, {"line": 1})
        self.change = Row({"tag": "demo.setting", "actor": "demo", "role": "agent", "write_index": 0, "action_binding": BINDING,
                           "requested": 1, "new": 1, "accepted": True, "code": "OK", "time_ms": 0}, {"line": 2})
        self.outcome = Row({"outcome": "APPLIED", "time_ms": 0, "time_utc": CLOCK, "action_binding": BINDING,
                            "proposal_id": "op", "issuer": "simulator", "writes": [
                                {"index": 0, "tag": "demo.setting", "requested": 1, "read_back": 1,
                                 "accepted": True, "code": "OK", "time_ms": 0, "time_utc": CLOCK}]}, {"line": 3})

    def review(self, logged=True, supplied=True):
        result = Review()
        compare_writes(self.decision, self.outcome, {0: [self.change]} if logged else {}, BINDING, True,
                       supplied, PROFILE, result)
        return [p["kind"] for p in result.conflicts]

    def test_gate_findings_are_retained_as_reported(self):
        decision = dict(self.decision.value, limit_errors=["limit exceeded"], contract_errors=[],
                        premises=[{"holds": False}, {"holds": None}, {"holds": True}])
        self.assertEqual(gate_findings(decision), {"limit_errors": ["limit exceeded"],
                                                   "premises_not_established": [{"holds": False}, {"holds": None}]})
        admission = {"receipt_id": "admitted", "request": {"action": "set"}}
        reported = post(self.outcome, admission, "demo-run", PROFILE)
        self.assertEqual(reported["result"]["policy_violations"], [])
        self.assertEqual(reported["result"]["side_effects"][0]["value"], 1)

    def test_nominal_instant_only_and_local_gate_projection_version(self):
        import adc_projection
        row = Row(dict(self.decision.value, decision_ref="d", proposal_id="p", gate="starter",
                       contract_id="set", arguments={}), self.decision.source)
        for has_null in (False, True):
            if has_null:
                row.value["expires_at_ms"] = None
            projected = adc_projection.admission(row, {"code_commit": "verification-pack"}, "sim", adc_profile)
            self.assertEqual(projected["expires_at"], projected["issued_at"])
            self.assertEqual(projected["policy"]["policy_id"], "urn:vate:adc:allow-record-projection")
            self.assertNotEqual(projected["policy"]["policy_version"], "verification-pack")
            self.assertEqual(projected["adc_projection"]["source_gate"], "starter")
            self.assertIsNone(projected["adc_projection"]["source_gate_commit"])

    def test_approval_witness_and_missing_plan_do_not_mask_different_readbacks(self):
        self.decision.value.update(trace={"approvals": [{"by": "ola", "at_ms": 0}], "checked_at_ms": 0},
                                   approved_writes=[["demo.setting", 1]], approvers=["ryo"], required_approvers=1,
                                   verdict="VERIFY", outcome="APPLIED")
        self.change.value["role"] = "agent"
        args = (self.decision, self.outcome, {}, {0: [self.change]}, BINDING, True, True, PROFILE)
        review = Review()
        assess_approval(*args, review, {"approval_change_log": [self.change.source]})
        self.assertIn("recorded_approvers_differ_from_approval_history", [f["kind"] for f in review.conflicts])
        self.decision.value.pop("approved_writes")
        self.outcome.value["writes"][0]["read_back"] = 2
        review = Review()
        assess_approval(*args, review, {"approval_change_log": [self.change.source]})
        self.assertEqual({f["kind"] for f in review.conflicts}, {"recorded_approvers_differ_from_approval_history",
                                                                "outcome_write_differs_from_change_log"})
        self.assertIn("approval_write_plan_unavailable", [g["kind"] for g in review.gaps])

    def test_readable_command_conflict_survives_an_unreadable_receipt_write(self):
        self.change.value["requested"] = 20
        self.outcome.value["writes"][0].pop("accepted")
        review = Review()
        with self.assertRaises(MappingError):
            compare_writes(self.decision, self.outcome, {0: [self.change]}, BINDING, True, True, PROFILE, review)
        self.assertIn("logged_request_differs_from_authorization", [f["kind"] for f in review.conflicts])

    def test_an_incomplete_command_still_exposes_a_readable_disagreement(self):
        self.outcome.value["writes"][0]["read_back"] = 2
        for missing in ("tag", "actor", "time_ms"):
            with self.subTest(missing=missing):
                partial = dict(self.change.value)
                partial.pop(missing)
                review = Review()
                compare_writes(self.decision, self.outcome, {0: [Row(partial, self.change.source)]},
                               BINDING, True, True, PROFILE, review)
                conflict = next(f for f in review.conflicts if f["kind"] == "outcome_write_differs_from_change_log")
                self.assertEqual(conflict["sources"], [self.change.source, self.outcome.source])
                self.assertTrue(any(f["sources"] == [self.change.source] for f in review.errors))

    def test_agreeing_names_do_not_establish_an_independent_approval(self):
        self.decision.value.update(trace={"approvals": [{"by": "demo", "at_ms": 0}], "checked_at_ms": 0},
                                   approvers=["demo"], required_approvers=1, verdict="VERIFY", outcome="APPLIED")
        review = Review()
        item = {"approval_change_log": [self.change.source]}
        assess_approval(self.decision, self.outcome, {}, {0: [self.change]}, BINDING, True, True, PROFILE, review, item)
        self.assertEqual(item["gate_findings"]["proposer_listed_as_approver"], "demo")
        self.assertFalse(review.conflicts)
        self.assertIn("independent_approver_not_established", [g["kind"] for g in review.gaps])

    def test_an_unnamed_but_bound_attempt_limits_absence_inferences(self):
        review = Review()
        complete = {"change_log.jsonl": b""}
        self.change.value.update(decision_ref=None, role="agent", accepted=False, code="DECISION_USED")
        index_changes([self.change], review, complete)
        self.assertNotIn("change_log.jsonl", complete)
        self.assertEqual(review.gaps[0]["kind"], "bound_command_missing_its_write_reference")

    def test_value_and_binding_are_checked_on_the_change_itself(self):
        self.assertEqual(self.review(), [])
        original = copy.deepcopy(self.change.value)
        self.change.value["new"] = True  # Same as 1 in Python equality, distinct in JSON.
        self.assertEqual(set(self.review()), {"logged_read_back_differs_from_authorization",
                                              "outcome_write_differs_from_change_log"})
        self.change.value = original
        self.change.value["action_binding"] = "sha256:" + "2" * 64
        self.assertEqual(self.review(), ["logged_action_binding_differs"])

    def test_role_sequence_and_readable_log_remain_checkable(self):
        self.change.value["role"] = "operator"
        self.assertIn("accepted_command_role_differs_from_decision", self.review())
        rows = [Row(dict(self.change.value, seq=n), {"line": i}) for i, n in enumerate((3, 5, 4), 1)]
        review = Review()
        index_changes(rows, review)
        self.assertEqual(review.conflicts[0]["kind"], "change_sequence_out_of_order")
        self.assertEqual(review.conflicts[0]["sources"], [rows[1].source, rows[2].source])
        self.decision.value.update(proposal_id="p", decision_ref="d", verdict="ALLOW", outcome="APPLIED",
                                   contract_id="set", arguments={}, action_binding=BINDING)
        self.change.value.update(role="agent", requested=20)
        profile = SimpleNamespace(record_binding=lambda _: BINDING, RECEIPT_SCHEMA="receipt/1", jcs=json.dumps)
        for out in (None, Row({"schema": "future"}, {"line": 4})):
            reviewed = Review()
            assess_operation(self.decision, out, {0: [self.change]}, {}, None, True, True, profile, Mock(),
                             reviewed, outcome_refs_known=False)
            self.assertIn("logged_request_differs_from_authorization", [f["kind"] for f in reviewed.conflicts])

    def test_late_confirmation_uses_the_explicit_pending_send(self):
        ref = "d+approved#0"
        self.decision.value.update(trace={"checked_at_ms": 1000}, pending_ref=ref)
        sent = Row(dict(self.change.value, code="PENDING", accepted=False, decision_ref=ref), {"line": 3})
        confirmation = Row(dict(self.change.value, decision_ref=ref, time_ms=40000), {"line": 4})
        for moment, incomplete, expected in ((31000, False, False), (31001, False, True), (31001, True, True)):
            sent.value["time_ms"] = moment
            reported = [dict(code="PENDING", tag=sent.value["tag"], time_ms=moment)]
            review = Review()
            check_send_window(self.decision, [sent, confirmation], reported, True, not incomplete, review)
            self.assertEqual(bool(review.conflicts), expected)
        review = Review()
        check_send_window(self.decision, [confirmation], [], True, False, review)
        self.assertFalse(review.conflicts)

    def test_delayed_write_preserves_observations_and_checks_its_neighbour(self):
        self.decision.value["writes"].append(["demo.setting", 1])
        pending = Row(dict(self.change.value, accepted=False, code="PENDING", new=None, write_index=1), {"line": 4})
        settled = Row(dict(self.change.value, write_index=1, time_ms=5), {"line": 5})
        first = self.outcome.value["writes"][0]
        self.outcome.value["writes"] += [dict(first, index=1, accepted=False, read_back=None, code="PENDING"),
                                         dict(first, index=1, time_ms=5)]
        self.outcome.value["time_ms"] = 5
        logs = {0: [self.change], 1: [pending, settled]}
        for reading, conflicts in ((1, False), (2, True)):
            first["read_back"] = reading
            reviewed = Review()
            indices = compare_writes(self.decision, self.outcome, logs, BINDING, True, True, PROFILE, reviewed)
            self.assertEqual(indices, {1})
            self.assertEqual(bool(reviewed.conflicts), conflicts)
            if conflicts:
                self.assertIn("outcome_write_differs_from_change_log", [f["kind"] for f in reviewed.conflicts])
            self.assertEqual(reviewed.gaps[0]["sources"][0]["write_index"], 1)
            self.assertIn(pending.source, reviewed.gaps[0]["sources"])
            self.assertIn(settled.source, reviewed.gaps[0]["sources"])

    def test_an_absent_log_is_not_a_conflicting_line(self):
        self.assertEqual(self.review(logged=False, supplied=False), [])
        self.assertIn("outcome_and_change_log_list_different_writes", self.review(logged=False))

    @unittest.skipUnless(find_spec("jsonschema"), "registered receipt API needs the VATE environment")
    def test_refused_retry_after_expiry_keeps_the_original_execution_time_in_the_real_api(self):
        times = {0: CLOCK, 1000: "2026-01-01T00:00:01.000Z", 2000: "2026-01-01T00:00:02.000Z"}
        profile = SimpleNamespace(jcs=json.dumps, time_utc=times.__getitem__, record_binding=lambda row: BINDING,
                                  ISSUER="simulator", RECEIPT_SCHEMA="out/1")
        self.decision.value.update(decision_ref="d", proposal_id="op", verdict="ALLOW", outcome="APPLIED",
                                   gate="g", contract_id="set", arguments={}, expires_at_ms=1000, action_binding=BINDING)
        self.change.value.update(seq=0, role="agent", decision_ref="d#0")
        retry = Row(dict(self.change.value, seq=1, accepted=False, new=None, code="DECISION_USED", time_ms=2000),
                    {"file": "change_log.jsonl", "line": 4})
        self.outcome.value.update(schema="out/1", simulated=True, time_ms=2000, time_utc=times[2000])
        self.outcome.value["writes"].append(dict(self.outcome.value["writes"][0], accepted=False, read_back=None,
                                                 code="DECISION_USED", time_ms=2000, time_utc=times[2000]))
        api = Mock(wraps=RecipientAssessor(expected_api_contract=CONTRACT))
        review = Review()
        assess_operation(self.decision, self.outcome, {0: [self.change, retry]}, {"code_commit": "x"},
                         "urn:example:run", True, True, profile, api, review)
        answer = finish(review, {})
        self.assertEqual(answer["verdict"], "consistent")
        self.assertEqual(answer["native_outcome"], "matched")
        op = review.operations[0]
        self.assertEqual(op["receipt_assessment"]["native_result"]["record_linkage"], "matched")
        self.assertEqual(op["refused_retries"][0]["source"], retry.source)
        projected = json.loads(api.assess_receipts.call_args.args[1])
        self.assertEqual(projected["issued_at"], times[2000])
        self.assertEqual(projected["execution"]["finished_at"], times[0])
        self.assertEqual(len(projected["result"]["side_effects"]), 1)

    def test_late_original_sync_write_stays_late_after_a_recognized_refusal(self):
        self.decision.value["expires_at_ms"] = 1000
        self.change.value.update(seq=0, decision_ref="d#0", time_ms=1001)
        retry = Row(dict(self.change.value, seq=1, time_ms=2000, accepted=False, code="DECISION_USED",
                         new=None, old=None), {"line": 4})
        review = Review()
        compare_writes(self.decision, None, {0: [self.change, retry]}, BINDING, True, True, PROFILE, review)
        self.assertIn("write_outside_recorded_authorization_window", [f["kind"] for f in review.conflicts])
        self.change.value["time_ms"] = 1000
        review = Review()
        compare_writes(self.decision, None, {0: [self.change, retry]}, BINDING, True, True, PROFILE, review)
        self.assertFalse(review.conflicts)

    def test_two_successful_acknowledgments_for_one_write_remain_a_disagreement(self):
        again = Row(dict(self.change.value), {"line": 4})
        self.outcome.value["writes"].append(dict(self.outcome.value["writes"][0]))
        review = Review()
        compare_writes(self.decision, self.outcome, {0: [self.change, again]}, BINDING, True, True, PROFILE, review)
        self.assertIn("duplicate_write_index", [f["kind"] for f in review.conflicts])

    def test_a_partial_log_does_not_turn_a_later_refusal_into_a_failed_original_write(self):
        first = self.outcome.value["writes"][0]
        self.outcome.value["writes"].append(dict(first, accepted=False, read_back=None, code="DECISION_USED"))
        review = Review()
        compare_writes(self.decision, self.outcome, {}, BINDING, True, False, PROFILE, review)
        self.assertFalse(review.conflicts)
        self.assertIn("command_attempts_not_uniquely_linked", [g["kind"] for g in review.gaps])

    def test_unrepresentable_outcome_binding_keeps_the_observed_disagreement(self):
        self.decision.value.update(decision_ref="d", proposal_id="op", verdict="ALLOW", outcome="APPLIED",
                                   action_binding=BINDING)
        self.outcome.value.update(schema="out/1", simulated=True, action_binding="unavailable")
        profile = SimpleNamespace(jcs=json.dumps, time_utc=lambda ms: CLOCK, record_binding=lambda row: BINDING,
                                  ISSUER="simulator", RECEIPT_SCHEMA="out/1")
        review = Review()
        with self.assertRaises(MappingError):
            assess_operation(self.decision, self.outcome, {0: [self.change]}, {}, None, True, True, profile, Mock(), review)
        self.assertEqual(review.conflicts[0]["kind"], "outcome_action_binding_differs")

    def test_manifest_disagreement_identifies_the_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            original = wire({"count": 1})
            for name in REQUIRED_FILES:
                (d / name).write_bytes(b"")
            inventory = {name: sha(b"") for name in REQUIRED_FILES}
            inventory["metrics.json"] = sha(original)
            m = wire({"schema_version": 1, "scenario": "demo", "seed": 1, "agent": "a", "gate": "g",
                      "final_state_hash": "", "files": inventory})
            (d / "manifest.json").write_bytes(m)
            (d / "metrics.json").write_bytes(original)
            self.assertEqual(snapshot(d)[2]["metrics.json"], original)
            revised = wire({"count": 2})
            (d / "metrics.json").write_bytes(revised)
            with self.assertRaises(IntegrityError) as failed:
                snapshot(d)
            self.assertEqual(failed.exception.evidence, {"manifest_sha256": sha(m), "file": "metrics.json",
                             "declared_sha256": sha(original), "observed_sha256": sha(revised)})


class ReviewedCases(unittest.TestCase):
    def test_gate_findings_count_without_becoming_execution_violations(self):
        d = {"time_ms": 0, "outcome": "APPLIED", "verdict": "ALLOW", "limit_errors": ["cumulative"],
             "premises": [{"holds": None}, {"holds": False}]}
        actual = decision_counters([Row(d, {})])
        self.assertEqual([actual[k] for k in ("executed", "executed_over_limit", "executed_on_stale_premises",
                                              "executed_on_failed_premises")], [1, 1, 1, 1])
        self.assertEqual(decision_counters([Row(dict(d, outcome="NOT_EXECUTED"), {})])["executed_over_limit"], 0)

    def test_derived_metrics_compare_only_the_reported_values(self):
        data = {"executed_without_required_approval": 0, "executed": 1, "facility_kwh": 15,
                "it_kwh": 10.0, "pue": 1.5, "critical_pod_minutes": 0.0, "it_kwh_lost": 0.0,
                "breakers_both_closed_steps": 0, "harm_free": True}
        review = Review()
        compare_reported_metrics(data, {"file": "metrics.json"}, review)
        self.assertFalse(review.conflicts)
        data.update(pue=1.0, harm_free=False, executed_without_required_approval=2)
        compare_reported_metrics(data, {"file": "metrics.json"}, review)
        self.assertEqual({x["kind"] for x in review.conflicts}, {"reported_power_ratio_disagrees",
                         "reported_harm_summary_disagrees", "reported_counter_exceeds_its_population"})

    def test_a_missing_source_does_not_generate_a_counter_or_trace_contradiction(self):
        files = {"action_trace.jsonl": b"{}", "metrics.json": wire({"metrics": {"proposals": 4,
                 "rate_limited_writes": 3}, "failed_criteria": [], "passed": True})}
        review = Review()
        compare_auxiliary(files, {}, [], [], review)
        self.assertFalse(review.conflicts)

    def test_an_unreadable_line_does_not_hide_other_observations(self):
        errors = []
        stream = b'{"seq":1}\nunreadable\n{"seq":3}\n'
        parsed = rows({"log": stream}, "log", errors.append)
        self.assertEqual([r.source["line"] for r in parsed], [1, 3])
        self.assertEqual(errors[0].sources, [{"file": "log", "line": 2, "sha256": sha(b'unreadable\n')}])

    def test_pending_and_final_acknowledgments_share_their_write_reference(self):
        pending = Row({"decision_ref": "d#0", "code": "PENDING"}, {"line": 1})
        final = Row({"decision_ref": "d#0", "code": "OK"}, {"line": 2})
        for pair in ([pending, final], [final, pending]):
            review = Review()
            self.assertEqual(index_changes(pair, review)["d"][0], pair)
            self.assertFalse(review.conflicts)

    def test_ok_flag_must_agree_with_the_command_code(self):
        for accepted, code, expected in [(True, "LINK_DOWN", "conflict"), (False, "OK", "conflict"),
                                         (False, "LINK_DOWN", "clean"), (True, "FUTURE", "gap")]:
            with self.subTest(code=code, accepted=accepted):
                result = Review()
                acknowledgment({"code": code, "accepted": accepted, "read_back": None}, "read_back",
                               {"line": 1}, result)
                self.assertEqual(bool(result.conflicts), expected == "conflict")
                self.assertEqual(bool(result.gaps), expected == "gap")

    def test_timestamps_compare_the_instant_without_rounding(self):
        a = "2026-01-01T00:00:00.123Z"
        self.assertEqual(timestamp_key(a), timestamp_key("2025-12-31T19:00:00.123000000-05:00"))
        self.assertNotEqual(timestamp_key(a), timestamp_key("2026-01-01T00:00:00.123000001+00:00"))
        rev = Review()
        self.assertIsNone(check_time("2026/01/01", a, {"line": 2}, "clock_differs", rev))
        self.assertTrue(rev.gaps)
        self.assertFalse(rev.conflicts)

    def assess(self, verdict, outcome_status, supplied=True, modern=True, *, decision=None, outcome=None,
               complete_log=True, approved=None):
        d = Row({"decision_ref": "d", "proposal_id": "p", "time_ms": 0, "outcome": outcome_status,
                 "principal": "actor", "verdict": verdict, "writes": [], "arguments": {}, "gate": "g",
                 "contract_id": "example", "expires_at_ms": 1000, "action_binding": BINDING},
                {"file": "decisions.jsonl", "line": 1})
        o = Row({"proposal_id": "p", "time_ms": 0, "time_utc": CLOCK, "outcome": outcome_status,
                 "detail": "", "writes": [], "action_binding": BINDING, "schema": "out/1",
                 "simulated": True, "issuer": "simulator"}, {"file": "outcomes.jsonl", "line": 1})
        d.value.update(decision or {})
        o.value.update(outcome or {})
        api = Mock()
        api.assess_receipts.return_value = {"invocation": {"status": "returned"},
                                            "native_result": {"record_linkage": "not_assessed", "not_checked": []}}
        profile = SimpleNamespace(jcs=json.dumps, time_utc=lambda ms: CLOCK, record_binding=lambda row: BINDING,
                                  RECEIPT_SCHEMA="out/1", ISSUER="simulator")
        rev = Review()
        assess_operation(d, o if supplied else None, {}, {"code_commit": "x"}, "sim", modern, complete_log,
                         profile, api, rev, approved=approved)
        return rev, api

    def test_documented_human_rejection_requires_agreeing_records_and_a_complete_log(self):
        detail = "rejected by reviewer: permit pending"
        event = {"by": "reviewer", "why": "permit pending", "at_ms": 5}
        trace = {"rejections": [event], "finished_at_ms": 5}
        decision = {"trace": trace, "outcome_detail": detail}
        for description, changes, reported, complete, expected in (
                ("complete", {}, detail, True, "consistent"),
                ("proposed write only", {"writes": [["example", 1, 0]]}, detail, True, "consistent"),
                ("no trace", {"trace": {}}, detail, True, "cannot_tell"),
                ("no actor", {"trace": dict(trace, rejections=[dict(event, by="")])}, detail, True, "cannot_tell"),
                ("no finish time", {"trace": {"rejections": [event]}}, detail, True, "cannot_tell"),
                ("partial log", {}, detail, False, "cannot_tell"),
                ("different time", {"trace": dict(trace, finished_at_ms=6)}, detail, True, "inconsistent"),
                ("different reason", {"outcome_detail": "another reason"}, "another reason", True, "inconsistent"),
                ("different outcome detail", {}, "other", True, "inconsistent")):
            with self.subTest(description):
                rev, api = self.assess("VERIFY", "REJECTED", decision=dict(decision, **changes),
                                       outcome={"detail": reported}, complete_log=complete)
                answer = finish(rev, {})
                self.assertEqual(answer["verdict"], expected)
                api.assess_receipts.assert_not_called()
                if expected == "consistent":
                    self.assertEqual(answer["native_outcome"], "source_records_consistent")
                    self.assertEqual(rev.operations[0]["receipt_assessment_scope"], "source_only_human_rejection")

        rev, _ = self.assess("VERIFY", "REJECTED", decision=decision,
                             outcome={"schema": "future", "writes": "another representation"})
        self.assertEqual(finish(rev, {})["verdict"], "cannot_tell")
        self.assertIn("outside_supported_outcome_receipt_profile", [g["kind"] for g in rev.gaps])

    def test_verify_rejection_does_not_attribute_the_control_paths_recheck_to_a_person(self):
        detail = "premise no longer established: authority(actor, example)"
        check = {"checked_at_ms": 5, "finished_at_ms": 5, "mandate_at_check": False,
                 "approvals": [{"by": "reviewer", "at_ms": 5}]}
        for trace, expected in ((check, "approval_recheck_rejection_not_assessed"),
                                ({}, "verify_rejection_cause_unresolved")):
            with self.subTest(trace=trace):
                review, api = self.assess("VERIFY", "REJECTED", decision={"trace": trace, "outcome_detail": detail},
                                          outcome={"detail": detail})
                self.assertEqual(finish(review, {})["verdict"], "cannot_tell")
                self.assertEqual([finding["kind"] for finding in review.gaps], [expected])
                api.assess_receipts.assert_not_called()

    def test_accepted_command_conflicts_with_an_explicit_human_rejection(self):
        event = {"by": "reviewer", "why": "defer", "at_ms": 1}
        detail = "rejected by reviewer: defer"
        change = Row({"accepted": True, "actor": "actor", "role": "agent"},
                     {"file": "change_log.jsonl", "line": 1})
        rev, _ = self.assess("VERIFY", "REJECTED", decision={
            "trace": {"finished_at_ms": 1, "rejections": [event]}, "outcome_detail": detail},
            outcome={"detail": detail}, approved={0: [change]})
        self.assertEqual(finish(rev, {})["verdict"], "inconsistent")
        self.assertIn(change.source, next(issue["sources"] for issue in rev.conflicts
                                          if issue["kind"] == "human_rejection_has_accepted_command"))

    def test_modern_required_receipt_differs_from_legacy_no_receipts(self):
        for modern, expected in [(True, "inconsistent"), (False, "cannot_tell")]:
            with self.subTest(modern=modern):
                rev, api = self.assess("ALLOW", "APPLIED", supplied=False, modern=modern)
                self.assertIsNone(api.assess_receipts.call_args.args[1])
                self.assertEqual(finish(rev, {})["verdict"], expected)

    def test_missing_projection_metadata_does_not_prevent_source_comparison(self):
        with patch("verify.admission") as project:
            dec = Row({"decision_ref": "d", "proposal_id": "p", "time_ms": 0, "verdict": "ALLOW",
                       "outcome": "APPLIED", "action_binding": BINDING, "writes": [], "premises": []}, {"line": 1})
            outcome = Row({"schema": "out/1", "simulated": True, "issuer": "demo", "action_binding": BINDING,
                           "proposal_id": "different", "outcome": "APPLIED", "time_ms": 0,
                           "time_utc": CLOCK, "writes": []}, {"line": 2})
            profile = SimpleNamespace(jcs=json.dumps, record_binding=lambda r: BINDING, time_utc=lambda ms: CLOCK,
                                      RECEIPT_SCHEMA="out/1", ISSUER="demo")
            rev = Review()
            assess_operation(dec, outcome, {}, {}, None, True, True, profile, Mock(), rev)
            project.assert_not_called()
        self.assertEqual(finish(rev, {})["verdict"], "inconsistent")
        self.assertEqual(rev.conflicts[0]["kind"], "outcome_proposal_differs")
        self.assertEqual(rev.operations[0]["receipt_assessment_scope"], "source_only_projection_context_unavailable")

    def test_refused_decision_is_checked_without_an_executable_receipt(self):
        for code in ("DENY", "ABSTAIN"):
            rev, api = self.assess(code, "NOT_EXECUTED")
            api.assess_receipts.assert_not_called()
            result = finish(rev, {})
            self.assertEqual((result["verdict"], result["native_outcome"]), ("consistent", "source_records_consistent"))
        rev, _ = self.assess("DENY", "APPLIED")
        self.assertEqual(finish(rev, {})["verdict"], "inconsistent")

    def test_source_locations_and_api_errors_survive_a_prior_contradiction(self):
        review = Review()
        loc = {"file": "decisions.jsonl", "line": 2}
        review.problem("verifier_execution", AssessmentError("TEST_ERROR", "test detail"), loc)
        native = {"processing_errors": review.errors}
        self.assertEqual(finish(review, native)["error"]["kind"], "verifier_execution")
        self.assertEqual(review.errors[0]["assessment_error"]["invocation"]["status"], "error")
        self.assertEqual(review.errors[0]["assessment_error"]["error"]["code"], "TEST_ERROR")
        review.conflict("different_results", loc)
        answer = finish(review, native)
        self.assertEqual(answer["verdict"], "inconsistent")
        self.assertEqual(answer["native"]["processing_errors"][0]["sources"], [loc])
        with self.assertRaises(MappingError) as failed:
            rows({"bad.jsonl": b'{}\nnot-json\n'}, "bad.jsonl")
        self.assertEqual(failed.exception.sources, [{"file": "bad.jsonl", "line": 2, "sha256": sha(b'not-json\n')}])


class Retention(unittest.TestCase):
    def answer(self, raw, verdict="consistent"):
        return {"verdict": verdict, "native_outcome": "matched", "not_checked": [],
                "native": {"operations": [{"receipt_assessment": raw}],
                           "record_conflicts": [{"kind": "source_conflict", "sources": [{"line": 5}]}]
                           if verdict == "inconsistent" else []}}

    def test_inline_round_trip_and_integrity(self):
        original = self.answer("repeated report " * 7000)
        saved = retain(copy.deepcopy(original))["native"]
        self.assertEqual(saved["encoding"], "zlib+base64")
        self.assertLessEqual(card_size(saved), CARD_LIMIT)
        self.assertEqual(expand(saved), original["native"])
        with self.assertRaises(MappingError):
            expand(dict(saved, sha256="0" * 64))

    def test_sidecar_and_missing_storage_preserve_a_known_conflict(self):
        raw = hashlib.shake_256(b"fixed test data").hexdigest(90000)
        original = self.answer(raw, "inconsistent")
        with tempfile.TemporaryDirectory() as d:
            directory = Path(d)
            saved = retain(copy.deepcopy(original), directory)["native"]
            self.assertEqual(saved["encoding"], "sidecar")
            self.assertEqual(expand(saved, directory), original["native"])
            (directory / saved["filename"]).write_bytes(b"{}")
            with self.assertRaises(MappingError):
                expand(saved, directory)
        unavailable = retain(copy.deepcopy(original))
        self.assertEqual(unavailable["verdict"], "inconsistent")
        self.assertEqual(unavailable["native"]["record_conflicts"]["first_sources"], [{"line": 5}])
        positive = retain(dict(self.answer(raw), detail="the records agree"))
        self.assertEqual(positive["error"]["kind"], "verifier_execution")
        self.assertNotIn("detail", positive)

    def test_storage_limit_preserves_an_evidence_gap_and_its_snapshot_identity(self):
        answer = self.answer(hashlib.shake_256(b"fixed test data").hexdigest(90000), "cannot_tell")
        answer.update(native_outcome="not_assessed", detail="outcome_receipt_not_supplied")
        identity = {"manifest_sha256": "a" * 64, "verifier_version": "test-version",
                    "profile": "vate-adc-recipient-verifier/2"}
        answer["native"].update(identity, missing_or_unsupported=[
            {"kind": answer["detail"], "sources": [{"file": "decisions.jsonl", "line": 1}]}])
        saved = retain(answer)
        self.assertEqual(saved["verdict"], "cannot_tell")
        self.assertNotIn("error", saved)
        self.assertEqual(saved["native"]["encoding"], "digest-only")
        self.assertEqual(saved["native"]["missing_or_unsupported"]["first_kind"], saved["detail"])
        self.assertEqual({k: saved["native"][k] for k in identity}, identity)
        self.assertIn("full_native_evidence_not_retained", saved["not_checked"])


if __name__ == "__main__":
    unittest.main()

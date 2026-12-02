"""ADC history regressions using only the submitted records and their public field names."""
import copy
import unittest

from adc_bundle import rows, sha, wire
import adc_profile
from adc_trace import CHANGES, DECISIONS, DISPLAY_FILE, TRACE_FILE, TRACE_SCHEMA, check_traces, mandate_display
from verify import Review


def sample(pid="p", ref="d", actor="station"):
    decision = {"proposal_id": pid, "decision_ref": ref, "principal": actor, "gate": "allow_gate",
                "contract_id": "set_temperature", "arguments": {"value": 21}, "verdict": "ALLOW",
                "time_ms": 10000, "reasons": ["within policy"], "required_approvers": 0,
                "outcome": "APPLIED", "was_unknown": False}
    change = {"decision_ref": ref + "#0", "time_ms": 10000, "tag": "plant[1]", "old": 18,
              "new": 21, "accepted": True, "code": "OK", "actor": actor, "reason": "human label"}
    trace = {"schema": TRACE_SCHEMA, "proposal_id": pid, "principal": actor, "gate": "allow_gate",
             "contract": "set_temperature", "receipt": "none", "signature": "not_checked",
             "physical": "acknowledged", "stopped_by": None, "links": [
                 {"step": "proposal", "at_ms": 10000, "by": actor, "observed_by": "control path",
                  "contract": "set_temperature", "arguments": {"value": 21}, "rationale": ""},
                 {"step": "decision", "at_ms": 10000, "by": "allow_gate", "observed_by": "gate",
                  "verdict": "ALLOW", "reasons": ["within policy"], "decision_ref": ref, "required_approvers": 0},
                 {"step": "command", "at_ms": 10000, "by": actor, "observed_by": "command service", "tag": "plant[1]",
                  "old": 18, "new": 21, "accepted": True, "code": "OK"},
                 {"step": "outcome", "at_ms": 10000, "status": "APPLIED", "detail": "",
                  "observed_by": "control path"}]}
    return decision, change, trace


DISPLAY = """# What became of each action in run

## p: `set_temperature`

Receipt: none. Signature: not_checked. At the plant: acknowledged.

| Time | Step | What | Observed by |
| ---: | :---- | ---- | ----------- |
| 0:10 | proposal | station proposes it: | control path |
| 0:10 | decision | allow_gate: ALLOW | gate |
| 0:10 | command | plant[1]: 18.0 → 21.0, accepted | command service |
| 0:10 | outcome | APPLIED | control path |
"""


def stream(entries):
    return b"".join((value if isinstance(value, bytes) else wire(value)) + b"\n" for value in entries)


def assess(decisions, changes, traces, display=None):
    files = {DECISIONS: stream(decisions), CHANGES: stream(changes), TRACE_FILE: stream(traces)}
    if display is not None:
        files[DISPLAY_FILE] = display.encode() if isinstance(display, str) else display
    review, native, complete = Review(), {}, dict(files)

    def source(name):
        def failed(exc):
            complete.pop(name, None)
            review.problem("evidence_mapping", exc)
        return rows(files, name, failed)

    decision_rows, change_rows = source(DECISIONS), source(CHANGES)
    check_traces(complete, {"scenario": "run"}, decision_rows, change_rows, adc_profile, review, native)
    return review, native


def kinds(findings):
    return {finding["kind"] for finding in findings}


class HistoryRecords(unittest.TestCase):
    def test_normal_history_retains_the_corresponding_original_lines(self):
        d, c, t = sample()
        review, native = assess([d], [c], [t], DISPLAY)
        self.assertEqual((review.errors, review.conflicts, review.gaps), ([], [], []))
        [match] = native["trace_check"]["associations"]
        for source, name, record in ((match["trace"], TRACE_FILE, t), (match["decision"], DECISIONS, d),
                                     (match["commands"][0]["source"], CHANGES, c)):
            self.assertEqual(source, {"file": name, "line": 1, "sha256": sha(stream([record]))})
        self.assertEqual(match["commands"][0]["link"], 2)

    def test_summary_proposal_and_decision_assertions_point_at_both_originals(self):
        d, c, t = sample()
        for field, step, changed in (("gate", None, "foreign_gate"), ("principal", None, "other"),
                                     ("by", 0, "other"), ("arguments", 0, {"value": 17}),
                                     ("decision_ref", 1, "another"), ("required_approvers", 1, 3),
                                     ("status", 3, "REJECTED")):
            with self.subTest(field=field):
                edited = copy.deepcopy(t)
                (edited if step is None else edited["links"][step])[field] = changed
                review, _ = assess([d], [c], [edited])
                self.assertTrue(any([s["file"] for s in item["sources"]] == [TRACE_FILE, DECISIONS]
                                    and item["sources"][0]["field"] == field for item in review.conflicts))

    def test_reason_text_and_coincident_tag_do_not_establish_a_reference(self):
        d, c, t = sample()
        d2, c2, t2 = sample("p2", "d2", "other-station")
        c["reason"] = "set_temperature (p)"
        c["decision_ref"] = c2["decision_ref"]
        review, _ = assess([d, d2], [c, c2], [t, t2])
        self.assertIn("trace_command_differs_from_change_log", kinds(review.conflicts))
        c.pop("decision_ref")
        review, _ = assess([d, d2], [c, c2], [t, t2])
        self.assertEqual(review.conflicts, [])
        self.assertIn("trace_command_decision_reference_unavailable", kinds(review.gaps))

    def test_missing_verdict_does_not_establish_the_gate_step_or_stop_reason(self):
        decision, _, trace = sample()
        decision["outcome"] = "NOT_EXECUTED"
        del decision["verdict"]
        trace.update(physical="no_write", stopped_by="gate")
        trace["links"].pop(2)  # No command for this refusal.
        trace["links"][-1]["status"] = "NOT_EXECUTED"
        trace["links"][1]["verdict"] = "DENY"
        review, _ = assess([decision], [], [trace])
        self.assertEqual(review.conflicts, [])
        self.assertIn("trace_decision_field_unavailable", kinds(review.gaps))
        self.assertIn("trace_stop_reason_field_unavailable", kinds(review.gaps))
        trace["links"][1]["decision_ref"] = "other"
        review, _ = assess([decision], [], [trace])
        self.assertIn("trace_decision_differs", kinds(review.conflicts))
        decision["verdict"] = None  # ADC explicitly records null when the gate never decided.
        review, _ = assess([decision], [], [trace])
        self.assertIn("trace_step_count_differs_from_decision", kinds(review.conflicts))

    def test_same_tick_refusal_is_distinct_from_send_and_late_confirmation(self):
        d, original, t = sample()
        d.update(verdict="VERIFY", pending_ref="d+approved#0", trace={"finished_at_ms": 50000})
        t["links"][1]["verdict"] = "VERIFY"
        sent = dict(original, decision_ref="d+approved#0", accepted=False, code="PENDING", old=None, new=None)
        refused = dict(sent, code="DECISION_UNKNOWN")
        confirmed = dict(original, time_ms=50000, decision_ref="d+approved#0")
        first = dict(t["links"][2], accepted=False, code="PENDING", old=None, new=None)
        t["links"][2]["at_ms"] = t["links"][3]["at_ms"] = 50000
        t["links"].insert(2, first)
        review, native = assess([d], [refused, sent, confirmed], [t])
        self.assertEqual((review.conflicts, review.gaps), ([], []))
        matched = native["trace_check"]["associations"][0]["commands"]
        self.assertEqual([(m["link"], m["source"]["line"]) for m in matched], [(2, 2), (3, 3)])
        t["links"].pop(3)
        t["physical"] = "no_write"
        review, _ = assess([d], [refused, sent, confirmed], [t])
        self.assertEqual(review.conflicts, [])
        [omission] = review.gaps
        self.assertEqual(omission["kind"], "recorded_command_not_shown_in_proposal_trace")
        self.assertEqual(omission["sources"][0]["line"], 3)

    def test_reported_authority_cannot_exceed_the_trace_mandate(self):
        d, c, t = sample()
        d["authorized"] = True
        t["acted_for"] = [{"principal": "station", "given_by": "operator", "passed_on": False, "since_ms": 1000,
                           "contracts": ["other_contract"]}]
        review, _ = assess([d], [c], [t])
        self.assertIn("trace_mandate_excludes_recorded_authorization", kinds(review.conflicts))
        d["authorized"] = False
        review, _ = assess([d], [c], [t])
        self.assertFalse(review.conflicts)

    def test_each_equal_command_requires_its_own_observation(self):
        d, c, t = sample()
        t["links"].insert(2, t["links"][2].copy())
        review, _ = assess([d], [c], [t])
        self.assertIn("trace_command_differs_from_change_log", kinds(review.conflicts))

    def test_incomplete_sources_keep_positive_relations_and_suppress_absence_claims(self):
        d, c, t = sample()
        e, _, u = sample("p2", "d2")
        t["gate"] = "wrong"
        review, native = assess([d, b"?"], [b"?", c], [b"?", u, t])
        self.assertEqual(kinds(review.conflicts), {"trace_summary_differs"})
        self.assertEqual([err["sources"][0]["file"] for err in review.errors], [DECISIONS, CHANGES, TRACE_FILE])
        self.assertIn("trace_proposal_unresolved", kinds(review.gaps))
        [matched] = native["trace_check"]["associations"]
        self.assertEqual((matched["trace"]["line"], matched["commands"][0]["source"]["line"]), (3, 2))
        review, _ = assess([d, e], [c], [b"?", t])
        self.assertNotIn("proposal_missing_from_submitted_trace", kinds(review.conflicts))

    def test_unknown_schema_or_step_does_not_turn_missing_evidence_into_a_conflict(self):
        d, c, t = sample()
        review, _ = assess([d], [c], [dict(t, schema="action_trace/9", proposal_id="new")], DISPLAY)
        self.assertFalse(review.conflicts)
        self.assertIn("unsupported_trace_schema", kinds(review.gaps))
        t["links"][1]["step"] = "future_gate_step"
        review, _ = assess([d], [c], [t])
        self.assertFalse(review.conflicts)
        self.assertIn("unsupported_trace_step", kinds(review.gaps))

    def test_human_view_recognizes_layout_changes_and_source_markdown_escapes(self):
        d, c, t = sample()
        d["rationale"] = t["links"][0]["rationale"] = "read A|B"
        shown = DISPLAY.replace("station proposes it:", r"station proposes it: read A\|B")
        shown = shown.replace("Signature:", "\nSignature:").replace("21.0, accepted", "`21.000`, accepted")
        shown = shown.replace("Receipt: none", "Receipt: `none`").replace(": ALLOW", ": **ALLOW**")
        shown = shown.replace("0:10 | decision", "0:10| **decision**")
        review, _ = assess([d], [c], [t], shown)
        self.assertEqual((review.errors, review.conflicts, review.gaps), ([], [], []))

    def compare_reported_text(self, value, shown):
        # These three attributed statements are written raw in benchmark-v1.9
        # and escaped by the later ADC renderer.
        d, _, t = sample()
        entry = {"by": "operator", "at_ms": 10000, "why": value}
        d.update(verdict="VERIFY", required_approvers=1, rationale=value, outcome="REJECTED",
                 outcome_detail=value, trace={"rejections": [entry]})
        t.update(physical="no_write", stopped_by="operator")
        t["links"][0]["rationale"] = value
        t["links"][1].update(verdict="VERIFY", required_approvers=1)
        t["links"][2] = {**entry, "step": "rejection", "observed_by": "control path"}
        t["links"][3].update(status="REJECTED", detail=value)
        display = DISPLAY.replace("At the plant: acknowledged.", "At the plant: no_write. Stopped by: operator.")
        display = display.replace("station proposes it:", "station proposes it: " + shown)
        display = display.replace(": ALLOW |", ": VERIFY |").replace(
            "command | plant[1]: 18.0 → 21.0, accepted | command service",
            "rejection | operator: " + shown + " | control path")
        display = display.replace("| APPLIED |", "| REJECTED " + shown + " |")
        return assess([d], [], [t], display)[0]

    def test_original_and_escaped_spellings_preserve_literal_display_text(self):
        for original, escaped in (
            ("`set`", r"\`set\`"), ("**set**", r"\*\*set\*\*"), ("__set__", r"\__set_\_"),
            (r"\[set\]", r"\\\[set\\\]"), ("<hot> and &lt;cool&gt;", "&lt;hot&gt; and &lt;cool&gt;"),
        ):
            for shown in (original, escaped):
                with self.subTest(original=original, shown=shown):
                    review = self.compare_reported_text(original, shown)
                    self.assertEqual((review.conflicts, review.gaps, review.errors), ([], [], []))

    def test_literal_delimiters_are_distinct_from_a_changed_claim(self):
        for value, shown in (("**set**", "set"), ("set", r"\*\*set\*\*"), ("`set`", r"\`other\`"),
                             (r"\[set\]", "[set]"), ("<hot> and &lt;cool&gt;", "&lt;warm&gt; and &lt;cool&gt;")):
            with self.subTest(value=value, shown=shown):
                review = self.compare_reported_text(value, shown)
                self.assertEqual([c["kind"] for c in review.conflicts], ["display_event_not_in_structured_trace"] * 3)
        review = self.compare_reported_text("set", "**set**")
        self.assertEqual((review.conflicts, review.gaps, review.errors), ([], [], []))

    def test_mandate_sentence_preserves_the_final_characters_of_the_givers_name(self):
        for source in ("Ops.Co", "Ops.Co.", "Ops.Co.."):
            grant = {"principal": "agent-1", "given_by": source, "passed_on": False}
            for shown in ("Ops.Co", "Ops.Co.", "Ops.Co.."):
                with self.subTest(source=source, shown=shown):
                    sentence = f"Acted under the mandate of: agent-1, given by {shown}."
                    self.assertEqual(mandate_display(sentence, [grant]), source == shown)

    def test_two_spellings_cannot_reuse_one_trace_event(self):
        d, c, t = sample()
        d["rationale"] = t["links"][0]["rationale"] = "<hot>"
        line = "| 0:10 | proposal | station proposes it: | control path |"
        display = DISPLAY.replace(line, line.replace("it:", "it: <hot>") + "\n" + line.replace("it:", "it: &lt;hot&gt;"))
        review, _ = assess([d], [c], [t], display)
        self.assertEqual([c["kind"] for c in review.conflicts], ["display_event_not_in_structured_trace"])

    def test_human_view_claims_differ_even_if_file_digests_have_been_updated(self):
        d, c, t = sample()
        for old, new in ((": ALLOW", ": DENY"), ("plant[1]", "plant[another]"), ("21.0,", "22.0,"),
                         (", accepted", ", refused (LINK_DOWN)"), ("| APPLIED |", "| REJECTED |"),
                         ("Signature: not_checked", "Signature: verified"), ("`set_temperature`", "`other`"),
                         ("0:10 | command", "0:11 | command")):
            with self.subTest(old=old):
                review, _ = assess([d], [c], [t], DISPLAY.replace(old, new))
                [conflict] = review.conflicts
                self.assertEqual(conflict["sources"][0]["file"], DISPLAY_FILE)
                self.assertEqual(conflict["sources"][-1]["file"], TRACE_FILE)

    def test_unreadable_display_line_cannot_erase_an_earlier_source_conflict(self):
        d, c, t = sample()
        t["links"][3]["status"] = "REJECTED"
        review, _ = assess([d], [c], [t], DISPLAY.encode() + b"\xff\n")
        self.assertIn("trace_outcome_differs", kinds(review.conflicts))
        self.assertEqual(review.errors[0]["sources"][0]["file"], DISPLAY_FILE)
        self.assertGreater(review.errors[0]["sources"][0]["line"], 1)


if __name__ == "__main__":
    unittest.main()

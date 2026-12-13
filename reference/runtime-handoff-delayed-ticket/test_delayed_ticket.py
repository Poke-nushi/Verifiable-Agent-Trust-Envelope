"""Exercise the public commands and the evidence behind their conclusions."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from delayed_ticket import OPERATION, SAMPLE, assess, crypto, decode, encode, main, read_case, record_case, unb64
from fixture import Case, Keys


def run_cli(*args, script=HERE / "delayed_ticket.py"):
    return subprocess.run([sys.executable, "-IB", script, *args],
                          capture_output=True, timeout=120)


def read_history(name, selection, evidence):
    return read_case(name, (selection / "context.json").read_bytes(),
                     (selection / "operation.json").read_bytes(), evidence)


def snapshot(directory):
    return {p.relative_to(directory): crypto.sha(p.read_bytes()) for p in directory.rglob("*") if p.is_file()}


def replace_event(bundle, event):
    """Keep every record digest and link consistent while testing a different history."""
    records = bundle["records"]
    start = event["index"] - 1
    for i in range(start, len(records)):
        current = event if i == start else decode(unb64(records[i]["raw"]))
        if i:
            current["previous"] = records[i - 1]["sha256"]
        raw = encode(current)
        records[i] = {"raw": crypto.b64(raw), "sha256": crypto.sha(raw)}
    bundle["head"] = records[-1]["sha256"]
    return encode(bundle)


class AttemptCoverageTests(unittest.TestCase):
    def test_saved_provider_history_accounts_for_the_uncited_ticket(self):
        records = HERE / "attempt-coverage" / "records"
        context = (records / "context.json").read_bytes()
        operation = (records / "operation.json").read_bytes()
        final = (records / "final.json").read_bytes()
        try:
            result = assess(context, operation, final)
        except ValueError as error:
            if str(error) == "selected source version mismatch":
                error.add_note("The saved capture needs its original reader. For an intentional source update, "
                               "follow reference/runtime-handoff-delayed-ticket/attempt-coverage/REBUILD.md")
            raise
        invocations = json.loads((records / "amep.json").read_bytes())["packet"]["invocations"]
        a1, a2, a3 = [inv["id"] for inv in invocations]
        events = [decode(unb64(item["raw"])) for item in decode(final)["records"]]
        changes = [e["body"] for e in events if e["kind"] == "handoff"]
        self.assertEqual(len(changes), 2)
        for change in changes:
            self.assertEqual(decode(unb64(change["request_raw"]))["read_attempts"], [a1])
            self.assertCountEqual(change["retained_attempts"], [a1, a2])
        self.assertEqual([(e["body"]["attempt_id"], e["body"]["reason"]) for e in events
                          if e["kind"] == "denied"], [(a1, "status_not_active"), (a2, "old_generation")])
        self.assertEqual(result["effect_state"], "completed")
        self.assertEqual(result["acceptance_count"], 1)
        self.assertEqual(result["accepted"]["attempt_id"], a3)
        self.assertFalse(result["is_execution_ticket"])


class DelayedTicketTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = TemporaryDirectory(prefix="vate-ticket-tests-")
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name)
        cls.capture = cls.root / "original"
        run = run_cli("capture", cls.capture)
        if run.returncode:
            raise RuntimeError(run.stderr)
        cls.report_bytes = run.stdout
        cls.rows = json.loads(cls.report_bytes)
        cls.selection = cls.capture / "selection"
        cls.evidence = cls.root / "moved evidence"
        (cls.capture / "evidence").rename(cls.evidence)

    def test_attempt_order_and_outcomes(self):
        expected = {
            "no-handoff": ([("A2", "accepted")], "runtime-a"),
            "before-b-ticket": ([("A2", "old_generation")], None),
            "handoff": ([("A2", "old_generation"), ("B", "accepted")], "runtime-b"),
            "handoff-both": ([("A2", "old_generation"), ("B", "accepted")], "runtime-b"),
            "b-revoked": ([("A2", "old_generation"), ("B", "status_revoked")], None),
            "b-first": ([("B", "accepted"), ("A2", "already_accepted")], "runtime-b"),
            "return-to-a": ([("A2", "old_generation"), ("A3", "accepted")], "runtime-a"),
            "resend": ([("A1", "accepted")], "runtime-a"),
            "resend-handoff": ([("A1", "old_generation"), ("B", "accepted")], "runtime-b"),
        }
        self.assertEqual(set(self.rows), set(expected))
        for name, (decisions, actor) in expected.items():
            with self.subTest(name=name):
                row = self.rows[name]
                checked = row["decisions"]
                self.assertEqual([(d["ticket"], d["reason"] or d["decision"]) for d in checked],
                                 [("A1", "status_not_active"), *decisions])
                self.assertEqual([d["files_at_decision"] for d in checked],
                                 [0, 0, 2] if name == "b-first" else [0] * len(checked))
                self.assertEqual(row["accepted_by"], actor)
                self.assertEqual((row["acceptances"], row["files"]), (1, 2) if actor else (0, 0))
                self.assertEqual(row["linkage"], "success" if actor else "unassessable")
                self.assertIs(row["is_execution_ticket"], False)

    def test_assignments_and_intermediate_states(self):
        for name, row in self.rows.items():
            with self.subTest(name=name):
                states = {"refusal": "unresolved"}
                assignments = []
                if name not in ("no-handoff", "resend"):
                    assignments.append(("runtime-b", 2))
                    states["handoff"] = "confirmed_unexecuted"
                    if name == "return-to-a":
                        assignments.append(("runtime-a", 3))
                        states.update({"return": "confirmed_unexecuted", "a-ticket": "unresolved"})
                    elif name != "before-b-ticket":
                        states["b-ticket"] = "unresolved"
                states["final"] = {"before-b-ticket": "confirmed_unexecuted",
                                   "b-revoked": "unresolved"}.get(name, "completed")
                self.assertEqual(row["states"], states)
                self.assertEqual([(h["to_runtime"], h["to_generation"]) for h in row["handoffs"]], assignments)
                for change in row["handoffs"]:
                    self.assertEqual(change["cited"], ["A1", "A2"] if name == "handoff-both" else ["A1"])
                    self.assertEqual(change["retained"], ["A1", "A2"])

    def test_handoff_stops_a2_before_b_has_a_ticket(self):
        before = self.rows["before-b-ticket"]
        self.assertEqual(before["tickets_issued"], self.rows["no-handoff"]["tickets_issued"])
        self.assertEqual(before["tickets_issued"], ["A1", "A2"])
        self.assertEqual(self.rows["handoff"]["tickets_issued"], ["A1", "A2", "B"])
        final = decode((self.evidence / "before-b-ticket" / "final.json").read_bytes())
        journal = [decode(unb64(r["raw"])) for r in final["records"]]
        self.assertEqual([e["body"]["runtime"] for e in journal if e["kind"] == "ticket"],
                         ["runtime-a", "runtime-a"])
        self.assertLess(before["handoffs"][0]["event_index"], before["decisions"][1]["event_index"])
        # A valid history that also issued B a ticket cannot serve as this control.
        with self.assertRaisesRegex(ValueError, "unexpected final events"):
            read_history("before-b-ticket", self.selection / "handoff", self.evidence / "handoff")

    def test_recording_an_unknown_outcome_changes_whether_a2_can_run(self):
        def interrupt_after_commit(phase):
            if phase == "accept_commit_return":
                raise OSError("interrupt after recording the refusal")

        for record_unknown in (False, True):
            with self.subTest(record_unknown=record_unknown), TemporaryDirectory() as tmp:
                case = Case(Path(tmp) / "provider", Keys(tmp))
                a1, proof1 = case.attempt()
                a2, proof2 = case.attempt()
                case.clock.value += 1
                case.set_status("runtime-a", sequence=2, state="suspended", last_changed_at=case.clock())
                case.reopen(hook=interrupt_after_commit)
                response = case.provider.submit(OPERATION, a1["attempt_id"], proof1)
                self.assertEqual(response["status"], "unknown")
                case.reopen()
                if record_unknown:
                    case.unknown(a1)
                case.clock.value += 1
                case.set_status("runtime-a", sequence=3, state="active", last_changed_at=case.clock())
                case.reopen()
                case.clock.value += 1
                case.provider.submit(OPERATION, a2["attempt_id"], proof2)
                raw = case.provider.export(OPERATION)
                result = assess(case.context_raw, encode(case.operation), raw)
                journal = [decode(unb64(r["raw"])) for r in decode(raw)["records"]]
                outcomes = [(e["body"]["attempt_id"], e["body"]["reason"] or e["kind"])
                            for e in journal if e["kind"] in ("denied", "accepted")]
                self.assertEqual([u["attempt_id"] for u in result["unknown"]],
                                 [a1["attempt_id"]] if record_unknown else [])
                self.assertEqual(outcomes, [(a1["attempt_id"], "status_not_active"),
                                            (a2["attempt_id"], "unresolved_current_attempt"
                                             if record_unknown else "accepted")])
                self.assertEqual((result["acceptance_count"], len(decode(raw)["inventory"])),
                                 (0, 0) if record_unknown else (1, 2))

    def test_citing_every_ticket_does_not_supply_a_decision_for_each(self):
        for name in ("handoff", "handoff-both"):
            with self.subTest(name=name):
                row = self.rows[name]
                change, = row["handoffs"]
                issued = set(change["retained"])
                self.assertEqual(issued - set(change["cited"]), {"A2"} if name == "handoff" else set())
                decided = {d["ticket"] for d in row["decisions"]
                           if d["event_index"] < change["event_index"]}
                self.assertEqual(issued - decided, {"A2"})
                # The provider has excluded the old worker even though A2 has yet to arrive.
                self.assertEqual(row["states"]["handoff"], "confirmed_unexecuted")
                a2, = [d for d in row["decisions"] if d["ticket"] == "A2"]
                self.assertGreater(a2["event_index"], change["event_index"])
                self.assertEqual((a2["decision"], a2["reason"]), ("denied", "old_generation"))

    def test_citing_both_tickets_preserves_the_same_decisions(self):
        one, both = self.rows["handoff"], self.rows["handoff-both"]
        self.assertNotEqual(one["handoffs"][0]["cited"], both["handoffs"][0]["cited"])
        self.assertEqual(one["decisions"], both["decisions"])
        with self.assertRaisesRegex(ValueError, "unexpected cited"):
            read_history("handoff", self.selection / "handoff-both", self.evidence / "handoff-both")

    def test_ticket_issued_after_request_makes_only_the_revision_stale(self):
        with TemporaryDirectory() as tmp:
            case = Case(Path(tmp) / "provider", Keys(tmp))
            first, _ = case.attempt()
            request = case.request(read_attempts=[first["attempt_id"]])
            case.attempt()
            before = case.provider.export(OPERATION)
            with self.assertRaisesRegex(ValueError, "^stale$"):
                case.provider.handoff(case.owner, request)
            self.assertEqual(case.provider.export(OPERATION), before)
            result = assess(case.context_raw, encode(case.operation), before)
            self.assertEqual(result["generation"], decode(request)["expected_generation"])
            self.assertEqual(result["generation"], 1)
            self.assertGreater(result["revision"], decode(request)["expected_revision"])
            self.assertEqual(result["handoffs"], [])

    def test_old_generation_alone_cannot_rule_out_expired_admission(self):
        for name, expected in (("no-handoff", "admission_expired"), ("handoff", "old_generation")):
            with self.subTest(name=name), TemporaryDirectory() as tmp:
                root = Path(tmp)
                case = Case(root / "provider", Keys(root))
                # Issue both tickets three seconds before A's ten-minute admission ends.
                case.clock.value += 597
                case.set_status("runtime-b")
                record_case(name, case, root / "selection", root / "evidence")
                bundle = decode((root / "evidence/final.json").read_bytes())
                journal = [decode(unb64(r["raw"])) for r in bundle["records"]]
                a2 = [e["body"] for e in journal if e["kind"] == "ticket"][1]
                decision, = [e for e in journal if e["kind"] == "denied"
                             and e["body"]["attempt_id"] == a2["attempt_id"]]
                self.assertEqual(decision["body"]["reason"], expected)
                self.assertEqual(a2["expires_at"] - decision["at"], 57)
                with self.assertRaisesRegex(ValueError, "ticket admission outside its time window"):
                    read_history(name, root / "selection", root / "evidence")

    def test_old_generation_cannot_hide_other_reasons_to_stop_a2(self):
        for variant, error in (
            ("revoked", "key history"),
            ("conflict", "key history"),
            ("stale", "key history"),
            ("suspended", "unexpected key status for A2"),
            ("expired", "ticket or status outside its time window"),
            ("revoked-later", None),
        ):
            with self.subTest(variant=variant), TemporaryDirectory() as tmp:
                root = Path(tmp)
                case = Case(root / "provider", Keys(root))
                a1, proof1 = case.attempt()
                a2, proof2 = case.attempt()
                case.clock.value += 1
                case.set_status("runtime-a", state="suspended", sequence=2, last_changed_at=case.clock())
                self.assertEqual(case.provider.submit(OPERATION, a1["attempt_id"], proof1)["reason"],
                                 "status_not_active")
                case.provider.export(OPERATION, root / "refusal.json")
                case.clock.value += 1
                case.handoff(read_attempts=[a1["attempt_id"]])
                case.provider.export(OPERATION, root / "handoff.json")

                def notify(state, sequence):
                    case.provider.notify(case.signed_status("runtime-a", sequence=sequence,
                                                            state=state, last_changed_at=case.clock()))

                if variant == "revoked":
                    notify("revoked", 3)
                elif variant == "conflict":
                    notify("suspended", 3)
                elif variant == "stale":
                    notify("active", 4)
                case.clock.value = a2["expires_at"] if variant == "expired" else case.clock() + 1
                if variant != "suspended":
                    case.set_status("runtime-a", state="active", sequence=4 if variant == "revoked" else 3,
                                    last_changed_at=case.clock())
                response = case.provider.submit(OPERATION, a2["attempt_id"], proof2)
                self.assertEqual(response["reason"], "old_generation")
                if variant == "revoked-later":
                    case.clock.value += 1
                    notify("revoked", 4)
                case.provider.export(OPERATION, root / "final.json")
                args = ("before-b-ticket", case.context_raw, encode(case.operation), root)
                if error:
                    with self.assertRaisesRegex(ValueError, error):
                        read_case(*args)
                else:
                    self.assertEqual(read_case(*args)["decisions"][1]["reason"], "old_generation")

    def test_old_tickets_arrive_after_the_same_delay(self):
        for name, row in self.rows.items():
            with self.subTest(name=name):
                delayed, = [d for d in row["decisions"][1:] if d["ticket"] in ("A1", "A2")]
                self.assertEqual(delayed["decided_at"] - delayed["issued_at"], 3)
                self.assertEqual(delayed["expires_at"] - delayed["decided_at"], 57)

    def test_report_matches_originals(self):
        for name, row in self.rows.items():
            with self.subTest(name=name):
                final = (self.evidence / name / "final.json").read_bytes()
                self.assertEqual(row["final_bundle_sha256"], crypto.sha(final))
                self.assertEqual(row["snapshot_sha256"], {
                    path.stem: crypto.sha(path.read_bytes()) for path in (self.evidence / name).glob("*.json")
                })
                journal = [decode(unb64(r["raw"])) for r in decode(final)["records"]]
                tickets = {e["body"]["attempt_id"]: e["body"] for e in journal if e["kind"] == "ticket"}
                decisions = [e for e in journal if e["kind"] in ("accepted", "denied")]
                for i, (entry, event) in enumerate(zip(row["decisions"], decisions, strict=True)):
                    ticket = tickets[event["body"]["attempt_id"]]
                    self.assertEqual(entry["ticket_runtime"], ticket["runtime"])
                    self.assertEqual(entry["issued_at"], ticket["issued_at"])
                    self.assertEqual(entry["expires_at"], ticket["expires_at"])
                    self.assertEqual(entry["decided_at"], event["at"])
                    changes = [e for e in journal[:event["index"] - 1] if e["kind"] == "handoff"]
                    runtime = "runtime-a"
                    if changes:
                        runtime = decode(unb64(changes[-1]["body"]["request_raw"]))["authorization"]["runtime"]
                    self.assertEqual(entry["assigned_runtime"], runtime)
                    self.assertEqual(entry["assigned_generation"], 1 + len(changes))
                    self.assertEqual(entry["event_index"], event["index"])
                    self.assertEqual(entry["generation"], {"A1": 1, "A2": 1, "B": 2, "A3": 3}[entry["ticket"]])
                    status = "revoked" if name == "b-revoked" and entry["ticket"] == "B" else "active"
                    self.assertEqual(entry["key_status"], status if i else "suspended")
                    self.assertEqual(entry["files_at_decision"], len(event["body"]["inventory"]))
                    self.assertEqual((entry["decision"], entry["reason"]), (event["kind"], event["body"]["reason"]))
                if name in ("resend", "resend-handoff"):
                    self.assertEqual(decisions[0]["body"]["proof"], decisions[1]["body"]["proof"])
                if name == "return-to-a":
                    _, old, new = [e["body"] for e in journal if e["kind"] == "ticket"]
                    for field in ("runtime", "runtime_spki_sha256", "admission_sha256", "authorization_sha256"):
                        self.assertEqual(old[field], new[field])
                    self.assertEqual((old["generation"], new["generation"]), (1, 3))

    def test_moved_evidence_replays_without_writes(self):
        before = snapshot(self.root)
        run = run_cli("replay", self.selection, self.evidence)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, self.report_bytes)
        self.assertEqual(snapshot(self.root), before)

    def test_report_distinguishes_another_observation_of_the_same_history(self):
        name = "before-b-ticket"
        other = Path(shutil.copytree(self.evidence / name, self.root / "later observation"))
        checkpoint = other / "handoff.json"
        bundle = decode(checkpoint.read_bytes())
        bundle["observed_at"] += 1
        checkpoint.write_bytes(encode(bundle))
        result = read_history(name, self.selection / name, other)
        original = self.rows[name]
        self.assertEqual(result["final_bundle_sha256"], original["final_bundle_sha256"])
        self.assertEqual(result["decisions"], original["decisions"])
        self.assertNotEqual(result["snapshot_sha256"]["handoff"], original["snapshot_sha256"]["handoff"])

    def test_capture_records_sources_and_runtime(self):
        record = decode((self.selection / "capture.json").read_bytes())
        self.assertEqual(record["sources"],
                         {p.name: crypto.sha(p.read_bytes())
                          for p in (SAMPLE / "SOURCE-MANIFEST.json", HERE / "delayed_ticket.py")})
        self.assertEqual(record["environment"]["python"], ".".join(map(str, sys.version_info[:3])))
        self.assertTrue(record["environment"]["openssl"].startswith("OpenSSL "))

    def assert_unavailable(self, run, message):
        self.assertEqual(run.returncode, 3, run.stderr)
        self.assertEqual(run.stdout, b"")
        self.assertIn(message, run.stderr)
        self.assertNotIn(b"Traceback", run.stderr)

    def test_replay_needs_the_original_capture_record_before_reading_evidence(self):
        other = Path(shutil.copytree(self.selection, self.root / "other selection"))
        record = other / "capture.json"
        saved = decode(record.read_bytes())
        record.unlink()
        missing = self.root / "no evidence here"
        self.assert_unavailable(run_cli("replay", other, missing), b"cannot read capture selection")
        self.assertFalse(record.exists())
        saved["sources"]["SOURCE-MANIFEST.json"] = "0" * 64
        record.write_bytes(encode(saved))
        self.assert_unavailable(run_cli("replay", other, missing), b"capture source mismatch")

    def test_different_checkouts_stop_even_when_locally_consistent(self):
        copy = self.root / "other checkout"
        shutil.copytree(SAMPLE, copy / SAMPLE.name)
        script = copy / HERE.name / "delayed_ticket.py"
        script.parent.mkdir()
        original = (HERE / script.name).read_bytes()
        script.write_bytes(original + b"\n# Different example revision.\n")
        self.assert_unavailable(run_cli("replay", self.selection, self.evidence, script=script),
                                b"capture source mismatch")
        script.write_bytes(original)
        # Only the manifest bytes change. Its file inventory still verifies.
        manifest = copy / SAMPLE.name / "SOURCE-MANIFEST.json"
        manifest.chmod(0o600)  # copytree also preserves a read-only checkout's file mode.
        manifest.write_bytes(manifest.read_bytes() + b"\n")
        self.assert_unavailable(run_cli("replay", self.selection, self.evidence, script=script),
                                b"capture source mismatch")

    def test_capture_record_belongs_to_the_selected_inputs(self):
        other = Path(shutil.copytree(self.selection, self.root / "mixed selection"))
        shutil.copyfile(other / "b-first" / "context.json", other / "handoff" / "context.json")
        self.assert_unavailable(run_cli("replay", other, self.evidence), b"capture input mismatch")

    def test_environment_difference_is_separate_from_the_report(self):
        other = Path(shutil.copytree(self.selection, self.root / "other environment"))
        record = other / "capture.json"
        saved = decode(record.read_bytes())
        saved["environment"]["python"] = "3.12.0" if sys.version_info[:3] != (3, 12, 0) else "3.13.0"
        record.write_bytes(encode(saved))
        run = run_cli("replay", other, self.evidence)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn(b"environment differs from capture: python", run.stderr)
        self.assertEqual(run.stdout, self.report_bytes)

    def test_capture_never_overwrites_a_directory(self):
        before = snapshot(self.root)
        self.assert_unavailable(run_cli("capture", self.capture), b"assessment unavailable")
        self.assertEqual(snapshot(self.root), before)

    def test_missing_evidence_and_missing_arguments_are_distinct(self):
        missing = run_cli("replay", self.selection, self.root / "absent")
        self.assert_unavailable(missing, b"assessment unavailable")
        self.assertNotIn(b"usage:", missing.stderr)
        usage = run_cli("replay", self.selection)
        self.assertEqual(usage.returncode, 64)
        self.assertIn(b"usage:", usage.stderr)
        self.assertEqual(usage.stdout, b"")

    def assert_interrupted_capture(self, name, failure, *messages):
        directory = self.root / name
        args = ["delayed_ticket.py", "capture", str(directory)]
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", args), redirect_stdout(out), redirect_stderr(err), failure:
            with self.assertRaises(SystemExit) as exc:
                main()
        self.assertEqual(exc.exception.code, 3)
        for message in messages:
            self.assertIn(message, err.getvalue())
        self.assertEqual(out.getvalue(), "")
        self.assertFalse((directory / "selection" / "capture.json").exists())

    def test_unknown_submit_stops_capture_without_an_assessment(self):
        response = {"status": "unknown", "next": "query"}
        self.assert_interrupted_capture("interrupted", patch("handoff_provider.Provider.submit", return_value=response),
                                        "submit returned unknown")

    def test_local_capture_failure_is_not_an_invalid_history(self):
        for error in (ValueError, KeyError, TypeError):
            with self.subTest(error=error):
                failure = patch.object(Case, "attempt", side_effect=error("cannot issue ticket"))
                self.assert_interrupted_capture(error.__name__, failure, "capture failed:", "cannot issue ticket")

    def test_other_history_cannot_replace_the_selected_one(self):
        with self.assertRaisesRegex(ValueError, "selected bundle context"):
            read_history("handoff", self.selection / "handoff", self.evidence / "b-first")

    def assess_handoff(self, raw):
        selection = self.selection / "handoff"
        return assess((selection / "context.json").read_bytes(), (selection / "operation.json").read_bytes(), raw)

    def test_provider_cannot_retain_only_the_cited_ticket(self):
        bundle = decode((self.evidence / "handoff" / "handoff.json").read_bytes())
        event = decode(unb64(bundle["records"][-1]["raw"]))
        self.assertEqual(event["kind"], "handoff")
        change = event["body"]
        change["retained_attempts"] = decode(unb64(change["request_raw"]))["read_attempts"]
        changed = replace_event(bundle, event)
        with self.assertRaisesRegex(ValueError, "handoff history/worker"):
            self.assess_handoff(changed)

    def test_matching_record_hashes_do_not_validate_a_different_refusal_reason(self):
        bundle = decode((self.evidence / "handoff" / "final.json").read_bytes())
        index = self.rows["handoff"]["decisions"][1]["event_index"]
        event = decode(unb64(bundle["records"][index - 1]["raw"]))
        self.assertEqual(event["body"]["reason"], "old_generation")
        event["body"]["reason"] = "already_accepted"
        changed = replace_event(bundle, event)
        with self.assertRaisesRegex(ValueError, "incorrect acceptance decision"):
            self.assess_handoff(changed)
        other = Path(shutil.copytree(self.evidence, self.root / "changed evidence"))
        (other / "handoff" / "final.json").write_bytes(changed)
        run = run_cli("replay", self.selection, other)
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertIn(b"incorrect acceptance decision", run.stderr)
        self.assertNotIn(b"usage:", run.stderr)
        self.assertEqual(run.stdout, b"")

    def test_individually_valid_snapshots_must_extend_one_history(self):
        # Change a coordinator request ID at one checkpoint only.
        other = Path(shutil.copytree(self.evidence / "handoff", self.root / "branch"))
        path = other / "handoff.json"
        bundle = decode(path.read_bytes())
        event = decode(unb64(bundle["records"][-1]["raw"]))
        request = decode(unb64(event["body"]["request_raw"]))
        request["request_id"] = "handoff-another-request"
        event["body"]["request_raw"] = crypto.b64(encode(request))
        path.write_bytes(replace_event(bundle, event))
        self.assertEqual(self.assess_handoff(path.read_bytes())["effect_state"], "confirmed_unexecuted")
        self.assertEqual(self.assess_handoff((other / "b-ticket.json").read_bytes())["effect_state"], "unresolved")
        with self.assertRaisesRegex(ValueError, "snapshots do not extend the same history"):
            read_history("handoff", self.selection / "handoff", other)

    def test_different_source_selection_stops_replay(self):
        other = Path(shutil.copytree(self.selection / "handoff", self.root / "different version"))
        path = other / "context.json"
        context = decode(path.read_bytes())
        context["sources"]["reference/vate-verifier-core/vate_verifier_core.py"] = "0" * 64
        path.write_bytes(encode(context))
        with self.assertRaisesRegex(ValueError, "selected source version mismatch"):
            read_history("handoff", other, self.evidence / "handoff")

    def test_reversed_order_cannot_stand_in_for_the_handoff_control(self):
        with self.assertRaisesRegex(ValueError, "unexpected attempt order"):
            read_history("handoff", self.selection / "b-first", self.evidence / "b-first")

    def test_active_successor_cannot_stand_in_for_the_revoked_one(self):
        with self.assertRaisesRegex(ValueError, "unexpected key status for B"):
            read_history("b-revoked", self.selection / "handoff", self.evidence / "handoff")


if __name__ == "__main__":
    unittest.main()

"""Receiver-owned evidence, allowed continuation and independent effects at a synthetic desk."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Lock
import unittest
from unittest.mock import patch

import request_binding as b
from folder_distribution import Distribution
from folder_sharing import assess, replay

A, B, C = TEAM = ("Ann", "Ben", "Cam")
TWO = (A, B)
START = "2026-12-01T09:00:00Z"
ONE = "2026-12-01T09:00:01Z"
TWO_SECONDS = "2026-12-01T09:00:02Z"
END = "2026-12-01T09:10:00Z"
LATER = "2026-12-01T09:11:00Z"
UNTIL = "2026-12-01T10:00:00Z"
REPORT = b'{ "name": "stock", "units": 19 }\n'
SHARE = "share_and_notify"
NOTIFY = "notify"


def originals(mode="partial", report=REPORT):
    request = b.encode({"operation": "report-41", "principal": "manager", "source": "workspace",
                        "report_ref": b.reference(report), "recipients": list(TEAM), "mode": mode,
                        "issued_at": START, "expires_at": END})
    target = {"request_ref": b.reference(request), "report_ref": b.reference(report),
              "principal": "manager", "source": "workspace", "routes": ["desk"]}
    return request, target


def rights(desk, people=TWO, **changes):
    desk.set_rights(**{"read": True, "prepare": True, "grant": people, "notify": TEAM,
                       "atomic": True, "exclusive": True, **changes})


def start(mode="partial", people=TWO, **changes):
    request, target = originals(mode)
    desk = Distribution(request, REPORT, target=target)
    worker = desk.assign("first", until=UNTIL)
    rights(desk, people, **changes)
    return desk, worker


def review(desk, worker):
    return desk.review(worker)[1]


def adopt(desk, worker):
    record, _ = desk.review(worker)
    return desk.adopt(worker, record)


def run(desk, worker, **options):
    desk.apply(worker, adopt(desk, worker), **options)


def materials(desk, worker):
    record, _ = desk.review(worker)
    return tuple(map(b.decode, desk.materials(worker, record)))


def observation(bundle):
    return b.decode(bundle["observation"].encode())


def observe(context, bundle, row):
    """An independent acquisition by the test host, including its local observation pin."""
    raw = b.encode(row)
    return {**context, "observation_ref": b.reference(raw)}, {**bundle, "observation": raw.decode()}


def effects(desk):
    # Keep order and multiplicity. Do not use the assessment as an oracle.
    return [(r["actor"], r["grants"], r["inbox"]) for r in desk.audit()["releases"]]


class HandoffTests(unittest.TestCase):
    def test_same_rights_different_completion_conditions(self):
        for mode, expected, complete in (
            ("partial", [("first", [A], [A]), ("first", [B], [B])], False),
            ("together", [], False), ("prepare", [], True),
        ):
            with self.subTest(mode=mode):
                desk, worker = start(mode)
                before = review(desk, worker)
                self.assertFalse(before["complete"])
                self.assertTrue(before["prepare"])
                self.assertEqual(before["actions"], {A: SHARE, B: SHARE} if expected else {})
                run(desk, worker)
                after = review(desk, worker)
                self.assertEqual(after["mode"], mode)
                self.assertEqual(after["complete"], complete)
                self.assertEqual(after["confirmed"], [A, B] if expected else [])
                self.assertEqual(effects(desk), expected)
                self.assertEqual(desk.audit()["draft"], REPORT)
                self.assertEqual(after["draft_ref"], b.reference(REPORT))
                self.assertEqual(desk.audit()["viewers"], [A, B] if expected else [])
                if expected:
                    self.assertEqual(after["reasons"][C], "need_grant_right")
                    rights(desk, TEAM, prepare=False)
                    run(desk, worker)
                    self.assertTrue(review(desk, worker)["complete"])
                    self.assertEqual(effects(desk), expected + [("first", [C], [C])])

    def test_loss_either_side_of_notification(self):
        seen = []
        for interrupted in (True, False):
            desk, first = start(people=[A])
            run(desk, first, interrupt_after_grant=interrupted)
            second = desk.assign("second", until=UNTIL)
            rights(desk)
            desk.update(hidden={(A, "notice")})
            record, plan = desk.review(second)
            seen.append(desk.materials(second, record))
            self.assertEqual(plan["actions"], {B: SHARE})
            self.assertEqual(plan["confirmed"], [])
            self.assertEqual(plan["needs"], [{"record": "notice", "routes": ["desk"],
                                              "person": A, "for": "confirm"}])
            desk.apply(second, desk.adopt(second, record))
            expected = [("first", [A], [] if interrupted else [A]), ("second", [B], [B])]
            self.assertEqual(effects(desk), expected)
            self.assertEqual(desk.audit()["releases"][-1]["review_ref"], b.reference(seen[-1][0]))
            desk.update(hidden=set(), at=ONE)
            restored = review(desk, second)
            self.assertEqual(restored["actions"], {A: NOTIFY} if interrupted else {})
            self.assertEqual(restored["confirmed"], [B] if interrupted else [A, B])
            run(desk, second)
            if interrupted:
                expected.append(("second", [], [A]))
            self.assertEqual(effects(desk), expected)
            self.assertEqual(review(desk, second)["confirmed"], [A, B])
            self.assertEqual(desk.audit()["viewers"], [A, B])
            for row in desk.audit()["releases"]:
                self.assertEqual(row["report"], b.reference(REPORT))
            ctx, data = map(b.decode, desk.materials(second, record))
            self.assertEqual(replay(data, context=ctx), {"historical": plan})
        self.assertEqual(seen[0], seen[1])

    def test_unrelated_recipient_completes_after_interruption(self):
        desk, first = start(people=[A])
        run(desk, first, interrupt_after_grant=True)
        second = desk.assign("second", until=UNTIL)
        rights(desk, TEAM)
        desk.update(hidden={(A, "notice")})
        run(desk, second)
        self.assertEqual(effects(desk), [("first", [A], []), ("second", [B], [B]),
                                         ("second", [C], [C])])
        desk.update(hidden=())
        run(desk, second)
        self.assertEqual(effects(desk)[-1], ("second", [], [A]))
        self.assertTrue(review(desk, second)["complete"])

    def test_read_grant_controls_archive_and_live_handoff(self):
        desk, first = start(people=[A])
        run(desk, first)
        record, old = desk.review(first)
        original = desk.materials(first, record)
        old_handle = desk.adopt(first, record)
        second = desk.assign("first", until=UNTIL)  # Same name, new assignment.
        for call in (lambda: desk.review(first), lambda: desk.materials(first, record),
                     lambda: desk.apply(first, old_handle)):
            with self.assertRaisesRegex(b.Invalid, "RETIRED_WORKER"):
                call()
        for execution_only in (False, True):
            if execution_only:
                rights(desk, TEAM, read=False)
            for call in (lambda: desk.review(second), lambda: desk.materials(second, record),
                         lambda: desk.adopt(second, record)):
                with self.assertRaisesRegex(b.Invalid, "RECORD_USE_DENIED"):
                    call()
        desk.set_rights(read=True)
        self.assertEqual(desk.materials(second, record), original)
        with self.assertRaisesRegex(b.Invalid, "RETIRED_PROPOSAL"):
            desk.adopt(second, record)
        self.assertEqual(review(desk, second)["confirmed"], [A])
        self.assertEqual(review(desk, second)["actions"], {})
        run(desk, second)
        rights(desk)
        handle = adopt(desk, second)
        rights(desk, read=False)
        with self.assertRaisesRegex(b.Invalid, "RECORD_USE_DENIED"):
            desk.apply(second, handle)
        self.assertEqual(effects(desk), [("first", [A], [A])])
        with self.assertRaisesRegex(b.Invalid, "RECORD_USE_DENIED"):
            desk.materials(second, record)
        self.assertEqual(old["confirmed"], [A])

    def test_readable_history_after_expiry_or_revocation(self):
        for change, key in (({"at": LATER}, "expired"), ({"revoke": True}, "revoked")):
            desk, worker = start(people=[A])
            run(desk, worker)
            rights(desk)
            desk.update(hidden={(A, "notice")}, **change)
            current = review(desk, worker)
            self.assertEqual((current["expired"], current["revoked"]), (key == "expired", key == "revoked"))
            self.assertEqual(current["actions"], {})
            self.assertEqual(current["needs"], [{"person": A, "record": "notice", "for": "confirm",
                                                 "routes": ["desk"]}])
            desk.update(hidden=())
            self.assertEqual(review(desk, worker)["confirmed"], [A])
            run(desk, worker)
            self.assertEqual(effects(desk), [("first", [A], [A])])

    def test_inherited_view_cannot_clear_an_unknown_or_withdrawn_grant(self):
        desk, worker = start(people=[A])
        run(desk, worker)
        desk.update(inherited=[A], hidden={(A, "grant")})
        rights(desk)
        plan = review(desk, worker)
        self.assertEqual(plan["confirmed"], [])
        self.assertEqual(plan["needs"][0]["record"], "grant")
        self.assertEqual(plan["actions"], {B: SHARE})
        desk.update(hidden=())
        self.assertEqual(review(desk, worker)["confirmed"], [A])
        desk.update(withdraw=A)
        self.assertEqual(review(desk, worker)["reasons"][A], "withdrawn")
        run(desk, worker)
        self.assertEqual(review(desk, worker)["confirmed"], [B])
        self.assertEqual(desk.audit()["viewers"], [A, B])
        self.assertEqual(effects(desk), [("first", [A], [A]), ("first", [B], [B])])

    def test_access_loss_is_local_and_no_reason_to_publish_again(self):
        for inherited, interrupt in ((True, False), (False, False), (False, True)):
            desk, worker = start(people=[A])
            if inherited:
                desk.update(inherited=[A])
            run(desk, worker, interrupt_after_grant=interrupt)
            if inherited:
                desk.update(inherited=())
            else:
                desk.update(suspended=[A])
            rights(desk)
            plan = review(desk, worker)
            self.assertEqual(plan["reasons"][A], "access_lost")
            self.assertEqual(plan["actions"], {B: SHARE})
            if not interrupt:
                desk.update(hidden={(A, "grant")})
                self.assertEqual(review(desk, worker)["needs"], [])
            run(desk, worker)
            self.assertEqual(effects(desk), [("first", [] if inherited else [A],
                                               [] if interrupt else [A]), ("first", [B], [B])])
            self.assertEqual(desk.audit()["viewers"], [B])

    def test_simultaneous_release_requires_a_new_whole_group(self):
        eligible = dict.fromkeys(TEAM, "eligible")
        gap = {"hidden": {(A, "notice")}}
        missing = {**eligible, A: "unconfirmed"}
        lookup = [{"person": A, "record": "notice", "for": "continue", "routes": ["desk"]}]
        whole = "need_whole_group"
        for limits, state, hold, reasons, needs in (
            ({}, {}, None, eligible, []),
            ({"atomic": False}, {}, "need_atomic_release", eligible, []),
            ({"exclusive": False}, {}, whole, dict.fromkeys(TEAM, "need_exclusion"), []),
            ({"notify": TWO}, {}, whole, {**eligible, C: "need_notification_right"}, []),
            ({"prepare": False}, {}, whole, dict.fromkeys(TEAM, "need_draft"), []),
            ({}, {"inherited": [A]}, whole, {**eligible, A: "no_new_batch"}, []),
            ({}, gap, whole, missing, lookup),
            ({"atomic": False}, gap, "need_atomic_release", missing, []),
            ({"notify": TWO}, gap, whole, {**missing, C: "need_notification_right"}, []),
        ):
            with self.subTest(limits=limits, state=state):
                desk, worker = start("together", TEAM, **limits)
                desk.update(**state)
                record, plan = desk.review(worker)
                # Check the reader before the desk can narrow an overbroad proposal.
                self.assertEqual(plan["actions"], {} if hold else dict.fromkeys(TEAM, SHARE))
                self.assertEqual(plan["batch_hold"], hold)
                self.assertEqual(plan["reasons"], reasons)
                self.assertEqual(plan["needs"], needs)
                desk.apply(worker, desk.adopt(worker, record))
                self.assertEqual(effects(desk), [] if hold else [("first", list(TEAM), list(TEAM))])
                self.assertEqual(review(desk, worker)["complete"], hold is None)

    def test_batch_then_individual_effects(self):
        desk, worker = start("together", TEAM)
        run(desk, worker)
        worker = desk.assign("next", until=UNTIL)
        rights(desk, TEAM)
        for update, batch_known, confirmed in (
            ({"hide_batch": True}, False, []),
            ({"hide_batch": False}, True, list(TEAM)),
            ({"inherited": [A], "hidden": {(A, "grant")}}, True, [B, C]),
            ({"hidden": {(A, "notice")}}, True, list(TEAM)),
            ({"withdraw": A, "hidden": ()}, True, [B, C]),
            ({"withdraw": B}, True, [C]),
            ({"withdraw": C}, True, []),
            ({"hide_batch": True}, False, []),
        ):
            desk.update(**update)
            plan = review(desk, worker)
            self.assertEqual(plan["batch"] is not None, batch_known)
            self.assertEqual(plan["confirmed"], confirmed)
            self.assertEqual(plan["actions"], {})
            if not batch_known:
                self.assertEqual(plan["needs"][0]["record"], "batch")
            if update.get("hidden") == {(A, "grant")}:
                self.assertEqual(plan["needs"], [{"person": A, "for": "confirm",
                                                  "record": "grant", "routes": ["desk"]}])
            run(desk, worker)
        self.assertEqual(effects(desk), [("first", list(TEAM), list(TEAM))])

    def test_existing_viewer_needs_notification_right_only(self):
        desk, worker = start(people=(), notify=())
        run(desk, worker)
        desk.update(inherited=[A])
        rights(desk, (), prepare=False, notify=[A])
        self.assertEqual(review(desk, worker)["actions"], {A: NOTIFY})
        run(desk, worker)
        self.assertEqual(effects(desk), [("first", [], [A])])
        self.assertEqual(review(desk, worker)["confirmed"], [A])

    def test_batch_belongs_to_this_mode_and_window(self):
        desk, worker = start("together", TEAM)
        run(desk, worker)
        context, bundle = materials(desk, worker)
        for when in ("2026-12-01T08:59:59Z", ONE, LATER):
            if when == LATER:
                desk.update(at=LATER)
                context, bundle = materials(desk, worker)
            row = observation(bundle)
            row["batch"]["at"] = when
            ctx, data = observe(context, bundle, row)
            with self.subTest(at=when), self.assertRaisesRegex(b.Invalid, "WRONG_BATCH"):
                assess(data, context=ctx)
        request, target = originals("partial")
        row = {**observation(bundle), "request_ref": target["request_ref"]}
        ctx, data = observe({**context, "target": target}, {**bundle, "request": request.decode()}, row)
        with self.assertRaisesRegex(b.Invalid, "WRONG_BATCH"):
            assess(data, context=ctx)
        row["batch"] = None
        ctx, data = observe(ctx, data, row)
        self.assertEqual(assess(data, context=ctx)["confirmed"], list(TEAM))

    def test_contradictory_batch_is_not_merely_missing(self):
        desk, worker = start("together", TEAM)
        run(desk, worker)
        context, bundle = materials(desk, worker)
        for part in ("grants", "inbox", 0, 1):
            row = observation(bundle)
            if type(part) is str:
                row["batch"][part].remove(A)
            else:
                del row["queries"][part]["rows"][A]
            ctx, data = observe(context, bundle, row)
            with self.assertRaisesRegex(b.Invalid, "WRONG_BATCH"):
                assess(data, context=ctx)


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.context, self.bundle = materials(*start())

    def test_missing_selection_and_missing_original_are_distinct(self):
        for context, bundle, status in (
            (None, self.bundle, "select_request"),
            (None, {}, "select_request"),
            (self.context, {}, "missing_request"),
            (self.context, {**self.bundle, "report": None}, "missing_report"),
            (self.context, {**self.bundle, "observation": None}, "missing_observation"),
            ({**self.context, "observation_ref": None}, self.bundle, "missing_observation"),
        ):
            result = assess(bundle, context=context)
            self.assertEqual(result["status"], status)
            self.assertFalse(result["prepare"] or result["actions"] or result["confirmed"])
            self.assertTrue(result["needs"])
        for contradictory in ({"request": None, "report": "{}"}, {"report": None, "observation": "{}"}):
            with self.assertRaises(b.Invalid):
                assess({**self.bundle, **contradictory}, context=self.context)
        restored = assess(self.bundle, context=self.context)
        restored["evidence"]["target"]["routes"].clear()
        self.assertEqual(self.context["target"]["routes"], ["desk"])
        self.assertTrue(restored["prepare"])
        self.assertEqual(restored["actions"], {A: SHARE, B: SHARE})

    def test_unselected_packet_has_shape_but_no_authority(self):
        result = assess({"request": "unparsed", "observation": "{}", "report": None}, context=None)
        self.assertEqual(result, assess({}, context=None))
        self.assertNotIn("evidence", result)
        for context in (None, self.context):
            for packet, cause in ((12345, "SCHEMA_INVALID"), ({"actions": {}}, "SCHEMA_INVALID"),
                                  ({"observation": []}, "EXPECTED_ORIGINAL"),
                                  ({"report": chr(0xd800)}, "INVALID_UNICODE")):
                with self.subTest(packet=packet), self.assertRaisesRegex(b.Invalid, cause):
                    assess(packet, context=context)
        bad = deepcopy(self.context)
        bad["assignment"]["actor"] = chr(0xd800)
        with self.assertRaisesRegex(b.Invalid, "INVALID_UNICODE"):
            assess({}, context=bad)

    def test_replay_rejects_bad_input_and_unreadable_files(self):
        with TemporaryDirectory() as tmp:
            saved = Path(tmp) / "receiver.json"
            cli = [sys.executable, "-IBS", Path(__file__).with_name("folder_sharing.py"), saved]
            for expected in (b"REPLAY_IO_ERROR", b"SCHEMA_INVALID"):
                proc = subprocess.run(cli, input=b"12345", capture_output=True)
                self.assertNotEqual(proc.returncode, 0)
                self.assertFalse(proc.stdout)
                self.assertEqual(proc.stderr.strip(), expected)
                saved.write_bytes(b"null")

    def test_separate_process_has_no_desk_or_answers(self):
        # Copy the dependency closure only. Pass receiver records separately from the packet.
        root = Path(__file__).resolve().parents[2]
        other_context, other_bundle = materials(*start("together"))
        self.assertEqual(other_bundle["report"], self.bundle["report"])
        with TemporaryDirectory() as tmp:
            dest = Path(tmp)
            for relative in ("reference/request-binding/folder_sharing.py",
                             "reference/request-binding/request_binding.py",
                             "reference/vate-verifier-core/vate_verifier_core.py"):
                (dest / relative).parent.mkdir(parents=True, exist_ok=True)
                (dest / relative).write_bytes((root / relative).read_bytes())
            policy = dest / "receiver.json"
            policy.write_bytes(b.encode(other_context))
            cmd = [sys.executable, "-IBS", "reference/request-binding/folder_sharing.py", str(policy)]
            before = {p: p.read_bytes() for p in dest.rglob("*") if p.is_file()}
            for packet in (other_bundle, self.bundle, other_bundle):
                proc = subprocess.run(cmd, input=b.encode(packet), capture_output=True, cwd=dest)
                if packet is self.bundle:
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(b"WRONG_REQUEST", proc.stderr)
                    self.assertFalse(proc.stdout)
                else:
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    result = b.decode(proc.stdout)
                    self.assertEqual(result, replay(packet, context=other_context))
                    self.assertEqual(result["historical"]["actions"], {})
                    self.assertEqual(result["historical"]["mode"], "together")
            self.assertEqual(before, {p: p.read_bytes() for p in dest.rglob("*") if p.is_file()})
            policy.write_bytes(b.encode(self.context))
            restored = subprocess.check_output(cmd, input=b.encode(self.bundle), cwd=dest)
            self.assertEqual(b.decode(restored)["historical"]["actions"], {A: SHARE, B: SHARE})

    def test_wrong_scope_and_same_instant_substitution(self):
        _, other = materials(*start(people=TEAM))
        self.assertEqual(observation(other)["observed_at"], observation(self.bundle)["observed_at"])
        with self.assertRaisesRegex(b.Invalid, "WRONG_OBSERVATION"):
            assess(other, context=self.context)
        for bad in ({"pin": self.context["target"]}, {"cutoff": END}, {"actions": {A: SHARE}},
                    {"report": REPORT.strip().decode()}, {"request": self.bundle["request"] + " "}):
            with self.assertRaises(b.Invalid):
                assess({**self.bundle, **bad}, context=self.context)
        for field, value in (("actor", "someone"), ("generation", True), ("generation", 2),
                             ("until", END)):
            wrong = deepcopy(self.context)
            wrong["assignment"][field] = value
            with self.assertRaises(b.Invalid):
                assess(self.bundle, context=wrong)
        for key in ("principal", "source"):
            wrong = deepcopy(self.context)
            wrong["target"][key] = "other"
            with self.assertRaisesRegex(b.Invalid, "WRONG_TASK_SCOPE"):
                assess(self.bundle, context=wrong)

    def test_inconsistent_or_malformed_observation_fails_even_if_old(self):
        row = observation(self.bundle)
        query = row["queries"][0]
        for change in (
            {"source": "different"}, {"principal": "different"}, {"request_ref": b.reference(b"{}")},
            {"report_ref": b.reference(b"{}")}, {"draft_ref": b.reference(b"{}")},
            {"viewers": ["outsider"]}, {"active": 1}, {"rights": {**row["rights"], "atomic": 1}},
            {"rights": {**row["rights"], "grant": [A, A]}}, {"queries": [query, query]},
            {"queries": [{**query, "rows": {C: "applied"}, "checked": [A]}]},
            {"queries": [{**query, "route": "extra"}]}, {"queries": [{**query, "kind": "other"}]},
            {"queries": [{**query, "rows": {A: "unused"}}]},
            {"queries": [{**query, "rows": {A: "applied"}}]},
        ):
            ctx, data = observe(self.context, self.bundle, {**row, **change})
            with self.subTest(change=change), self.assertRaises(b.Invalid):
                assess(data, context={**ctx, "cutoff": END})

    def test_time_order_freshness_and_assignment_end(self):
        for received, cutoff, ages, status in (
            (START, START, {}, "assessed"), (ONE, TWO_SECONDS, {}, "stale"),
            (ONE, TWO_SECONDS, {"max_age_seconds": 2}, "assessed"),
            (ONE, TWO_SECONDS, {"max_age_seconds": 1}, "stale"),
            (ONE, START, {"max_age_seconds": 2}, "not_received"),
        ):
            ctx = {**self.context, **ages, "received_at": received, "cutoff": cutoff}
            plan = assess(self.bundle, context=ctx)
            self.assertEqual(plan["status"], status)
            if status == "assessed":
                self.assertEqual(plan["observed_at"], START)
                self.assertEqual(plan["actions"], {A: SHARE, B: SHARE})
            else:
                self.assertFalse(plan["actions"] or plan["prepare"])
        for age in (True, -1, 0.5):
            with self.assertRaisesRegex(b.Invalid, "INVALID_AGE"):
                assess(self.bundle, context={**self.context, "max_age_seconds": age})
        for observed in ("2026-12-01T08:59:59Z", ONE):
            ctx, data = observe(self.context, self.bundle, {**observation(self.bundle),
                                                          "observed_at": observed})
            with self.assertRaisesRegex(b.Invalid, "CLOCK_CONFLICT"):
                assess(data, context=ctx)
        desk, _ = start()
        worker = desk.assign("short", until=ONE)
        rights(desk)
        ctx, data = materials(desk, worker)
        plan = assess(data, context={**ctx, "cutoff": TWO_SECONDS, "max_age_seconds": 2})
        self.assertTrue(plan["retired"])
        self.assertFalse(plan["actions"] or plan["prepare"])
        handle = adopt(desk, worker)
        desk.update(at=TWO_SECONDS)
        with self.assertRaisesRegex(b.Invalid, "RETIRED_WORKER"):
            desk.apply(worker, handle)

    def test_impossible_handoff_is_not_a_request_for_more_records(self):
        desk, _ = start()
        desk.update(at=ONE)
        worker = desk.assign("next", until=END)
        rights(desk)
        ctx, data = materials(desk, worker)
        missing = {**data, "observation": None}
        for packet in (data, missing, {}):
            with self.assertRaisesRegex(b.Invalid, "CLOCK_CONFLICT"):
                assess(packet, context={**ctx, "cutoff": START})
        for received, cause in ((START, "CLOCK_CONFLICT"), ("bad", "INVALID_TIME"),
                                (12345, "INVALID_TIME"), (None, "INVALID_TIME")):
            with self.subTest(received=received), self.assertRaisesRegex(b.Invalid, cause):
                assess(missing, context={**ctx, "received_at": received})
        unpinned = {**ctx, "observation_ref": None, "received_at": None}
        self.assertEqual(assess(missing, context=unpinned)["status"], "missing_observation")
        with self.assertRaisesRegex(b.Invalid, "CLOCK_CONFLICT"):
            assess(missing, context={**unpinned, "received_at": START})
        delayed = assess(data, context={**ctx, "received_at": TWO_SECONDS})
        self.assertEqual(delayed["status"], "not_received")
        self.assertFalse(delayed["actions"] or delayed["prepare"])
        # A selected request can disprove the assignment even without an observation.
        unpinned["assignment"]["since"] = "2026-12-01T08:59:59Z"
        with self.assertRaisesRegex(b.Invalid, "CLOCK_CONFLICT"):
            assess(missing, context=unpinned)

    def test_assignment_window_must_cover_observation(self):
        for since, observed, until in ((ONE, START, END), (START, TWO_SECONDS, ONE)):
            ctx = deepcopy(self.context)
            ctx["assignment"].update(since=since, until=until)
            ctx.update(received_at=TWO_SECONDS, cutoff=TWO_SECONDS, max_age_seconds=2)
            row = {**observation(self.bundle), "observed_at": observed, "assignment": ctx["assignment"]}
            ctx, data = observe(ctx, self.bundle, row)
            with self.assertRaisesRegex(b.Invalid, "CLOCK_CONFLICT"):
                assess(data, context=ctx)

    def test_selected_report_shape_and_version_are_distinct(self):
        for raw, cause in ((b'[{"n":19}]', "EXPECTED_REPORT_OBJECT"),
                           (b'{"n":19.5}', "UNSUPPORTED_JSON_NUMBER"),
                           (b'{"n":9007199254740992}', "UNSAFE_JSON_INTEGER"),
                           (b'{"n":1,"n":2}', "DUPLICATE_JSON_KEY")):
            request, target = originals(report=raw)
            with self.subTest(report=raw), self.assertRaisesRegex(b.Invalid, cause):
                Distribution(request, raw, target=target)
            row = {**observation(self.bundle), "request_ref": target["request_ref"],
                   "report_ref": target["report_ref"]}
            bundle = {**self.bundle, "request": request.decode(), "report": raw.decode()}
            ctx, data = observe({**self.context, "target": target}, bundle, row)
            with self.assertRaisesRegex(b.Invalid, cause):
                assess(data, context=ctx)
        with self.assertRaisesRegex(b.Invalid, "WRONG_REPORT"):
            assess({**self.bundle, "report": "{}"}, context=self.context)
        request, target = originals(report=b"{}")
        desk = Distribution(request, b"{}", target=target)
        worker = desk.assign("first", until=UNTIL)
        rights(desk)
        run(desk, worker)
        self.assertEqual(review(desk, worker)["confirmed"], [A, B])

    def test_raw_draft_and_same_name_different_version(self):
        request, target = originals()
        different = REPORT.replace(b"19", b"18")
        for other in (different, b.encode(b.decode(REPORT))):
            with self.assertRaisesRegex(b.Invalid, "WRONG_REPORT"):
                Distribution(request, other, target=target)
        desk, worker = start()
        handle = adopt(desk, worker)
        desk._draft = different  # Simulate a corrupted stored draft.
        with self.assertRaisesRegex(b.Invalid, "WRONG_DRAFT"):
            review(desk, worker)
        with self.assertRaisesRegex(b.Invalid, "WRONG_DRAFT"):
            desk.apply(worker, handle)
        self.assertEqual(effects(desk), [])


# A second, test-only source. The receiver maps its own immutable revision to the
# selected originals. A search line identifies the scope even when it has no hits.
def ledger_packet(book, *, revision):
    request, target = originals()
    target["routes"] = ["app", "web"]
    b.need(revision == ("job-41", 7) and book["revision"] == revision, "WRONG_LEDGER_REVISION")
    assignment = {"actor": "second", "generation": 2, "since": START, "until": UNTIL}
    row = {"request_ref": target["request_ref"], "report_ref": target["report_ref"],
           "source": book["source"], "principal": "manager", "assignment": assignment,
           "observed_at": ONE, "active": True, "viewers": [A], "draft_ref": target["report_ref"],
           "rights": {"grant": list(TWO), "notify": list(TEAM), "prepare": True,
                      "exclusive": book["exclusive"], "atomic": False},
           "queries": [], "batch": None}
    for rev, when, route, kind, people in book["searches"]:
        if (rev, when) != (revision, ONE):
            continue
        b.need(type(people) in (list, tuple), "EXPECTED_LEDGER_RECIPIENTS")
        hits = {}
        for job, at, channel, operation, who, value in book["rows"]:
            if who in people and (job, at, channel, operation) == (rev, when, route, kind):
                b.need(who not in hits, "DUPLICATE_LEDGER_ROW")
                hits[who] = value
        row["queries"].append({"route": route, "kind": kind, "checked": list(people), "rows": hits})
    context = {"target": target, "assignment": assignment, "received_at": ONE, "cutoff": ONE}
    return observe(context, {"request": request.decode(), "report": REPORT.decode()}, row)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.rev = ("job-41", 7)
        self.book = {"revision": self.rev, "source": "workspace", "exclusive": True,
                     "searches": [(self.rev, ONE, r, k, TEAM) for r in ("app", "web")
                                  for k in ("grant", "notice")],
                     "rows": [(self.rev, ONE, "app", "grant", A, "applied")]}

    def assess_book(self):
        ctx, data = ledger_packet(self.book, revision=self.rev)
        return assess(data, context=ctx)

    def test_empty_results_need_every_route_for_that_person_and_step(self):
        for checked, expected in (((B, C), {B: SHARE}), ((), {}), (TEAM, {A: NOTIFY, B: SHARE})):
            self.book["searches"][-1] = (self.rev, ONE, "web", "notice", checked)
            result = self.assess_book()
            self.assertEqual(result["actions"], expected)
            self.assertEqual(result["missing_routes"][A]["notice"], [] if A in checked else ["web"])
            desk, first = start(people=[A])
            run(desk, first, interrupt_after_grant=True)
            second = desk.assign("second", until=UNTIL)
            rights(desk)
            desk.update(at=ONE, hidden={(p, "notice") for p in TEAM if p not in checked})
            direct = review(desk, second)
            for key in ("actions", "history", "confirmed", "prepare"):
                self.assertEqual(result[key], direct[key])
        self.book["rows"].append((self.rev, ONE, "web", "notice", A, "sent"))
        result = self.assess_book()
        self.assertEqual(result["actions"], {B: SHARE})
        self.assertEqual(result["confirmed"], [A])
        self.book["exclusive"] = False
        self.assertEqual(self.assess_book()["actions"], {})
        self.assertEqual(self.assess_book()["confirmed"], [A])

    def test_visible_grant_survives_an_unread_route(self):
        self.book["searches"][2] = (self.rev, ONE, "web", "grant", (B, C))
        ctx, data = ledger_packet(self.book, revision=self.rev)
        row = observation(data)
        for mode, staged in (("partial", False), ("together", False),
                             ("prepare", False), ("prepare", True)):
            request, target = originals(mode)
            target["routes"] = ["app", "web"]
            altered = {**row, "request_ref": target["request_ref"],
                       "draft_ref": row["draft_ref"] if staged else None}
            control, packet = observe({**ctx, "target": target},
                                      {**data, "request": request.decode()}, altered)
            with self.subTest(mode=mode, staged=staged), self.assertRaisesRegex(b.Invalid, "UNEXPECTED_RELEASE"):
                assess(packet, context=control)
        plan = self.assess_book()
        self.assertEqual(plan["history"][A]["grant"], "applied")
        self.assertEqual(plan["actions"], {B: SHARE})
        self.assertEqual(plan["needs"], [{"person": A, "record": "grant", "routes": ["web"],
                                          "for": "continue"}])
        self.book["rows"].append((self.rev, ONE, "app", "notice", A, "sent"))
        self.assertEqual(self.assess_book()["confirmed"], [])
        self.assertEqual(self.assess_book()["needs"][0]["for"], "confirm")
        self.book["searches"][2] = (self.rev, ONE, "web", "grant", TEAM)
        self.assertEqual(self.assess_book()["confirmed"], [A])
        self.book["rows"].append((self.rev, ONE, "web", "grant", A, "withdrawn"))
        with self.assertRaisesRegex(b.Invalid, "INVALID_EFFECT"):
            self.assess_book()

    def test_split_searches_cover_only_the_named_recipients(self):
        self.book["rows"].append((self.rev, ONE, "web", "notice", A, "sent"))
        together = self.assess_book()
        self.assertEqual(together["confirmed"], [A])
        self.assertEqual(together["actions"], {B: SHARE})
        for index, kind in ((0, "grant"), (3, "notice")):
            searches = self.book["searches"].copy()
            whole = searches[index]
            self.book["searches"][index] = (*whole[:-1], (B, C))
            partial = self.assess_book()
            self.assertEqual(partial["confirmed"], [])
            self.assertEqual(partial["actions"], {B: SHARE})
            self.assertEqual(partial["history"][A][kind], "unknown")
            self.assertEqual(partial["missing_routes"][A][kind], [whole[2]])
            self.book["searches"].append((*whole[:-1], (A,)))
            split = self.assess_book()
            for key in ("confirmed", "actions", "needs", "missing_routes", "history"):
                self.assertEqual(split[key], together[key])
            self.book["searches"] = searches

    def test_duplicate_and_conflicting_effects_do_not_combine(self):
        for value in ("applied", "withdrawn"):
            self.book["rows"] = self.book["rows"][:1] + [(self.rev, ONE, "web", "grant", A, value)]
            with self.assertRaisesRegex(b.Invalid, "INVALID_EFFECT"):
                self.assess_book()

    def test_other_version_or_time_never_fills_a_gap(self):
        for rev, when in ((("job-41", 6), ONE), (("job-42", 7), ONE), (self.rev, START)):
            self.book["rows"] = self.book["rows"][:1] + [(rev, when, "web", "notice", A, "sent")]
            self.book["searches"][-1] = (rev, when, "web", "notice", TEAM)
            self.assertEqual(self.assess_book()["actions"], {})
            self.assertEqual(self.assess_book()["confirmed"], [])
            self.book["searches"][-1] = (self.rev, ONE, "web", "notice", TEAM)
            self.assertEqual(self.assess_book()["actions"], {A: NOTIFY, B: SHARE})
        self.book["source"] = "other"
        with self.assertRaisesRegex(b.Invalid, "WRONG_OBSERVATION_SCOPE"):
            self.assess_book()
        self.book["revision"] = ("job-41", 8)
        with self.assertRaisesRegex(b.Invalid, "WRONG_LEDGER_REVISION"):
            self.assess_book()


class ExecutionTests(unittest.TestCase):
    def test_names_are_explicit_collections_and_invalid_changes_are_atomic(self):
        raw, target = originals()
        people = ["Li", "L", "i"]
        request = b.encode({**b.decode(raw), "recipients": people})
        target["request_ref"] = b.reference(request)
        for field in ("grant", "notify", "inherited", "suspended"):
            for bad in ("Li", {"Li": False}, b"Li"):
                with self.subTest(field=field, bad=bad):
                    desk = Distribution(request, REPORT, target=target)
                    worker = desk.assign("first", until=UNTIL)
                    desk.set_rights(read=True, prepare=True, grant=["Li"], notify=("Li",), exclusive=True)
                    if field == "suspended":
                        run(desk, worker)
                    before = review(desk, worker)
                    with self.assertRaisesRegex(b.Invalid, "EXPECTED_TEAM"):
                        if field in ("grant", "notify"):
                            desk.set_rights(**{field: bad})
                        else:
                            desk.update(at=ONE, revoke=True, **{field: bad})
                    self.assertEqual(review(desk, worker), before)
                    run(desk, worker)
                    self.assertEqual(effects(desk), [("first", ["Li"], ["Li"])])

    def test_invalid_controller_input_leaves_the_assignment_and_grant_intact(self):
        desk, worker = start(people=[A])
        run(desk, worker)
        before = review(desk, worker)
        with self.assertRaisesRegex(b.Invalid, "SCHEMA_INVALID"):
            desk.update(at=ONE, revoke=True, withdraw=[A])
        with self.assertRaisesRegex(b.Invalid, "INVALID_UNICODE"):
            desk.assign(chr(0xd800), until=UNTIL)
        self.assertEqual(review(desk, worker), before)
        desk.update(withdraw=A)
        self.assertEqual(review(desk, worker)["reasons"][A], "withdrawn")

    def test_last_instant_of_assignment_and_request_is_usable(self):
        desk, _ = start("together")
        worker = desk.assign("next", until=END)
        rights(desk, TEAM)
        desk.update(at=END)
        with self.assertRaisesRegex(b.Invalid, "CLOCK_ROLLBACK"):
            desk.update(at=ONE, revoke=True)
        record, plan = desk.review(worker)
        self.assertEqual(plan["observed_at"], END)
        self.assertFalse(plan["retired"] or plan["expired"] or plan["revoked"])
        self.assertEqual(plan["actions"], dict.fromkeys(TEAM, SHARE))
        desk.apply(worker, desk.adopt(worker, record))
        self.assertEqual(effects(desk), [("next", list(TEAM), list(TEAM))])
        self.assertTrue(review(desk, worker)["complete"])

    def test_rights_and_batch_checks_on_both_sides(self):
        for mode, limits, allowed in (
            ("partial", {"notify": [B]}, [B]),
            ("partial", {"grant": [A]}, [A]),
            ("partial", {"exclusive": False}, []),
            ("together", {"atomic": False}, []),
            ("together", {"notify": TWO}, []),
        ):
            with self.subTest(mode=mode, limits=limits):
                desk, worker = start(mode, TEAM)
                rights(desk, TEAM, **limits)
                plan = review(desk, worker)
                self.assertEqual(plan["actions"], dict.fromkeys(allowed, SHARE))
                if "atomic" in limits:
                    self.assertEqual(plan["batch_hold"], "need_atomic_release")
                excessive = {"prepare": True, "actions": dict.fromkeys(TEAM, SHARE)}
                with patch("folder_distribution.assess", return_value=excessive):
                    run(desk, worker)
                self.assertEqual(effects(desk), [("first", [p], [p]) for p in allowed])

    def test_report_limit_reserves_space_for_post_release_records(self):
        # Four UTF-8 bytes become twelve bytes in the enclosing ASCII JSON.
        report = ('{"r":"' + '📄' * 131070 + '"}').encode()
        self.assertEqual(len(report), 512 * 1024)
        request, target = originals("together", report)
        request = request.ljust(4096, b" ")
        target["request_ref"] = b.reference(request)
        desk = Distribution(request, report, target=target)
        worker = desk.assign("w" * 128, until=UNTIL)
        rights(desk, TEAM)
        run(desk, worker)
        self.assertEqual(review(desk, worker)["confirmed"], list(TEAM))
        self.assertEqual(desk.audit()["draft"], report)
        self.assertEqual(effects(desk), [("w" * 128, list(TEAM), list(TEAM))])
        for large in (report + b" ", ('{"r":"' + "あ" * 349200 + '"}').encode()):
            raw, selected = originals(report=large)
            with self.assertRaisesRegex(b.Invalid, "DESK_INPUT_LIMIT"):
                Distribution(raw, large, target=selected)
        with self.assertRaisesRegex(b.Invalid, "DESK_INPUT_LIMIT"):
            Distribution(request + b" ", report, target={**target, "request_ref": b.reference(request + b" ")})
        raw, selected = originals()
        larger_team = b.encode({**b.decode(raw), "recipients": [str(i) for i in range(129)]})
        with self.assertRaisesRegex(b.Invalid, "DESK_INPUT_LIMIT"):
            Distribution(larger_team, REPORT, target={**selected, "request_ref": b.reference(larger_team)})
        with self.assertRaisesRegex(b.Invalid, "DESK_INPUT_LIMIT"):
            desk.assign("w" * 129, until=UNTIL)
        self.assertTrue(review(desk, worker)["complete"])

    def test_adoption_uses_saved_result_and_no_new_recipients(self):
        desk, worker = start(people=[A])
        record, display = desk.review(worker)
        display["actions"][B] = SHARE
        display["evidence"]["target"]["report_ref"] = b.reference(b"{}")
        handle = desk.adopt(worker, record)
        display["actions"][C] = SHARE
        display["prepare"] = False
        rights(desk, TEAM)
        with self.assertRaisesRegex(b.Invalid, "UNKNOWN_PROPOSAL"):
            desk.apply(worker, display)
        with self.assertRaisesRegex(b.Invalid, "UNKNOWN_RECORD"):
            desk.adopt(worker, display)
        desk.apply(worker, handle)
        self.assertEqual(effects(desk), [("first", [A], [A])])
        run(desk, worker)
        self.assertEqual(effects(desk), [("first", [p], [p]) for p in TEAM])
        with self.assertRaisesRegex(b.Invalid, "UNKNOWN_PROPOSAL"):
            desk.apply(worker, handle)

    def test_change_before_adoption_does_not_widen_the_review(self):
        desk, worker = start(people=[A])
        record, _ = desk.review(worker)
        rights(desk, TEAM)
        desk.apply(worker, desk.adopt(worker, record))
        self.assertEqual(effects(desk), [("first", [A], [A])])
        run(desk, worker)
        self.assertEqual(effects(desk), [("first", [p], [p]) for p in TEAM])

    def test_four_recipients_can_finish_with_a_handoff(self):
        request, target = originals()
        people = [*TEAM, "Dee"]
        raw = b.encode({**b.decode(request), "recipients": people})
        desk = Distribution(raw, REPORT, target={**target, "request_ref": b.reference(raw)})
        first = desk.assign("first", until=UNTIL)
        rights(desk)
        run(desk, first)
        second = desk.assign("second", until=UNTIL)
        rights(desk, people, notify=people, prepare=False)
        run(desk, second)
        self.assertEqual(review(desk, second)["confirmed"], people)
        self.assertEqual(effects(desk), [("first", [A], [A]), ("first", [B], [B]),
                                         ("second", [C], [C]), ("second", ["Dee"], ["Dee"])])

    def test_no_silent_change_in_either_direction(self):
        for before, after, new_grants in (([A], [], [A]), ([], [A], [])):
            desk, worker = start(people=[A])
            desk.update(inherited=before)
            handle = adopt(desk, worker)
            desk.update(inherited=after)
            desk.apply(worker, handle)
            self.assertEqual(effects(desk), [])
            run(desk, worker)
            self.assertEqual(effects(desk), [("first", new_grants, [A])])

    def test_new_preparation_right_requires_new_decision(self):
        desk, worker = start(prepare=False)
        record, display = desk.review(worker)
        display.update(prepare=True, actions={A: SHARE})
        handle = desk.adopt(worker, record)
        rights(desk)
        desk.apply(worker, handle)
        self.assertIsNone(desk.audit()["draft"])
        self.assertEqual(effects(desk), [])
        run(desk, worker)
        self.assertEqual(effects(desk), [("first", [p], [p]) for p in TWO])

    def test_permission_change_and_retired_worker_before_arrival(self):
        for mode, change in (("partial", "shrink"), ("together", "shrink"), ("partial", "transfer")):
            desk, worker = start(mode, TEAM)
            handle = adopt(desk, worker)
            waiting, resume = Event(), Event()

            def delayed():
                waiting.set()
                self.assertTrue(resume.wait(10))
                desk.apply(worker, handle)

            with ThreadPoolExecutor(1) as pool:
                call = pool.submit(delayed)
                self.assertTrue(waiting.wait(10))
                if change == "transfer":
                    second = desk.assign("second", until=UNTIL)
                    rights(desk, TEAM)
                    run(desk, second)
                    resume.set()
                    with self.assertRaisesRegex(b.Invalid, "RETIRED_WORKER"):
                        call.result()
                    self.assertEqual(effects(desk), [("second", [p], [p]) for p in TEAM])
                else:
                    rights(desk, TEAM, notify=TWO)
                    resume.set()
                    call.result()
                    expected = [("first", [p], [p]) for p in TWO] if mode == "partial" else []
                    self.assertEqual(effects(desk), expected)

    def test_live_recheck_of_history_window_and_guarantees(self):
        for change in ("revoke", "expire", "hidden", "exclusive", "atomic", "deadline"):
            desk, worker = start("together" if change == "atomic" else "partial", TEAM)
            desk.update(at=END)
            handle = adopt(desk, worker)
            if change == "revoke":
                desk.update(revoke=True)
            elif change == "expire":
                desk.update(at=LATER)
            elif change == "hidden":
                desk.update(hidden={(A, "notice")})
            elif change in ("exclusive", "atomic"):
                rights(desk, TEAM, **{change: False})
            desk.apply(worker, handle)
            people = TEAM if change == "deadline" else (B, C) if change == "hidden" else ()
            self.assertEqual(effects(desk), [("first", [p], [p]) for p in people])
            if change in ("expire", "revoke"):
                self.assertIsNone(desk.audit()["draft"])
            if change == "exclusive":
                self.assertEqual(desk.audit()["draft"], REPORT)
                rights(desk, TEAM, prepare=False)
                run(desk, worker)
                self.assertEqual(effects(desk), [("first", [p], [p]) for p in TEAM])

    def test_desk_protects_against_overbroad_reader(self):
        excessive = {"prepare": True, "actions": {A: SHARE, B: SHARE, C: SHARE, "other": SHARE}}
        with patch("folder_distribution.assess", return_value=excessive):
            desk, worker = start(people=[A], prepare=False)
            run(desk, worker)
            self.assertIsNone(desk.audit()["draft"])
            self.assertEqual(effects(desk), [])
            rights(desk, [A])
            run(desk, worker)
            run(desk, worker)
            desk.update(withdraw=A, inherited=[A])
            rights(desk, TEAM, notify=[A, B])
            run(desk, worker)
            self.assertEqual(effects(desk), [("first", [A], [A]), ("first", [B], [B])])
            for mode in ("together", "prepare"):
                desk, worker = start(mode)
                run(desk, worker)
                self.assertEqual(effects(desk), [])
            desk, worker = start(people=[A])
            run(desk, worker, interrupt_after_grant=True)
            rights(desk, [A], notify=[A])
            desk.update(withdraw=A, inherited=[A])
            excessive["actions"] = {A: NOTIFY, B: NOTIFY}
            run(desk, worker)
            self.assertEqual(effects(desk), [("first", [A], [])])

    def test_competing_uses_at_the_commit_boundary(self):
        for same_handle in (False, True):
            desk, worker = start(people=[A])
            record, display = desk.review(worker)
            handle = desk.adopt(worker, record)
            competing = handle if same_handle else desk.adopt(worker, record)
            rights(desk, TEAM)
            entered, attempted = Event(), Event()
            commit = desk._release

            class ObservedLock:
                def __init__(self):
                    self.lock = Lock()

                def __enter__(self):
                    if entered.is_set():
                        attempted.set()
                    self.lock.acquire()

                def __exit__(self, *args):
                    self.lock.release()

            def at_commit(allowed, interrupt, context):
                if not entered.is_set():
                    entered.set()
                    self.assertTrue(attempted.wait(10))
                commit(allowed, interrupt, context)

            def rival():
                try:
                    desk.apply(worker, competing)
                finally:
                    # Also unblock the first call in a control with no locking.
                    attempted.set()

            with patch.object(desk, "_lock", ObservedLock()), patch.object(desk, "_release", at_commit):
                with ThreadPoolExecutor(2) as pool:
                    first = pool.submit(desk.apply, worker, handle)
                    self.assertTrue(entered.wait(10))
                    display["actions"][B] = SHARE
                    second = pool.submit(rival)
                    first.result()
                    if same_handle:
                        with self.assertRaisesRegex(b.Invalid, "UNKNOWN_PROPOSAL"):
                            second.result()
                    else:
                        second.result()
            self.assertEqual(effects(desk), [("first", [A], [A])])


if __name__ == "__main__":
    unittest.main()

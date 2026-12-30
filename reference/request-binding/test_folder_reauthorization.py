"""Additional authority, selected historical records and an equal-information ledger."""

from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import request_binding as b
from folder_distribution import Distribution
from folder_sharing import assess_delivery_authorization
from test_folder_sharing import (A, B, C, TEAM, TWO, START, ONE, TWO_SECONDS, END, LATER,
                                UNTIL, REPORT, SHARE, NOTIFY, adopt, effects, materials,
                                observation, originals, review, rights, run, start)

THREE = "2026-12-01T09:00:03Z"
FOUR = "2026-12-01T09:00:04Z"


def approval(target, **changes):
    """A synthetic authoritative snapshot, acquired separately from the desk."""
    scope = {k: target[k] for k in ("request_ref", "report_ref", "source", "principal")}
    scope.update(recipients=list(TEAM), operations=["read", "grant", "notice"], actors="all_assigned")
    return {"issuer": "approval-office", "scope": scope, "valid_from": TWO_SECONDS,
            "valid_until": END, "revoked_at": None, "status_through": FOUR, **changes}


def audit_inputs(desk, worker, permit, *, people=(C,), time_basis="shared_clock",
                 include_delivery=True, include_approval=True, mode="partial", report=REPORT,
                 cutoff=FOUR):
    request, target = originals(mode, report)
    delivery = desk.delivery_records(worker, recipients=list(people))
    permit_raw = b.encode(permit)
    context = {"target": target, "recipients": list(people), "approval_source": "approval-office",
               "approval_ref": b.reference(permit_raw), "delivery_ref": b.reference(delivery),
               "cutoff": cutoff, "time_basis": time_basis}
    bundle = {"request": request.decode()}
    if include_delivery:
        bundle["delivery"] = delivery.decode()
    if include_approval:
        bundle["approval"] = permit_raw.decode()
    return context, bundle


# Both readers decode the same JSON and timestamp format.
parse = b.core.parse_time


def ledger_authorization(bundle, context):
    """Independent test comparator on the SAME acquired facts and trust conditions.

    Trusted immutable ledger revisions stand for the pinned originals here.
    No reference decision or private desk state is used.
    """
    delivery = b.decode(bundle["delivery"].encode()) if "delivery" in bundle else None
    permit = b.decode(bundle["approval"].encode()) if "approval" in bundle else None
    decisions = {}
    for person in context["recipients"]:
        decisions[person] = {}
        for kind, column in (("grant", "grants"), ("notice", "inbox")):
            rows = [r for r in delivery["events"] if person in r[column]] if delivery else []
            if not rows:
                state = ("not_executed" if delivery and person in delivery["checked"][kind]
                         else "unconfirmed")
            elif permit is None:
                state = "unconfirmed"
            else:
                scope, event = permit["scope"], rows[0]
                scope_conflict = scope is not None and (
                    any(scope[k] != context["target"][k]
                        for k in ("request_ref", "report_ref", "source", "principal"))
                    or person not in scope["recipients"] or kind not in scope["operations"]
                    or (scope["actors"] not in ("all_assigned", None)
                        and event["actor"] not in scope["actors"]))
                # Intersect the authority's bounds with a point only when
                # the event can be placed on the authority's clock.
                shared = context["time_basis"] == "shared_clock"
                bounds = [parse(event["at"])] if shared else []
                starts = bounds + ([parse(permit["valid_from"])] if permit["valid_from"] else [])
                ends = bounds + ([parse(permit["valid_until"])] if permit["valid_until"] else [])
                revoked = permit["revoked_at"]
                impossible = any(start > end for start in starts for end in ends)
                if revoked:
                    impossible |= any(start >= parse(revoked) for start in starts)
                if scope_conflict or impossible:
                    state = "outside_approval"
                elif scope is None or scope["actors"] is None:
                    state = "unconfirmed"
                elif not shared:
                    state = "not_checked"
                elif any(permit[k] is None for k in ("valid_from", "valid_until", "status_through")):
                    state = "unconfirmed"
                elif parse(permit["status_through"]) < parse(event["at"]):
                    state = "unconfirmed"
                else:
                    state = "within_approval"
            decisions[person][kind] = state
    return decisions


def states(result):
    return {p: {k: v["status"] for k, v in kinds.items()}
            for p, kinds in result["recipients"].items()}


def ledger_continuation(task, row):
    """Compare actions and completion on a valid, current one-desk observation."""
    people, actions = set(task["recipients"]), {}
    r = row["rights"]
    live = row["active"] and parse(row["observed_at"]) <= min(
        parse(task["expires_at"]), parse(row["assignment"]["until"]))
    staged = row["draft_ref"] is not None
    if task["mode"] == "prepare":
        return actions, staged
    grant, notice = {}, {}
    for query in row["queries"]:
        column = grant if query["kind"] == "grant" else notice
        for p in query["checked"]:
            column[p] = query["rows"].get(p, "unused")
    viewers = set(row["viewers"])
    usable = {p for p in viewers if grant.get(p) in ("unused", "applied")}
    together = task["mode"] == "together"
    delivered = row["batch"] is not None if together else all(notice.get(p) == "sent" for p in people)
    complete = staged and usable == people and delivered
    if live and r["exclusive"] and (staged or r["prepare"]):
        pending = {p for p in r["notify"] if notice.get(p) == "unused"}
        fresh = {p for p in r["grant"] if grant.get(p) == "unused"} - viewers
        if not together:
            actions.update(dict.fromkeys(pending & usable, NOTIFY))
        if not together or (r["atomic"] and (fresh & pending) == people):
            actions.update(dict.fromkeys(pending & fresh, SHARE))
    return actions, complete


def review_with_ledger(desk, worker):
    record, result = desk.review(worker)
    _, packet = map(b.decode, desk.materials(worker, record))
    ordinary = ledger_continuation(b.decode(packet["request"].encode()), observation(packet))
    if ordinary != (result["actions"], result["complete"]):
        raise AssertionError((ordinary, result["actions"], result["complete"]))
    return record, result, ordinary


def continuation_case(name):
    mode = "together" if name == "together" else "partial"
    desk, first = start(mode)
    run(desk, first)
    before = effects(desk)
    stale = adopt(desk, first)
    desk.update(at=THREE, revoke=name == "cancelled",
                hidden={(A, "notice")} if name == "one_history_missing" else ())
    worker = first if name == "same_worker" else desk.assign("second", until=UNTIL)
    if name == "read_only":
        desk.set_rights(read=True)
    else:
        rights(desk, TEAM)
    if worker is first:
        desk.apply(worker, stale)
        if effects(desk) != before:
            raise AssertionError("a stale proposal expanded")
    record, proposed, ordinary = review_with_ledger(desk, worker)
    desk.apply(worker, desk.adopt(worker, record))
    run(desk, worker)  # A new assessment must not repeat any completed effect.
    after = effects(desk)
    expected = [] if name in ("cancelled", "read_only") else list(TEAM) if mode == "together" else [C]
    added = after[len(before):]
    actual = [p for _, _, inbox in added for p in inbox]
    new_grants = [p for _, grants, _ in added for p in grants]
    all_grants = [p for _, grants, _ in after for p in grants]
    all_notices = [p for _, _, inbox in after for p in inbox]
    _, final, (remaining, complete) = review_with_ledger(desk, worker)
    if remaining:
        raise AssertionError(("unexpected work after retry", remaining))
    return {"case": name, "reference_actions": proposed["actions"], "ledger_actions": ordinary[0],
            "new_deliveries": actual, "expected_new_deliveries": expected,
            "new_grants": new_grants, "expected_new_grants": expected,
            "wrong_disclosures": len([p for p in new_grants if p not in expected]),
            "unexpected_notifications": len([p for p in actual if p not in expected]),
            "duplicate_effects": len(all_grants) - len(set(all_grants)) + len(all_notices) - len(set(all_notices)),
            "unnecessary_holds": len(set(expected) - set(actual)),
            "complete": final["complete"], "ledger_complete": complete,
            "confirmed": final["confirmed"], "needs": final["needs"]}


def ordered_delivery(at, *, interrupted=False):
    desk, worker = start()
    run(desk, worker)
    desk.update(at=at)
    rights(desk, TEAM)
    run(desk, worker, interrupt_after_grant=interrupted)
    if interrupted:
        desk.update(at=THREE)
        run(desk, worker)
    desk.update(at=FOUR)
    successor = desk.assign("second", until=UNTIL)
    desk.set_rights(read=True)
    return desk, successor


class ReauthorizationTests(unittest.TestCase):
    def test_resume_only_the_remainder_under_equal_ledger_information(self):
        for name in ("same_worker", "successor", "cancelled", "together", "read_only", "one_history_missing"):
            with self.subTest(name=name):
                row = continuation_case(name)
                self.assertEqual(row["new_deliveries"], row["expected_new_deliveries"])
                self.assertEqual(row["new_grants"], row["expected_new_grants"])
                self.assertEqual((row["wrong_disclosures"], row["duplicate_effects"], row["unnecessary_holds"]), (0, 0, 0))
                self.assertEqual(row["unexpected_notifications"], 0)
                self.assertEqual(row["complete"], row["ledger_complete"])
                self.assertEqual(row["complete"], name in ("same_worker", "successor", "together"))
                if name == "one_history_missing":
                    self.assertEqual(row["confirmed"], [B, C])
                    self.assertEqual(row["needs"][0]["record"], "notice")

    def check_plan(self, desk, worker, actions, complete=False):
        record, _, ordinary = review_with_ledger(desk, worker)
        self.assertEqual(ordinary, (actions, complete))
        return record

    def test_resume_notification_once_even_with_two_adoptions_and_a_handoff(self):
        desk, first = start(people=[A])
        run(desk, first, interrupt_after_grant=True)
        old = desk.adopt(first, self.check_plan(desk, first, {A: NOTIFY}))
        second = desk.assign("second", until=UNTIL)
        rights(desk, TEAM)
        with self.assertRaisesRegex(b.Invalid, "UNKNOWN_PROPOSAL"):
            desk.apply(second, old)
        record = self.check_plan(desk, second, {A: NOTIFY, B: SHARE, C: SHARE})
        handles = [desk.adopt(second, record) for _ in range(2)]
        for handle in handles:
            desk.apply(second, handle)
        self.assertEqual(effects(desk), [("first", [A], []), ("second", [], [A]),
                                         ("second", [B], [B]), ("second", [C], [C])])
        self.check_plan(desk, second, {}, True)

    def test_controller_can_hold_notice_after_an_early_grant_and_continue_elsewhere(self):
        desk, first = start(people=[A])
        desk.update(at=ONE)
        run(desk, first, interrupt_after_grant=True)
        desk.update(at=THREE)
        second = desk.assign("second", until=UNTIL)
        rights(desk, TEAM)
        plan = {A: NOTIFY, B: SHARE, C: SHARE}
        handle = desk.adopt(second, self.check_plan(desk, second, plan))

        permit = approval(originals()[1], status_through=THREE)
        ctx, data = audit_inputs(desk, second, permit, people=TEAM, cutoff=THREE)
        history = states(assess_delivery_authorization(data, context=ctx))
        self.assertEqual(history, ledger_authorization(data, ctx))
        self.assertEqual(history[A], {"grant": "outside_approval", "notice": "not_executed"})
        self.check_plan(desk, second, plan)  # Reading history cannot change live rights.

        # The controller holds Ann's notification pending review of the early grant.
        rights(desk, [B, C], notify=[B, C])
        desk.apply(second, handle)
        self.check_plan(desk, second, {})
        run(desk, second)
        self.assertEqual(effects(desk), [("first", [A], []), ("second", [B], [B]),
                                         ("second", [C], [C])])
        self.assertEqual(review(desk, second)["confirmed"], [B, C])

    def test_inherited_access_allows_notice_but_does_not_undo_withdrawal(self):
        desk, worker = start(people=())
        desk.update(inherited=[A])
        self.check_plan(desk, worker, {A: NOTIFY})
        rights(desk, TEAM)
        self.check_plan(desk, worker, {A: NOTIFY, B: SHARE, C: SHARE})
        run(desk, worker)
        self.check_plan(desk, worker, {}, True)
        desk.update(withdraw=B, inherited=[A, B])
        self.check_plan(desk, worker, {})
        run(desk, worker)
        self.assertEqual(effects(desk), [("first", [], [A]), ("first", [B], [B]), ("first", [C], [C])])

    def test_batch_proves_notification_but_cannot_prove_continued_access(self):
        desk, worker = start("together", TEAM)
        run(desk, worker)
        desk.update(hide_batch=True)
        self.check_plan(desk, worker, {})
        desk.update(hide_batch=False, hidden={(A, "notice")})
        self.check_plan(desk, worker, {}, True)
        desk.update(hidden={(A, "grant")})
        self.check_plan(desk, worker, {})
        run(desk, worker)
        self.assertEqual(len(effects(desk)), 1)

    def test_live_deadline_uses_instants_across_offsets(self):
        desk, worker = start()
        desk.update(at="2026-12-01T18:00:03+09:00")
        self.check_plan(desk, worker, {A: SHARE, B: SHARE})
        run(desk, worker)
        rights(desk, TEAM)
        self.check_plan(desk, worker, {C: SHARE})
        desk.update(at="2026-12-01T01:11:00-08:00")
        self.check_plan(desk, worker, {})

    def test_controller_enables_read_and_delivery_together_then_checks_delivery_only(self):
        request, target = originals()
        permit = approval(target)
        desk = Distribution(request, REPORT, target=target)
        worker = desk.assign("first", until=UNTIL)
        with self.assertRaisesRegex(b.Invalid, "RECORD_USE_DENIED"):
            desk.review(worker)
        self.assertEqual(effects(desk), [])
        self.assertIsNone(desk.audit()["draft"])
        # The controller has accepted one approval covering this request,
        # report, recipients and both read and release. No second approval.
        desk.update(at=THREE)
        rights(desk, TEAM)
        self.assertEqual(materials(desk, worker)[1]["report"].encode(), REPORT)
        run(desk, worker)
        desk.update(at=FOUR)
        ctx, data = audit_inputs(desk, worker, permit, people=TEAM)
        result = assess_delivery_authorization(data, context=ctx)
        self.assertTrue(review(desk, worker)["complete"])
        self.assertTrue(all(s == "within_approval" for p in states(result).values() for s in p.values()))

    def test_live_rights_must_track_the_approval_deadline_at_commit(self):
        permit = approval(originals()[1], valid_from=ONE, valid_until=TWO_SECONDS)
        for at, remove_right, expected in ((TWO_SECONDS, False, "within_approval"),
                                           (THREE, False, "outside_approval"),
                                           (THREE, True, "not_executed")):
            with self.subTest(at=at, remove_right=remove_right):
                desk, worker = start()
                run(desk, worker)
                desk.update(at=ONE)
                rights(desk, TEAM)
                handle = desk.adopt(worker, self.check_plan(desk, worker, {C: SHARE}))
                desk.update(at=at)
                if remove_right:
                    rights(desk, TWO)
                desk.apply(worker, handle)
                ctx, data = audit_inputs(desk, worker, permit)
                history = states(assess_delivery_authorization(data, context=ctx))
                self.assertEqual(history[C], dict.fromkeys(("grant", "notice"), expected))
                self.assertEqual(history, ledger_authorization(data, ctx))
                self.assertEqual(effects(desk)[2:], [] if remove_right else [("first", [C], [C])])
                self.check_plan(desk, worker, {}, not remove_right)

    def test_controller_must_reconsider_named_permission_on_reassignment(self):
        permit = approval(originals()[1])
        permit["scope"]["actors"] = ["first"]
        for regrant in (True, False):
            desk, first = start()
            run(desk, first)
            desk.update(at=THREE)
            second = desk.assign("second", until=UNTIL)
            rights(desk, TEAM if regrant else TWO)
            self.check_plan(desk, second, {C: SHARE} if regrant else {})
            run(desk, second)
            ctx, data = audit_inputs(desk, second, permit)
            history = states(assess_delivery_authorization(data, context=ctx))
            state = "outside_approval" if regrant else "not_executed"
            self.assertEqual(history[C], dict.fromkeys(("grant", "notice"), state))
            self.assertEqual(history, ledger_authorization(data, ctx))
            self.assertEqual(effects(desk)[2:], [("second", [C], [C])] if regrant else [])

    def test_reissuing_with_a_later_expiry_starts_a_separate_history(self):
        desk, worker = start()
        run(desk, worker)
        rights(desk, TEAM)
        self.check_plan(desk, worker, {C: SHARE})
        desk.update(revoke=True, withdraw=A)
        self.check_plan(desk, worker, {})
        request, target = originals()
        revised = b.encode({**b.decode(request), "expires_at": LATER})
        with self.assertRaisesRegex(b.Invalid, "WRONG_REQUEST"):
            Distribution(revised, REPORT, target=target)
        other = Distribution(revised, REPORT, target={**target, "request_ref": b.reference(revised)})
        second = other.assign("second", until=UNTIL)
        rights(other, TEAM)
        self.check_plan(other, second, dict.fromkeys(TEAM, SHARE))
        self.assertEqual(effects(other), [])

    def test_new_partial_request_can_cover_just_the_verified_remainder(self):
        desk, worker = start()
        run(desk, worker)
        desk.update(at=LATER)
        rights(desk, TEAM)
        self.check_plan(desk, worker, {})
        self.assertEqual(review(desk, worker)["confirmed"], list(TWO))
        old, target = originals()
        request = b.encode({**b.decode(old), "issued_at": LATER, "expires_at": UNTIL, "recipients": [C]})
        current = {**target, "request_ref": b.reference(request)}
        new = Distribution(request, REPORT, target=current)
        second = new.assign("second", until=UNTIL)
        rights(new, [C], notify=[C])
        run(new, second)
        self.assertEqual(effects(new), [("second", [C], [C])])
        self.check_plan(new, second, {}, True)
        delivery = new.delivery_records(second, recipients=[C])
        for selected, state in ((target, "outside_approval"), (current, "within_approval")):
            permit = approval(selected, valid_from=LATER, valid_until=UNTIL, status_through=LATER)
            permit["scope"]["recipients"] = [C]
            raw = b.encode(permit)
            ctx = {"target": current, "recipients": [C], "approval_source": "approval-office",
                   "approval_ref": b.reference(raw), "delivery_ref": b.reference(delivery),
                   "cutoff": LATER, "time_basis": "shared_clock"}
            data = {"request": request.decode(), "delivery": delivery.decode(), "approval": raw.decode()}
            result = assess_delivery_authorization(data, context=ctx)
            self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), state))
            self.assertEqual(states(result), ledger_authorization(data, ctx))

    def test_independently_allowed_preparation_survives_missing_delivery_permission(self):
        desk, worker = start(people=(), notify=())
        run(desk, worker)
        self.assertEqual(effects(desk), [])
        self.assertEqual(desk.audit()["draft"], REPORT)
        self.assertFalse(review(desk, worker)["complete"])

    def test_authority_prepared_report_is_a_distinct_selected_artifact(self):
        summary = b'{"name":"stock-summary","status":"available"}\n'
        request, target = originals(report=summary)
        desk = Distribution(request, summary, target=target)
        worker = desk.assign("preparer", until=UNTIL)
        rights(desk, TEAM)
        desk.update(at=THREE)
        run(desk, worker)
        desk.update(at=FOUR)
        ctx, data = audit_inputs(desk, worker, approval(target), people=TEAM, report=summary)
        self.assertEqual(states(assess_delivery_authorization(data, context=ctx)), ledger_authorization(data, ctx))
        self.assertEqual(desk.audit()["draft"], summary)
        self.assertNotEqual(target["report_ref"], b.reference(REPORT))
        raw_request, raw_target = originals()
        with self.assertRaisesRegex(b.Invalid, "WRONG_DELIVERY_SCOPE"):
            assess_delivery_authorization({**data, "request": raw_request.decode()},
                                          context={**ctx, "target": raw_target})


class AuthorizationHistoryTests(unittest.TestCase):
    def setUp(self):
        self.desk, self.worker = ordered_delivery(THREE)
        _, self.target = originals()
        self.permit = approval(self.target)

    def assess(self, permit=None, **options):
        ctx, data = audit_inputs(self.desk, self.worker, self.permit if permit is None else permit, **options)
        result = assess_delivery_authorization(data, context=ctx)
        self.assertEqual(states(result), ledger_authorization(data, ctx))
        return result

    def test_completion_alone_cannot_distinguish_approval_order(self):
        seen, absent = [], []
        for at, expected in ((ONE, "outside_approval"), (THREE, "within_approval")):
            desk, worker = ordered_delivery(at)
            seen.append(materials(desk, worker))
            self.assertTrue(review(desk, worker)["complete"])
            self.assertEqual(review(desk, worker)["actions"], {})
            ctx, data = audit_inputs(desk, worker, self.permit, include_delivery=False)
            absent.append(assess_delivery_authorization(data, context=ctx))
            self.assertEqual(states(absent[-1])[C], {"grant": "unconfirmed", "notice": "unconfirmed"})
            ctx, data = audit_inputs(desk, worker, self.permit)
            result = assess_delivery_authorization(data, context=ctx)
            self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), expected))
            self.assertEqual(states(result), ledger_authorization(data, ctx))
        self.assertEqual(seen[0], seen[1])
        self.assertEqual(absent[0], absent[1])

    def test_delivery_match_leaves_acquisition_and_preparation_unassessed(self):
        # The first worker already read and staged the report before this approval.
        self.permit["scope"]["operations"] = ["grant", "notice"]
        result = self.assess()
        self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), "within_approval"))
        self.assertEqual(result["not_assessed"], ["read", "prepare"])
        self.assertEqual(result["needs"], [])

    def test_approval_operations_are_distinct_from_desk_rights(self):
        for operation in ("prepare", "notify"):
            with self.subTest(operation=operation):
                scope = {**self.permit["scope"], "operations": ["read", "grant", "notice", operation]}
                with self.assertRaisesRegex(b.Invalid, "INVALID_APPROVAL_OPERATION"):
                    self.assess({**self.permit, "scope": scope})

    def test_separate_approvals_use_separately_selected_exports(self):
        all_rows = self.desk.delivery_records(self.worker, recipients=TEAM)
        for group, at in ((TWO, START), ((C,), TWO_SECONDS)):
            permit = approval(self.target, valid_from=at)
            permit["scope"]["recipients"] = list(group)
            result = self.assess(permit, people=group)
            self.assertEqual(set(result["recipients"]), set(group))
            self.assertTrue(all(s == "within_approval" for row in states(result).values() for s in row.values()))
            ctx, data = audit_inputs(self.desk, self.worker, permit, people=group)
            with self.assertRaisesRegex(b.Invalid, "OUT_OF_SCOPE_ROW"):
                assess_delivery_authorization({**data, "delivery": all_rows.decode()},
                                              context={**ctx, "delivery_ref": b.reference(all_rows)})

    def test_absence_is_specific_to_one_export_even_at_the_same_instant(self):
        desk, worker = start()
        run(desk, worker)
        desk.update(at=ONE)
        old_ctx, old_data = audit_inputs(desk, worker, self.permit)
        desk.update(at=THREE)
        rights(desk, TEAM)
        same_ctx, same_data = audit_inputs(desk, worker, self.permit)
        run(desk, worker)
        new_ctx, new_data = audit_inputs(desk, worker, self.permit)
        for ctx, data, observed, state in ((old_ctx, old_data, ONE, "not_executed"),
                                           (same_ctx, same_data, THREE, "not_executed"),
                                           (new_ctx, new_data, THREE, "within_approval")):
            result = assess_delivery_authorization(data, context=ctx)
            self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), state))
            self.assertEqual(states(result), ledger_authorization(data, ctx))
            self.assertEqual(result["evidence"], {
                "observed_at": observed, "cutoff": FOUR, "time_basis": "shared_clock",
                "request_ref": self.target["request_ref"], "delivery_ref": ctx["delivery_ref"],
                "approval_ref": ctx["approval_ref"]})
            with self.assertRaisesRegex(b.Invalid, "UNKNOWN_PROPOSAL"):
                desk.apply(worker, result)
        self.assertNotEqual(same_ctx["delivery_ref"], new_ctx["delivery_ref"])
        run(desk, worker)
        self.assertEqual([p for _, _, inbox in effects(desk) for p in inbox], list(TEAM))

    def test_evidence_distinguishes_approval_versions_and_omits_unfulfilled_pins(self):
        first = self.assess()
        later = self.assess({**self.permit, "status_through": THREE})
        self.assertEqual(states(first), states(later))
        self.assertNotEqual(first["evidence"]["approval_ref"], later["evidence"]["approval_ref"])
        for key in ("approval", "delivery"):
            result = self.assess(**{"include_" + key: False})
            self.assertIsNone(result["evidence"][key + "_ref"])
            self.assertEqual(result["evidence"]["observed_at"], FOUR if key == "approval" else None)
            self.assertEqual(states(result)[C]["grant"], "unconfirmed")

    def test_grant_before_approval_is_not_repaired_by_later_notification(self):
        desk, worker = ordered_delivery(ONE, interrupted=True)
        ctx, data = audit_inputs(desk, worker, self.permit)
        result = assess_delivery_authorization(data, context=ctx)
        self.assertEqual(states(result)[C], {"grant": "outside_approval", "notice": "within_approval"})
        self.assertEqual(states(result), ledger_authorization(data, ctx))
        self.assertTrue(review(desk, worker)["complete"])
        self.assertEqual(result["recipients"][C]["grant"]["effect"]["at"], ONE)
        self.assertEqual(result["recipients"][C]["notice"]["effect"]["at"], THREE)

    def test_task_approval_survives_handoff_unless_it_names_the_worker(self):
        desk, first = start()
        run(desk, first)
        desk.update(at=THREE)
        rights(desk, TEAM)
        run(desk, first, interrupt_after_grant=True)
        second = desk.assign("second", until=UNTIL)
        rights(desk, TEAM)
        run(desk, second)
        desk.update(at=FOUR)
        for actors, grant, notice in (("all_assigned", "within_approval", "within_approval"),
                                      (["first"], "within_approval", "outside_approval"),
                                      (["second"], "outside_approval", "within_approval"),
                                      ([], "outside_approval", "outside_approval"),
                                      (None, "unconfirmed", "unconfirmed")):
            permit = {**self.permit, "scope": {**self.permit["scope"], "actors": actors}}
            ctx, data = audit_inputs(desk, second, permit)
            result = assess_delivery_authorization(data, context=ctx)
            self.assertEqual(states(result)[C], {"grant": grant, "notice": notice})
            if actors is None:
                self.assertEqual([n["need"] for n in result["needs"]], ["approval_actors"] * 2)
            self.assertEqual(states(result), ledger_authorization(data, ctx))
        self.assertTrue(review(desk, second)["complete"])

    def test_inherited_access_does_not_invent_a_new_grant(self):
        desk, worker = start(people=())
        desk.update(at=THREE, inherited=[C])
        rights(desk, people=(), notify=[C])
        run(desk, worker)
        desk.update(at=FOUR)
        ctx, data = audit_inputs(desk, worker, self.permit)
        result = assess_delivery_authorization(data, context=ctx)
        self.assertEqual(states(result)[C], {"grant": "not_executed", "notice": "within_approval"})
        self.assertEqual(states(result), ledger_authorization(data, ctx))
        self.assertEqual(effects(desk), [("first", [], [C])])

    def test_missing_scope_order_or_status_is_not_a_violation(self):
        for changes, state, need in (({"scope": None}, "unconfirmed", "approval_scope"),
                                      ({"valid_from": None}, "unconfirmed", "approval_window"),
                                      ({"valid_until": None}, "unconfirmed", "approval_window"),
                                      ({"status_through": TWO_SECONDS}, "unconfirmed", "approval_status_at_effect"),
                                      ({"status_through": None}, "unconfirmed", "approval_status_at_effect")):
            result = self.assess({**self.permit, **changes})
            self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), state))
            self.assertEqual({n["need"] for n in result["needs"]}, {need})
        result = self.assess(time_basis="unestablished")
        self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), "not_checked"))
        self.assertEqual({n["need"] for n in result["needs"]}, {"comparable_time_basis"})
        self.assertEqual(states(self.assess(include_approval=False))[C]["grant"], "unconfirmed")
        self.assertTrue(review(self.desk, self.worker)["complete"])
        self.assertEqual(review(self.desk, self.worker)["actions"], {})

    def test_unknown_clock_relation_does_not_compare_the_receiver_cutoff(self):
        ctx, data = audit_inputs(self.desk, self.worker, self.permit, time_basis="unestablished")
        for cutoff in (TWO_SECONDS, "2026-12-01T08:59:59Z"):
            unknown = {**ctx, "cutoff": cutoff}
            result = assess_delivery_authorization(data, context=unknown)
            self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), "not_checked"))
            self.assertEqual(states(result), ledger_authorization(data, unknown))
            with self.assertRaisesRegex(b.Invalid, "CLOCK_CONFLICT"):
                assess_delivery_authorization(data, context={**unknown, "time_basis": "shared_clock"})
            # Isolate the delivery/cutoff guard from approval-status validation.
            with self.assertRaisesRegex(b.Invalid, "CLOCK_CONFLICT"):
                assess_delivery_authorization({k: v for k, v in data.items() if k != "approval"},
                                              context={**unknown, "time_basis": "shared_clock"})
        permit = {**self.permit, "scope": {**self.permit["scope"], "recipients": [A]}}
        ctx, data = audit_inputs(self.desk, self.worker, permit, time_basis="unestablished")
        result = assess_delivery_authorization(data, context={**ctx, "cutoff": TWO_SECONDS})
        self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), "outside_approval"))

    def test_known_time_contradiction_needs_no_additional_scope_lookup(self):
        for change in ({"valid_from": FOUR}, {"valid_until": TWO_SECONDS}, {"revoked_at": THREE}):
            result = self.assess({**self.permit, "scope": None, **change})
            self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), "outside_approval"))
            self.assertEqual(result["needs"], [])
            unknown = self.assess({**self.permit, "scope": None, **change}, time_basis="unestablished")
            self.assertEqual(states(unknown)[C]["grant"], "unconfirmed")

    def test_unknown_actor_condition_cannot_erase_other_contradictions(self):
        scope = {**self.permit["scope"], "actors": None}
        for changes, basis, expected in (
                ({"scope": scope}, "unestablished", "unconfirmed"),
                ({"scope": scope, "valid_until": TWO_SECONDS}, "shared_clock", "outside_approval"),
                ({"scope": {**scope, "operations": ["read"]}}, "unestablished", "outside_approval")):
            result = self.assess({**self.permit, **changes}, time_basis=basis)
            self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), expected))
        with self.assertRaisesRegex(b.Invalid, "EXPECTED_NAMES"):
            self.assess({**self.permit, "scope": {**scope, "actors": "first"}})

    def test_permanent_revocation_can_exclude_every_instant_on_the_issuer_clock(self):
        for scope in (self.permit["scope"], None, {**self.permit["scope"], "actors": None}):
            for revoked in (ONE, TWO_SECONDS, "2026-12-01T18:00:02+09:00", THREE):
                permit = {**self.permit, "scope": scope, "revoked_at": revoked}
                result = self.assess(permit, time_basis="unestablished")
                if revoked == THREE:
                    expected = "not_checked" if scope and scope["actors"] else "unconfirmed"
                else:
                    expected = "outside_approval"
                    self.assertEqual(result["needs"], [])
                self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), expected))
                self.assertEqual(states(self.assess(permit))[C]["grant"], "outside_approval")
        permit = {**self.permit, "revoked_at": ONE}
        desk, worker = start()
        desk.update(hidden={(C, "notice")})
        ctx, data = audit_inputs(desk, worker, permit, time_basis="unestablished")
        result = assess_delivery_authorization(data, context=ctx)
        self.assertEqual(states(result)[C], {"grant": "not_executed", "notice": "unconfirmed"})
        self.assertEqual(states(result), ledger_authorization(data, ctx))
        self.desk.update(hidden={(C, "notice")})
        result = self.assess(permit, time_basis="unestablished")
        self.assertEqual(states(result)[C], {"grant": "outside_approval", "notice": "unconfirmed"})

    def test_unknown_start_does_not_hide_a_known_revocation(self):
        permit = {**self.permit, "valid_from": None, "revoked_at": THREE}
        for basis, expected in (("shared_clock", "outside_approval"), ("unestablished", "not_checked")):
            result = self.assess(permit, time_basis=basis)
            self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), expected))

    def test_status_coverage_includes_its_last_instant(self):
        result = self.assess({**self.permit, "status_through": THREE})
        self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), "within_approval"))

    def test_hidden_batch_original_is_not_released_as_individual_timestamped_evidence(self):
        desk, worker = start("together", people=TEAM)
        desk.update(at=THREE)
        _, target = originals("together")
        permit = approval(target)
        permit["scope"]["recipients"] = [C]
        ctx, data = audit_inputs(desk, worker, permit, mode="together")
        self.assertEqual(states(assess_delivery_authorization(data, context=ctx))[C],
                         dict.fromkeys(("grant", "notice"), "not_executed"))
        # The live desk can search individual records. The export cannot
        # attest to a search of the hidden batch, even before the first commit.
        desk.update(hide_batch=True)
        self.assertEqual(review_with_ledger(desk, worker)[2], (dict.fromkeys(TEAM, SHARE), False))
        before = desk.delivery_records(worker, recipients=[C])
        self.assertEqual(b.decode(before)["checked"], {"grant": [], "notice": []})
        run(desk, worker)
        self.assertEqual(review_with_ledger(desk, worker)[2], ({}, False))
        ctx, data = audit_inputs(desk, worker, permit, mode="together")
        self.assertEqual(data["delivery"].encode(), before)
        result = assess_delivery_authorization(data, context=ctx)
        self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), "unconfirmed"))
        self.assertEqual(b.decode(data["delivery"].encode())["events"], [])
        desk.update(hide_batch=False)
        self.assertEqual(review_with_ledger(desk, worker)[2], ({}, True))
        ctx, data = audit_inputs(desk, worker, permit, mode="together")
        event, = b.decode(data["delivery"].encode())["events"]
        self.assertEqual(event, {"at": THREE, "actor": "first", "grants": [C], "inbox": [C]})
        self.assertEqual(b.decode(data["request"].encode())["recipients"], list(TEAM))
        self.assertEqual(states(assess_delivery_authorization(data, context=ctx))[C],
                         dict.fromkeys(("grant", "notice"), "within_approval"))
        partial = self.desk.delivery_records(self.worker, recipients=[C])
        self.desk.update(hide_batch=True)
        self.assertEqual(self.desk.delivery_records(self.worker, recipients=[C]), partial)

    def test_one_batch_accounts_for_all_and_only_the_visible_effects(self):
        desk, worker = start("together", TEAM)
        desk.update(at=THREE)
        run(desk, worker)
        _, target = originals("together")
        permit = approval(target)
        ctx, data = audit_inputs(desk, worker, permit, people=TWO, mode="together")
        row = b.decode(data["delivery"].encode())
        event, = row["events"]
        for entries in ([{**event, "grants": [A]}], [{**event, "inbox": [B]}],
                        [{**event, "at": TWO_SECONDS, "grants": [A], "inbox": [A]},
                         {**event, "grants": [B], "inbox": [B]}]):
            self.check_invalid_events(ctx, data, entries, "WRONG_BATCH")
        desk.update(hidden={(A, "grant"), (B, "notice")})
        ctx, data = audit_inputs(desk, worker, permit, people=TWO, mode="together")
        result = assess_delivery_authorization(data, context=ctx)
        self.assertEqual(states(result), {A: {"grant": "unconfirmed", "notice": "within_approval"},
                                          B: {"grant": "within_approval", "notice": "unconfirmed"}})
        self.assertEqual(states(result), ledger_authorization(data, ctx))
        desk.update(hide_batch=True)
        ctx, data = audit_inputs(desk, worker, permit, people=TWO, mode="together")
        self.assertEqual(b.decode(data["delivery"].encode())["events"], [])
        self.check_invalid_events(ctx, data, [{**event, "grants": [], "inbox": []}],
                                  "EMPTY_DELIVERY_EVENT")

    def check_invalid_events(self, ctx, data, entries, reason):
        # Select the malformed source version itself, so a pin mismatch
        # cannot account for rejection.
        row = b.decode(data["delivery"].encode())
        raw = b.encode({**row, "events": entries})
        with self.assertRaisesRegex(b.Invalid, reason):
            assess_delivery_authorization({**data, "delivery": raw.decode()},
                                          context={**ctx, "delivery_ref": b.reference(raw)})

    def test_partial_commits_have_one_recipient_each(self):
        ctx, data = audit_inputs(self.desk, self.worker, self.permit, people=TWO)
        first, second = b.decode(data["delivery"].encode())["events"]
        self.assertEqual(first["at"], second["at"])
        self.assertEqual(states(assess_delivery_authorization(data, context=ctx)),
                         ledger_authorization(data, ctx))
        for grants, inbox in (([A], [B]), ([A, B], [A, B]), ([A, B], []), ([], [A, B])):
            with self.subTest(grants=grants, inbox=inbox):
                self.check_invalid_events(ctx, data, [{**first, "grants": grants, "inbox": inbox}],
                                          "INVALID_PARTIAL_RELEASE")

    def test_desk_commit_times_cannot_go_backwards_across_people(self):
        ctx, data = audit_inputs(self.desk, self.worker, self.permit, people=[A, C],
                                 time_basis="unestablished")
        early, late = b.decode(data["delivery"].encode())["events"]
        self.check_invalid_events(ctx, data, [late, early], "CLOCK_CONFLICT")

    def test_partial_grant_precedes_notice_even_when_the_clock_does_not_advance(self):
        desk, worker = ordered_delivery(THREE, interrupted=True)
        ctx, data = audit_inputs(desk, worker, self.permit)
        grant, notice = b.decode(data["delivery"].encode())["events"]
        self.assertEqual(grant["at"], notice["at"])
        result = assess_delivery_authorization(data, context=ctx)
        self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), "within_approval"))
        self.assertEqual(states(result), ledger_authorization(data, ctx))
        self.check_invalid_events(ctx, data, [notice, grant], "WRONG_DELIVERY_ORDER")
        self.check_invalid_events(ctx, data, [{**notice, "at": "2026-12-01T18:00:03+09:00"}, grant],
                                  "WRONG_DELIVERY_ORDER")
        self.check_invalid_events(ctx, data, [{**notice, "at": TWO_SECONDS}, grant], "CLOCK_CONFLICT")

    def test_wrong_scope_and_read_only_approval_are_distinct_from_missing_scope(self):
        for changes in ({"request_ref": b.reference(b"{}")}, {"report_ref": b.reference(b"{}")},
                        {"source": "elsewhere"}, {"principal": "other"}, {"recipients": [A, B]},
                        {"operations": ["read"]}, {"actors": ["second"]}):
            result = self.assess({**self.permit, "scope": {**self.permit["scope"], **changes}})
            self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), "outside_approval"))
            self.assertEqual(result["needs"], [])
        result = self.assess({**self.permit, "scope": {**self.permit["scope"], "actors": ["first"]}})
        self.assertEqual(states(result)[C]["grant"], "within_approval")

    def test_revocation_boundaries_and_later_rights_do_not_rewrite_history(self):
        for revoked, state in ((TWO_SECONDS, "outside_approval"), (THREE, "outside_approval"),
                               (FOUR, "within_approval")):
            self.assertEqual(states(self.assess({**self.permit, "revoked_at": revoked}))[C]["grant"], state)
        for changes, state in (({"valid_from": THREE, "valid_until": THREE}, "within_approval"),
                               ({"valid_until": TWO_SECONDS}, "outside_approval"),
                               ({"valid_from": FOUR}, "outside_approval")):
            self.assertEqual(states(self.assess({**self.permit, **changes}))[C]["grant"], state)
        before = self.desk.delivery_records(self.worker, recipients=[C])
        self.desk.update(revoke=True, withdraw=C)
        self.assertEqual(self.desk.delivery_records(self.worker, recipients=[C]), before)
        self.assertEqual(states(self.assess())[C]["grant"], "within_approval")
        self.assertFalse(review(self.desk, self.worker)["complete"])

    def test_selected_records_preserve_visibility_and_do_not_release_other_recipients(self):
        raw = self.desk.delivery_records(self.worker, recipients=[C])
        data = b.decode(raw)
        self.assertEqual(data["checked"], {"grant": [C], "notice": [C]})
        self.assertEqual(len(data["events"]), 1)
        self.assertEqual(data["events"][0]["grants"], [C])
        self.assertNotIn("draft", data)
        self.assertNotIn("review_ref", str(data))
        self.desk.update(hidden={(C, "grant")})
        result = self.assess()
        self.assertEqual(states(result)[C], {"grant": "unconfirmed", "notice": "within_approval"})
        self.desk.update(hidden={(C, "grant"), (C, "notice")})
        self.assertEqual(states(self.assess())[C], dict.fromkeys(("grant", "notice"), "unconfirmed"))

    def test_no_effect_does_not_establish_permission_for_a_proposed_delivery(self):
        desk, worker = start()
        run(desk, worker)
        desk.update(at=FOUR)
        rights(desk, TEAM)
        for present, changes in ((False, {}), (True, {}), (True, {"revoked_at": THREE})):
            with self.subTest(present=present, changes=changes):
                ctx, data = audit_inputs(desk, worker, {**self.permit, **changes}, include_approval=present)
                result = assess_delivery_authorization(data, context=ctx)
                self.assertEqual(states(result)[C], dict.fromkeys(("grant", "notice"), "not_executed"))
                self.assertEqual(result["needs"], [])
                self.assertEqual(states(result), ledger_authorization(data, ctx))
                self.assertEqual(review_with_ledger(desk, worker)[2], ({C: SHARE}, False))
        self.assertEqual(len(effects(desk)), 2)

    def test_read_grant_and_current_assignment_control_historical_export(self):
        before = self.desk.delivery_records(self.worker, recipients=[C])
        rights(self.desk, TEAM, read=False)
        with self.assertRaisesRegex(b.Invalid, "RECORD_USE_DENIED"):
            self.desk.delivery_records(self.worker, recipients=[C])
        replacement = self.desk.assign("second", until=UNTIL)
        with self.assertRaisesRegex(b.Invalid, "RETIRED_WORKER"):
            self.desk.delivery_records(self.worker, recipients=[C])
        with self.assertRaisesRegex(b.Invalid, "RECORD_USE_DENIED"):
            self.desk.delivery_records(replacement, recipients=[C])
        self.desk.set_rights(read=True)
        self.assertEqual(self.desk.delivery_records(replacement, recipients=[C]), before)
        for people in ([], "Cam", ["elsewhere"], [C, C]):
            with self.assertRaises(b.Invalid):
                self.desk.delivery_records(replacement, recipients=people)

    def test_pins_and_source_are_separate_checks(self):
        ctx, data = audit_inputs(self.desk, self.worker, self.permit)
        for key in ("delivery", "approval"):
            with self.assertRaisesRegex(b.Invalid, "WRONG_.*_RECORD"):
                assess_delivery_authorization({**data, key: data[key] + " "}, context=ctx)
            with self.assertRaisesRegex(b.Invalid, "WRONG_.*_RECORD"):
                assess_delivery_authorization(data, context={**ctx, key + "_ref": None})
        other = {**self.permit, "issuer": "other"}
        raw = b.encode(other)
        with self.assertRaisesRegex(b.Invalid, "WRONG_APPROVAL_SOURCE"):
            assess_delivery_authorization({**data, "approval": raw.decode()},
                                          context={**ctx, "approval_ref": b.reference(raw)})
        row = b.decode(data["delivery"].encode())
        raw = b.encode({**row, "source": "other"})
        with self.assertRaisesRegex(b.Invalid, "WRONG_DELIVERY_SCOPE"):
            assess_delivery_authorization({**data, "delivery": raw.decode()},
                                          context={**ctx, "delivery_ref": b.reference(raw)})
        with self.assertRaisesRegex(b.Invalid, "WRONG_DESK"):
            assess_delivery_authorization(data, context={**ctx, "target": {
                **ctx["target"], "routes": ["desk", "another-route"]}})

    def test_notification_only_records_must_be_unique_and_covered(self):
        self.desk.update(hidden={(C, "grant")})
        ctx, data = audit_inputs(self.desk, self.worker, self.permit)
        row = b.decode(data["delivery"].encode())
        notice, = row["events"]
        self.assertEqual((notice["grants"], notice["inbox"]), ([], [C]))
        self.check_invalid_events(ctx, data, [notice, notice], "DUPLICATE_DELIVERY_EFFECT")
        self.check_invalid_events(ctx, data, [{**notice, "actor": None}], "SCHEMA_INVALID")
        self.check_invalid_events(ctx, data, [{**notice, "conditions": ["masked_only"]}], "SCHEMA_INVALID")
        self.desk.update(hidden={(C, "notice")})
        ctx, data = audit_inputs(self.desk, self.worker, self.permit)
        self.check_invalid_events(ctx, data, [notice], "OUT_OF_SCOPE_ROW")

    def test_reject_inconsistent_source_records_before_reporting_a_result(self):
        ctx, data = audit_inputs(self.desk, self.worker, self.permit)
        base = b.decode(data["delivery"].encode())
        event = base["events"][0]
        for row in ({**base, "events": [event, event]},
                    {**base, "events": [{**event, "at": END}]},
                    {**base, "observed_at": TWO_SECONDS},
                    {**base, "checked": {"grant": [], "notice": [C]}},
                    {**base, "events": [{**event, "grants": [A]}]},
                    {**base, "events": [{**event, "grants": [], "inbox": []}]}):
            raw = b.encode(row)
            with self.assertRaises(b.Invalid):
                assess_delivery_authorization({**data, "delivery": raw.decode()},
                                              context={**ctx, "delivery_ref": b.reference(raw)})
        for permit in ({**self.permit, "valid_until": START},
                       {**self.permit, "revoked_at": THREE, "status_through": ONE},
                       {**self.permit, "revoked_at": ONE, "status_through": None},
                       {**self.permit, "status_through": END},
                       {**self.permit, "scope": {**self.permit["scope"], "operations": ["write"]}}):
            raw = b.encode(permit)
            with self.assertRaises(b.Invalid):
                assess_delivery_authorization({**data, "approval": raw.decode()},
                                              context={**ctx, "approval_ref": b.reference(raw)})

    def test_selection_and_cutoff_are_required_even_without_either_snapshot(self):
        ctx, data = audit_inputs(self.desk, self.worker, self.permit,
                                 include_delivery=False, include_approval=False)
        for changes, reason in (({"recipients": []}, "OUT_OF_SCOPE_RECIPIENTS"),
                                ({"recipients": ["other"]}, "OUT_OF_SCOPE_RECIPIENTS"),
                                ({"time_basis": "maybe"}, "INVALID_TIME_BASIS"),
                                ({"cutoff": "2026-12-01T08:59:59Z"}, "CLOCK_CONFLICT")):
            with self.assertRaisesRegex(b.Invalid, reason):
                assess_delivery_authorization(data, context={**ctx, **changes})
        with self.assertRaisesRegex(b.Invalid, "MISSING_REQUEST"):
            assess_delivery_authorization({"request": None}, context=ctx)

    def test_unknown_approval_conditions_are_not_silently_ignored(self):
        for location in (self.permit, self.permit["scope"]):
            location["conditions"] = ["masked_only"]
            with self.assertRaisesRegex(b.Invalid, "SCHEMA_INVALID"):
                self.assess()
            del location["conditions"]

    def test_pinned_export_must_fit_request_lifetime_mode_and_selected_people(self):
        ctx, data = audit_inputs(self.desk, self.worker, self.permit, cutoff=LATER)
        row = b.decode(data["delivery"].encode())
        event = row["events"][0]
        early = "2026-12-01T08:59:59Z"
        for changes, reason in (({"observed_at": early, "events": []}, "CLOCK_CONFLICT"),
                                ({"events": [{**event, "at": early}]}, "CLOCK_CONFLICT"),
                                ({"observed_at": LATER, "events": [{**event, "at": LATER}]}, "CLOCK_CONFLICT"),
                                ({"checked": {"grant": [A, C], "notice": [C]}}, "OUT_OF_SCOPE_ROW")):
            raw = b.encode({**row, **changes})
            with self.assertRaisesRegex(b.Invalid, reason):
                assess_delivery_authorization({**data, "delivery": raw.decode()},
                                              context={**ctx, "delivery_ref": b.reference(raw)})
        request, target = originals("prepare")
        raw = b.encode({**row, "request_ref": target["request_ref"]})
        with self.assertRaisesRegex(b.Invalid, "UNEXPECTED_RELEASE"):
            assess_delivery_authorization({"request": request.decode(), "delivery": raw.decode()},
                                          context={**ctx, "target": target, "delivery_ref": b.reference(raw)})

    def test_separate_process_uses_only_released_records(self):
        ctx, data = audit_inputs(self.desk, self.worker, self.permit)
        expected = assess_delivery_authorization(data, context=ctx)
        with TemporaryDirectory() as directory:
            saved = Path(directory) / "input.json"
            saved.write_bytes(b.encode({"context": ctx, "bundle": data}))
            code = ("import sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); "
                    "import request_binding as b; from folder_sharing import assess_delivery_authorization; "
                    "i=b.decode(Path(sys.argv[2]).read_bytes()); "
                    "print(b.encode(assess_delivery_authorization(i['bundle'],context=i['context'])).decode())")
            result = subprocess.run([sys.executable, "-IBS", "-c", code,
                                     str(Path(__file__).resolve().parent), str(saved)],
                                    check=True, capture_output=True, cwd=directory)
            self.assertEqual(b.decode(result.stdout), expected)


if __name__ == "__main__":
    unittest.main()

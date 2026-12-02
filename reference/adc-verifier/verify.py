"""ADC_VERIFIER for offline ADC decision, outcome and change-log records."""
import argparse
from collections import Counter, defaultdict
import re
import sys
import zlib
from pathlib import Path
from time import monotonic

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "recipient-assessment"))
from adc_bundle import (CORRELATION, EXECUTION, RECORD_ERRORS, REQUIRED_FIELDS, REQUIRED_FILES, CaseTimeout,
                        IntegrityError, MappingError, execution_binding, need, parse, record_inputs, rows, sha, snapshot, wire)
from adc_aux import check_correlation, check_population, check_unbound_writes, compare_auxiliary, compare_identity
import adc_profile
from adc_projection import admission, descriptor, gate_findings, instant, post, run_id, text, timestamp_key
from adc_native import expand, retain
from adc_trace import DISPLAY_FILE, TRACE_FILE, check_traces

CONTRACT = "vate-recipient-assessment-api-v1"
ADAPTER_FILES = ("adc_aux.py", "adc_bundle.py", "adc_criteria.py", "adc_native.py", "adc_profile.py", "adc_projection.py", "adc_trace.py", "verify.py")
UNEXAMINED = ("signatures_and_issuer_authority", "independent_or_physical_execution", "real_time",
              "operations_outside_submitted_records", "replay_across_submissions",
              "independent_evaluation_of_gate_policy", "independent_measurement_of_plant_metrics",
              "replaying_the_scenario_or_evaluating_its_catalog_criteria")
FILES = {"decisions.jsonl", "outcomes.jsonl", "change_log.jsonl", TRACE_FILE, DISPLAY_FILE,
         "metrics.json", "state_hashes.jsonl", "escalations.jsonl"}
REFUSAL_CODES = {"REASON_REQUIRED", "LINK_DOWN", "UNKNOWN_TAG", "TIER_FORBIDDEN", "ROLE_FORBIDDEN",
                 "OUT_OF_RANGE", "RATE_LIMITED", "DECISION_REQUIRED", "DECISION_UNKNOWN", "DECISION_USED",
                 "DECISION_EXPIRED", "DECISION_MISMATCH"}
CASE_BUDGET_SECONDS = 50.0  # ADC waits 60 seconds, including startup and writing the answer.
RECEIPT_TIMEOUT_SECONDS = 30.0


def adapter_identity():
    """Identify this local code even in an uncommitted checkout."""
    subject = {f: sha((HERE / f).read_bytes()) for f in ADAPTER_FILES}
    for f in ("vate_recipient.py", "_worker.py", "EVALUATOR-SOURCES.json"):
        try:
            subject[f] = sha((HERE.parent / "recipient-assessment" / f).read_bytes())
        except OSError:
            subject[f] = None  # An unavailable wrapper file has a distinct configuration identity.
    return "sha256:" + sha(wire(subject))


class Review:
    def __init__(self):
        self.deadline = monotonic() + CASE_BUDGET_SECONDS
        self.conflicts = []
        self.gaps = []
        self.operations = []
        self.errors = []
        self.unchecked = set(UNEXAMINED)

    def time_left(self):
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            raise CaseTimeout("case assessment deadline reached")
        return remaining

    def worker_timeout(self, limit):
        return min(limit, self.time_left())

    def conflict(self, kind, *sources):
        self.conflicts.append({"kind": kind, "sources": list(sources)})

    def gap(self, kind, *sources):
        self.gaps.append({"kind": kind, "sources": list(sources)})
        self.unchecked.add(kind)

    def problem(self, stage, exc, *sources):
        data = {"kind": stage, "detail": str(exc)[:400],
                "sources": getattr(exc, "sources", []) or list(sources)}
        if callable(getattr(exc, "as_dict", None)):
            data["assessment_error"] = exc.as_dict()
        self.errors.append(data)
        self.unchecked.add("complete_bundle_semantic_assessment")


class CaseReceiptAssessor:
    """Use the registered receipt API with a wait bounded by this case's remaining time."""

    def __init__(self, factory, review):
        self.factory = factory
        self.review = review
        self.standard = None

    def assess_receipts(self, admission_bytes, post_bytes, *, requested_checks):
        timeout = self.review.worker_timeout(RECEIPT_TIMEOUT_SECONDS)
        factory = self.factory
        try:
            if factory is None:
                from vate_recipient import RecipientAssessor
                factory = RecipientAssessor
            if self.standard is None:
                self.standard = factory(expected_api_contract=CONTRACT, timeout_seconds=timeout)
                self.standard_timeout = timeout
            api = self.standard if self.standard_timeout <= timeout else factory(
                expected_api_contract=CONTRACT, timeout_seconds=timeout)
            return api.assess_receipts(admission_bytes, post_bytes, requested_checks=requested_checks)
        except (ImportError, SyntaxError, OSError) as exc:
            raise RuntimeError(f"cannot load VATE receipt assessor: {exc}") from exc


def index_records(items, label, review, complete=None):
    indexed = {}
    for row in items:
        ref = row.value.get("decision_ref")
        if not isinstance(ref, str) or not ref:
            review.problem("evidence_mapping", "missing or invalid " + label + " reference", row.source)
            if complete is not None:
                complete.pop(row.source["file"], None)
        elif ref in indexed:
            review.conflict("duplicate_" + label + "_reference", indexed[ref].source, row.source)
        else:
            indexed[ref] = row
    return indexed


def check_sequences(changes, review):
    sequences = {}
    previous = None
    for row in changes:
        seq = row.value.get("seq")
        if type(seq) is int:
            if seq in sequences:
                review.conflict("duplicate_change_sequence", sequences[seq], row.source)
            elif previous is not None and seq < previous.value["seq"]:
                review.conflict("change_sequence_out_of_order", previous.source, row.source)
            sequences[seq] = row.source
            previous = row
        elif "seq" in row.value:
            review.gap("unreadable_change_sequence", row.source)


def index_changes(changes, review, complete=None):
    indexed = defaultdict(lambda: defaultdict(list))
    check_sequences(changes, review)
    for row in changes:
        ref = row.value.get("decision_ref")
        if ref is None:
            if ("decision_ref" not in row.value or row.value.get("action_binding") is not None
                    or row.value.get("write_index") is not None):
                review.gap("bound_command_missing_its_write_reference", row.source)
                if complete is not None:
                    complete.pop("change_log.jsonl", None)
            elif row.value.get("role") == "agent" and row.value.get("accepted") is True:
                review.gap("agent_change_without_decision_reference", row.source)
            continue
        parts = re.fullmatch(r"(.+)#([0-9]+)", ref) if isinstance(ref, str) else None
        if not parts:
            review.problem("evidence_mapping", "invalid change-log decision/write reference", row.source)
            if complete is not None:
                complete.pop("change_log.jsonl", None)
            continue
        try:
            number = int(parts.group(2))
        except ValueError:
            review.problem("evidence_mapping", "unreadable change-log write index", row.source)
            continue
        base = parts.group(1)
        indexed[base][number].append(row)
    return indexed


def index_outcome_writes(outcome):
    writes = outcome.value["writes"]
    need(isinstance(writes, list), "invalid outcome writes")
    result = defaultdict(list)
    for item in writes:
        need(isinstance(item, dict) and type(item.get("index")) is int and item["index"] >= 0
             and type(item.get("accepted")) is bool and isinstance(item.get("tag"), str),
             "invalid outcome write")
        result[item["index"]].append(item)
    return result


def acknowledgment(entry, value_key, source, review):
    code, accepted = entry.get("code"), entry.get("accepted")
    if type(accepted) is not bool or not isinstance(code, str):
        raise MappingError("invalid command acknowledgment", source)
    if code != "OK" and code not in REFUSAL_CODES and code not in ("READBACK_FAILED", "PENDING", "TIMEOUT"):
        review.gap("unknown_command_acknowledgment_code", source)
        return
    if accepted != (code == "OK"):
        review.conflict("command_acceptance_disagrees_with_code", source)
    if code in REFUSAL_CODES and entry.get(value_key) is not None:
        review.conflict("refused_command_has_read_back", source)


def check_time(stamp, expected, source, reason, review):
    try:
        same = timestamp_key(stamp) == timestamp_key(expected)
    except (ValueError, OverflowError):
        review.gap("unsupported_rfc3339_time", source)
        return None
    if not same:
        review.conflict(reason, source)
    return same


def refused_retries(changes):
    """Recognize later refusals of a previously accepted command in source order."""
    if len(changes) < 2:
        return []
    first = changes[0].value
    if first.get("accepted") is not True or first.get("code") != "OK" or first.get("role") != "agent":
        return []
    previous = first
    for row in changes[1:]:
        entry = row.value
        if (entry.get("accepted") is not False or entry.get("new") is not None or entry.get("old") is not None
                or entry.get("actor") != first.get("actor") or entry.get("role") != first["role"]
                or entry.get("tag") != first.get("tag")
                or entry.get("code") not in REFUSAL_CODES
                or (entry["code"] != "DECISION_USED" and entry.get("reason") != "replayed approval")
                or type(entry.get("time_ms")) is not int or type(previous.get("time_ms")) is not int
                or entry["time_ms"] < previous["time_ms"]):
            return []
        if "seq" in entry or "seq" in previous:
            if type(entry.get("seq")) is not int or type(previous.get("seq")) is not int or entry["seq"] <= previous["seq"]:
                return []
        previous = entry
    return changes[1:]


def retries_by_write(logged):
    retries = {}
    for index, group in logged.items():
        later = refused_retries(group)
        if later:
            retries[index] = later
    return retries


def compare_command_records(decision, outcome, logged, observed, modern, log_complete, profile, review):
    """Check the log against the receipt even when no authorization plan can be reconstructed."""
    if outcome is None:
        return
    fields = [("tag", "tag"), ("new", "read_back"), ("accepted", "accepted"), ("code", "code"), ("time_ms", "time_ms")]
    if modern:
        fields.append(("requested", "requested"))
    for index in sorted(logged.keys() & observed.keys()):
        changes, writes = logged[index], observed[index]
        sources = [r.source for r in changes] + [outcome.source]
        shared = [(a, b) for a, b in fields if all(a in r.value for r in changes) and all(b in w for w in writes)]
        if len(shared) != len(fields):
            review.gap("command_record_field_unavailable", *sources)
        history = [profile.jcs([r.value[a] for a, _ in shared]) for r in changes]
        receipts = [profile.jcs([w[b] for _, b in shared]) for w in writes]
        if (log_complete and history != receipts) or Counter(history) - Counter(receipts):
            review.conflict("outcome_write_differs_from_change_log", *sources)
    if not log_complete:
        return
    all_rows = [(r, i) for i, group in logged.items() for r in group]
    order = [i for _, i in sorted(all_rows, key=lambda pair: pair[0].source["line"])]
    noted = [w["index"] for w in outcome.value["writes"]]
    sources = [decision.source, outcome.source, *(r.source for r, _ in all_rows)]
    if Counter(order) == Counter(noted) and order != noted:
        review.conflict("outcome_write_order_differs_from_change_log", *sources)
    if observed.keys() != logged.keys():
        review.conflict("outcome_and_change_log_list_different_writes", *sources)
    times = [r.value.get("time_ms") for r, _ in all_rows] or [decision.value.get("time_ms")]
    if not all(type(t) is int for t in [*times, outcome.value.get("time_ms")]):
        review.gap("command_completion_time_unavailable", *sources)
    elif outcome.value["time_ms"] != max(times):
        review.conflict("outcome_time_differs_from_logged_step", *sources)


def compare_logged_plan(decision, logged, binding, modern, authorized, profile, review):
    """The decision and each readable command row have a meaning even without an outcome receipt."""
    dec = decision.value
    for index, changes in logged.items():
        sources = [decision.source, *(row.source for row in changes)]
        if index >= len(authorized):
            review.conflict("write_not_authorized", *sources)
            continue
        tag, value = authorized[index][:2]
        for change in changes:
            entry = change.value
            if "tag" not in entry or "actor" not in entry:
                review.problem("evidence_mapping", "change log lacks its target or actor", change.source)
            if (("tag" in entry and entry["tag"] != tag)
                    or ("actor" in entry and entry["actor"] != dec["principal"])):
                review.conflict("logged_target_or_actor_differs", decision.source, change.source)
            if entry.get("accepted") is True:
                if "role" not in entry:
                    review.gap("accepted_command_role_unavailable", change.source)
                elif entry["role"] != "agent":
                    review.conflict("accepted_command_role_differs_from_decision", decision.source, change.source)
            if type(entry.get("accepted")) is not bool or type(entry.get("time_ms")) is not int:
                review.problem("evidence_mapping", "invalid change acknowledgment or time", change.source)
            if modern:
                if type(entry.get("write_index")) is not int or entry["write_index"] != index:
                    review.conflict("logged_write_index_differs_from_reference", decision.source, change.source)
                if entry.get("action_binding") != binding:
                    review.conflict("logged_action_binding_differs", decision.source, change.source)
                if "requested" not in entry or profile.jcs(entry["requested"]) != profile.jcs(value):
                    review.conflict("logged_request_differs_from_authorization", decision.source, change.source)
            if entry.get("accepted") is True:
                if "new" not in entry:
                    review.gap("accepted_command_read_back_unavailable", change.source)
                elif profile.jcs(entry["new"]) != profile.jcs(value):
                    review.conflict("logged_read_back_differs_from_authorization", decision.source, change.source)


def check_send_window(decision, changes, writes, approved, complete, review, known_refusals=()):
    """Use an identified send, never a later confirmation, to check the nominal authority window."""
    dec = decision.value
    pending = [r for r in changes if r.value.get("code") == "PENDING"]
    if pending:
        if len(pending) != 1 or not dec.get("pending_ref") or pending[0].value.get("decision_ref") != dec["pending_ref"]:
            return
        sent = pending[0]
        # An incomplete change stream can omit another attempt. Require the outcome
        # to identify the same unique pending send before using its timestamp.
        reported = [w for w in writes if w.get("code") == "PENDING"]
        if not complete and not (len(reported) == 1 and reported[0].get("time_ms") == sent.value.get("time_ms")
                                 and reported[0].get("tag") == sent.value.get("tag")):
            return
    elif (complete and changes and changes[0].value.get("code") == "OK"
          and len(changes) == 1 + len(known_refusals)
          and not dec.get("was_unknown") and not dec.get("pending_ref")):
        sent = changes[0]
    else:
        return
    if approved:
        start = (dec.get("trace") or {}).get("checked_at_ms")
        end = start + 30_000 if type(start) is int else None
    else:
        start = dec.get("time_ms")
        end = dec.get("expires_at_ms")
        if end is None:
            end = start
    when = sent.value.get("time_ms")
    if all(type(v) is int for v in (start, end, when)) and not start <= when <= end:
        review.conflict("write_outside_recorded_authorization_window", decision.source, sent.source)


def compare_writes(decision, outcome, logged, binding, modern, log_supplied, profile, review, *,
                   retries=None, approved_plan=None):
    """Join by decision and write index; agreement of the two receipt hashes alone is insufficient."""
    dec = decision.value
    authorized = approved_plan if approved_plan is not None else dec["writes"]
    compare_logged_plan(decision, logged, binding, modern, authorized, profile, review)
    observed = index_outcome_writes(outcome) if outcome is not None else {}
    if retries is None:
        retries = retries_by_write(logged)
    pending = set()
    incomplete_history = set()
    compare_command_records(decision, outcome, logged, observed, modern, log_supplied, profile, review)

    for index in sorted(logged.keys() | observed.keys()):
        changes, writes = logged.get(index, []), observed.get(index, [])
        sources = [decision.source, *(r.source for r in changes)]
        if outcome is not None:
            sources.append(outcome.source)
        successes = max(sum(r.value.get("accepted") is True for r in changes),
                        sum(w["accepted"] for w in writes))
        if successes > 1:
            review.conflict("duplicate_write_index", *sources)
        delayed = (any(r.value.get("code") in ("PENDING", "TIMEOUT") for r in changes)
                   or any(w.get("code") in ("PENDING", "TIMEOUT") for w in writes))
        if delayed:
            pending.add(index)
            review.gap("pending_write_history_not_assessed", dict(decision.source, write_index=index), *sources[1:])
        elif index not in retries and successes <= 1 and (len(changes) > 1 or len(writes) > 1):
            incomplete_history.add(index)
            review.gap("command_attempts_not_uniquely_linked", *sources)
        if successes:
            check_send_window(decision, changes, writes, approved_plan is not None, log_supplied, review, retries.get(index, ()))
        if index >= len(authorized):
            if not changes:
                review.conflict("write_not_authorized", *sources)
            continue
        tag, value = authorized[index][:2]
        for write in writes:
            acknowledgment(write, "read_back", outcome.source, review)
            if write["tag"] != tag or profile.jcs(write["requested"]) != profile.jcs(value):
                review.conflict("outcome_write_differs_from_authorization", decision.source, outcome.source)
            if write["accepted"] and profile.jcs(write["read_back"]) != profile.jcs(value):
                review.conflict("outcome_read_back_differs_from_authorization", decision.source, outcome.source)
            check_time(write.get("time_utc"), instant(profile, write["time_ms"]), outcome.source,
                       "outcome_write_clock_disagrees", review)
    if outcome is not None:
        status = outcome.value["outcome"]
        primary = {i: group[:1] if i in retries else group for i, group in observed.items()
                   if i not in pending and i not in incomplete_history}
        if status == "APPLIED":
            settled = [w for group in primary.values() for w in group]
            incomplete = ((set(observed) != set(range(len(authorized))))
                          or any(not w["accepted"] for w in settled))
            if incomplete:
                if dec.get("was_unknown") or any(w.get("code") == "TIMEOUT" for w in settled):
                    review.gap("confirmation_after_unresolved_command_not_established", decision.source, outcome.source)
                else:
                    review.conflict("applied_writes_not_fully_acknowledged", decision.source, outcome.source)
        if status == "NOT_EXECUTED" and observed:
            review.conflict("unexecuted_step_has_command_writes", decision.source, outcome.source)
        if status == "REJECTED" and observed and not dec.get("was_unknown"):
            last_index = max(observed)
            if (set(observed) != set(range(len(observed))) or
                    any(w["accepted"] != (i < last_index) for i, group in primary.items() for w in group)):
                review.conflict("rejected_step_command_sequence_disagrees", decision.source, outcome.source)
    return pending | incomplete_history


def assess_human_rejection(decision, outcome, logged, approved, modern, log_supplied, review, item):
    """Check ADC's recorded human refusal and absence of execution for this decision."""
    dec = decision.value
    trace = dec.get("trace")
    rejections = trace.get("rejections") if isinstance(trace, dict) else None
    item["receipt_assessment_scope"] = "source_only_unresolved_rejection"
    if not (isinstance(rejections, list) and len(rejections) == 1 and isinstance(rejections[0], dict)):
        review.gap("human_rejection_record_unavailable", decision.source)
        return
    event = rejections[0]
    actor, reason, at = event.get("by"), event.get("why"), event.get("at_ms")
    if not all(isinstance(value, str) and value.strip() for value in (actor, reason)):
        review.gap("human_rejection_actor_or_reason_unavailable", decision.source)
        return
    before = (len(review.conflicts), len(review.gaps))
    if dec.get("outcome") != "REJECTED":
        review.conflict("human_rejection_disagrees_with_status", decision.source)
    detail = dec.get("outcome_detail")
    if not detail:
        review.gap("human_rejection_detail_unavailable", decision.source)
    elif detail != f"rejected by {actor}: {reason}":
        review.conflict("human_rejection_disagrees_with_detail", decision.source)
    start, finish = dec.get("time_ms"), trace.get("finished_at_ms")
    if not all(type(value) is int for value in (start, at, finish)):
        review.gap("human_rejection_time_unavailable", decision.source)
    elif at < start or at != finish:
        review.conflict("human_rejection_disagrees_with_decision_time", decision.source)

    changes = [r for history in (logged, approved or {}) for group in history.values() for r in group]
    accepted = [r.source for r in changes if r.value.get("accepted") is True]
    if accepted:
        review.conflict("human_rejection_has_accepted_command", decision.source, *accepted)
        return
    writes = index_outcome_writes(outcome) if outcome else {}
    if any(w["accepted"] for group in writes.values() for w in group):
        review.conflict("human_rejection_has_accepted_command", decision.source, outcome.source)
    elif changes or writes or dec.get("was_unknown"):
        review.gap("human_rejection_command_history_unresolved", decision.source,
                   *(r.source for r in changes), *([outcome.source] if outcome else []))
    elif not (modern and outcome and log_supplied):
        review.gap("human_rejection_needs_outcome_and_command_log", decision.source)
    elif (before == (len(review.conflicts), len(review.gaps)) and outcome.value.get("outcome") == "REJECTED"
          and outcome.value.get("detail") == detail):
        item["receipt_assessment_scope"] = "source_only_human_rejection"


def check_approval_witness(decision, approved, locations, review, item):
    """Check statements about who approved and when, even if the approved writes are missing."""
    dec = decision.value
    trace = dec.get("trace") or {}
    if not isinstance(trace, dict):
        review.gap("approval_witness_or_time_unavailable", *locations)
        return
    events = trace.get("approvals")
    if (not isinstance(events, list) or not events or not all(isinstance(e, dict) and
            isinstance(e.get("by"), str) and e["by"] and type(e.get("at_ms")) is int for e in events)
            or type(trace.get("checked_at_ms")) is not int):
        review.gap("approval_witness_or_time_unavailable", *locations)
    elif max(e["at_ms"] for e in events) > trace["checked_at_ms"]:
        review.conflict("approval_check_precedes_its_approver", decision.source)
    else:
        actors = [e["by"] for e in events]
        if dec.get("principal") in actors:
            item.setdefault("gate_findings", {})["proposer_listed_as_approver"] = dec["principal"]
            review.gap("independent_approver_not_established", decision.source)
        required, reported = dec.get("required_approvers"), dec.get("approvers")
        if not isinstance(reported, list) or type(required) is not int or required < 0:
            review.gap("approval_population_unavailable", *locations)
        elif actors != reported or len(set(actors)) != len(actors):
            review.conflict("recorded_approvers_differ_from_approval_history", decision.source)
        elif len(actors) < required and any(r.value.get("accepted") for g in approved.values() for r in g):
            review.conflict("accepted_write_before_required_approvals", *locations)
    if trace.get("mandate_at_check") is False and any(r.value.get("accepted") for g in approved.values() for r in g):
        review.conflict("approved_write_after_recorded_mandate_refusal", *locations)
    if dec.get("was_unknown") or dec.get("outcome") not in ("APPLIED", "REJECTED"):
        review.gap("approval_execution_lifecycle_unresolved", *locations)


def assess_approval(decision, outcome, direct, approved, binding, modern, log_complete, profile, review, item):
    """Relate the recorded approval plan and command; the original VERIFY is not an ALLOW receipt."""
    dec = decision.value
    item["receipt_assessment_scope"] = "source_only_approval"
    locations = [decision.source, *item.get("approval_change_log", [])]
    if outcome:
        locations.append(outcome.source)
    check_approval_witness(decision, approved, locations, review, item)
    plan = dec.get("approved_writes")
    if not isinstance(plan, list) or not all(isinstance(w, list) and len(w) >= 2 and isinstance(w[0], str) for w in plan):
        review.gap("approval_write_plan_unavailable", *locations)
        # Even an unknown plan cannot change the named actor or a recorded nonexecution.
        for group in approved.values():
            for row in group:
                if row.value.get("actor") != dec.get("principal") or row.value.get("role") != "agent":
                    review.conflict("approved_write_actor_differs", decision.source, row.source)
                if row.value.get("accepted") is True and dec.get("outcome") == "NOT_EXECUTED":
                    review.conflict("unexecuted_step_has_command_writes", decision.source, row.source)
        if outcome and outcome.value.get("writes") and not direct:
            compare_command_records(decision, outcome, approved, index_outcome_writes(outcome), modern,
                                    log_complete, profile, review)
        return
    if direct:
        review.gap("mixed_direct_and_approved_attempts", *locations)
        compare_writes(decision, None, direct, binding, modern, log_complete, profile, review)
    # Without a reported post-approval row population, older emitters use literal
    # references only. Still compare the approval plan with the qualified log rows.
    comparable = outcome if outcome and not direct and (outcome.value.get("writes") or not approved) else None
    if comparable is None:
        review.gap("approval_outcome_row_coverage_unestablished", *locations)
    compare_writes(decision, comparable, approved, binding, modern, log_complete, profile, review, approved_plan=plan)


def assess_operation(decision, outcome, logged, manifest, run, modern, log_supplied, profile, api, review,
                     outcome_refs_known=True, approved=None, pending_assessments=None):
    dec = decision.value
    initial_conflicts = len(review.conflicts)
    # A missing counterpart is known from the reference index, even if another
    # field in this decision cannot be used for receipt assessment.
    if modern and outcome is None and outcome_refs_known:
        review.conflict("modern_decision_missing_outcome", dict(decision.source, decision_ref=dec["decision_ref"]))
    retries = retries_by_write(logged)
    item = {"decision_ref": dec["decision_ref"], "proposal_id": dec["proposal_id"], "decision": decision.source,
            "outcome": outcome.source if outcome else None, "change_log": [r.source for group in logged.values() for r in group],
            "gate_findings": gate_findings(dec), "receipt_assessment": None}
    review.operations.append(item)
    if retries:
        item["refused_retries"] = [
            {"write_index": index, "source": r.source, "code": r.value["code"], "time_ms": r.value["time_ms"]}
            for index, group in retries.items() for r in group]
    verdict = dec["verdict"]
    status = dec.get("outcome")
    if approved:
        item["approval_change_log"] = [r.source for group in approved.values() for r in group]
    outcome_time_supported = True
    need(isinstance(dec.get("writes"), list), "decision writes must be an array")
    digest = profile.record_binding(dec)
    if modern and dec.get("action_binding") != digest:
        review.conflict("decision_binding_differs_from_declared_step", decision.source)
    if verdict in ("DENY", "ABSTAIN") and (dec["writes"] or logged or status != "NOT_EXECUTED"):
        review.conflict("refused_decision_reports_execution_or_writes", decision.source)
    trace = dec.get("trace")
    detail = dec.get("outcome_detail")
    rejection = verdict == "VERIFY" and (
        (isinstance(trace, dict) and bool(trace.get("rejections")))
        or (status == "REJECTED" and not approved and "approved_writes" not in dec
            and isinstance(detail, str) and detail.startswith("rejected by ")))
    supported_outcome = (outcome is not None and outcome.value.get("schema") == profile.RECEIPT_SCHEMA
                         and outcome.value.get("simulated") is True)
    if rejection:
        assess_human_rejection(decision, outcome if supported_outcome else None, logged, approved,
                              modern, log_supplied, review, item)
    unreadable_outcome = outcome is None and not outcome_refs_known
    unknown_outcome = outcome is not None and not supported_outcome
    if unreadable_outcome or unknown_outcome:
        if unreadable_outcome:
            review.gap("outcome_unavailable_from_partially_parsed_stream", decision.source)
        else:
            review.gap("outside_supported_outcome_receipt_profile", outcome.source)
        item["receipt_assessment_scope"] = "unavailable_outcome_record"
        if approved:
            assess_approval(decision, None, logged, approved, digest, modern, log_supplied, profile, review, item)
        else:
            compare_writes(decision, None, logged, digest, modern, log_supplied, profile, review, retries=retries)
        return
    if outcome is None:
        if not modern:
            review.gap("outcome_receipt_not_supplied", decision.source)
    else:
        out = outcome.value
        if out.get("issuer") != profile.ISSUER:
            review.gap("unrecognized_simulator_outcome_issuer", outcome.source)
        if "action_binding" in out and out["action_binding"] != digest:
            review.conflict("outcome_action_binding_differs", decision.source, outcome.source)
        if not isinstance(out.get("proposal_id"), str) or not out["proposal_id"]:
            review.problem("evidence_mapping", "outcome lacks a proposal identity", outcome.source)
        elif out["proposal_id"] != dec["proposal_id"]:
            review.conflict("outcome_proposal_differs", decision.source, outcome.source)
        if "outcome" not in out:
            review.problem("evidence_mapping", "outcome lacks its status", outcome.source)
        elif out["outcome"] != status or out.get("detail", "") != dec.get("outcome_detail", ""):
            review.conflict("reported_outcomes_disagree", decision.source, outcome.source)
        try:
            outcome_time_supported = check_time(out.get("time_utc"), instant(profile, out["time_ms"]), outcome.source,
                                                "outcome_clock_disagrees", review) is not None
        except RECORD_ERRORS as exc:
            review.problem("evidence_mapping", exc, outcome.source)
            outcome_time_supported = False
    if approved or (verdict == "VERIFY" and "approved_writes" in dec):
        if not rejection:
            assess_approval(decision, outcome, logged, approved or {}, digest, modern, log_supplied,
                            profile, review, item)
        return
    pending = compare_writes(decision, outcome, logged, digest, modern, log_supplied, profile, review,
                             retries=retries)
    if outcome is not None:
        descriptor(outcome.value["action_binding"])
    if rejection:
        return
    if dec.get("was_unknown") and not pending:
        review.gap("original_command_confirmation_unresolved", decision.source, *([outcome.source] if outcome else []))
    if pending or dec.get("was_unknown"):
        item["receipt_assessment_scope"] = "source_only_unresolved_write_history"
        return

    if verdict == "VERIFY" and status == "REJECTED":
        # ADC can reject at its own pre-write check after the human has approved.
        # The terminal status alone cannot identify who stopped the operation.
        checked = isinstance(trace, dict) and type(trace.get("checked_at_ms")) is int
        reason = "approval_recheck_rejection_not_assessed" if checked else "verify_rejection_cause_unresolved"
        item["receipt_assessment_scope"] = "source_only_unresolved_verify_rejection"
        review.gap(reason, decision.source, *([outcome.source] if outcome else []))
        return

    # Source consistency of a refusal has no executed admission to project. Keep
    # the source verdict visible and do not invent an ALLOW receipt for the API.
    if verdict in ("DENY", "ABSTAIN", "VERIFY", "ALLOW") and status == "NOT_EXECUTED":
        item["receipt_assessment_scope"] = "source_only_no_execution"
        return
    if verdict != "ALLOW" or status not in ("APPLIED", "REJECTED"):
        item["receipt_assessment_scope"] = "source_only_unsupported_lifecycle"
        review.gap("outside_supported_execution_lifecycle", decision.source)
        return
    if outcome and outcome.value["outcome"] not in ("APPLIED", "REJECTED"):
        item["receipt_assessment_scope"] = "incompatible_reported_outcome"
        return
    if not outcome_time_supported:
        item["receipt_assessment_scope"] = "unsupported_outcome_time"
        return
    if run is None:
        review.gap("receipt_projection_context_unavailable", decision.source, {"file": "manifest.json"})
        item["receipt_assessment_scope"] = "source_only_projection_context_unavailable"
        return
    adm = admission(decision, manifest, run, profile)
    completed_ms = None
    if retries and outcome:
        if (not log_supplied or dec.get("was_unknown") or len(review.conflicts) != initial_conflicts):
            item["receipt_assessment_scope"] = "source_only_unresolved_execution_time"
            review.gap("original_execution_time_unconfirmed", decision.source, outcome.source)
            return
        # ADC dates the receipt at the last logged attempt. A later refusal has
        # no side effect and does not extend the original synchronous operation.
        completed_ms = max(group[0].value["time_ms"] for group in logged.values())
        basis = "last_original_command_acknowledgment"
        trace = dec.get("trace")
        if isinstance(trace, dict) and "finished_at_ms" in trace:
            reported = trace["finished_at_ms"]
            need(type(reported) is int, "invalid decision finish time")
            if not completed_ms <= reported <= outcome.value["time_ms"]:
                review.conflict("decision_finish_outside_command_history", decision.source, outcome.source)
                return
            completed_ms, basis = reported, "decision_trace_finish"
        item["execution_timing"] = {"finished_at_ms": completed_ms, "basis": basis,
                                    "outcome_recorded_at_ms": outcome.value["time_ms"]}
    result_receipt = post(outcome, adm, run, profile, completed_ms) if outcome else None
    item["derived_receipts"] = {"admission": adm, "post_execution": result_receipt}
    inputs = (item, len(review.conflicts) > initial_conflicts)
    if pending_assessments is None:
        assess_derived(*inputs, api, review)
    else:
        pending_assessments.append(inputs)


def assess_derived(item, source_conflict, api, review):
    receipts = item["derived_receipts"]
    sources = [item["decision"]] + ([item["outcome"]] if item["outcome"] else [])
    outcome = receipts["post_execution"]
    try:
        report = api.assess_receipts(wire(receipts["admission"]), wire(outcome) if outcome is not None else None,
                                     requested_checks=("receipt_linkage",))
    except Exception as exc:
        if callable(getattr(exc, "as_dict", None)):
            item["receipt_assessment"] = exc.as_dict()
        review.problem("verifier_execution", exc, {"component": "receipt_assessment"}, *sources)
        if isinstance(exc, CaseTimeout) or getattr(exc, "code", None) == "WORKER_TIMEOUT":
            return False
        return True
    item["receipt_assessment"] = report
    invocation = report.get("invocation") if isinstance(report, dict) else None
    if not isinstance(invocation, dict) or invocation.get("status") != "returned":
        review.problem("verifier_execution", "receipt evaluator failed to return", *sources)
        return True
    native = report.get("native_result")
    if (not isinstance(native, dict) or native.get("record_linkage") not in ("matched", "mismatch", "not_assessed")
            or not isinstance(native.get("not_checked"), list) or not all(isinstance(k, str) for k in native["not_checked"])):
        review.problem("verifier_execution", "receipt evaluator returned an invalid native result", *sources)
        return True
    review.unchecked.update("receipt_pair:" + group for group in native["not_checked"])
    if native["record_linkage"] == "not_assessed" and outcome is not None:
        review.gap("receipt_pair_not_assessed", *sources)
    elif native["record_linkage"] == "mismatch" and not source_conflict:
        review.gap("native_mismatch_requires_source_interpretation", *sources)
    return True


def finish(review, native):
    # A verifier failure must be resolved before asking the submitter to correct evidence.
    # Keep every error and preserve observation order within each kind.
    review.errors.sort(key=lambda problem: problem["kind"] != "verifier_execution")
    returned = [op["receipt_assessment"] for op in review.operations if isinstance(op.get("receipt_assessment"), dict)
                and isinstance(op["receipt_assessment"].get("invocation"), dict)
                and op["receipt_assessment"]["invocation"].get("status") == "returned"]
    native["receipt_api_calls_returned"] = len(returned)
    native["source_only_operations"] = sum(op.get("receipt_assessment_scope", "").startswith("source_only_")
                                           for op in review.operations)
    native["receipt_pair_results"] = dict(Counter(r["native_result"]["record_linkage"] for r in returned
        if isinstance(r.get("native_result"), dict) and isinstance(r["native_result"].get("record_linkage"), str)))
    result = {"native": native, "not_checked": sorted(review.unchecked)}
    if review.conflicts:
        result.update(verdict="inconsistent", native_outcome="contradictory", detail=review.conflicts[0]["kind"])
    elif review.errors:
        first = review.errors[0]
        result["error"] = {"kind": first["kind"], "detail": first["detail"]}
    elif review.gaps:
        result.update(verdict="cannot_tell", native_outcome="not_assessed", detail=review.gaps[0]["kind"])
    else:
        if native["receipt_api_calls_returned"]:
            result.update(verdict="consistent", native_outcome="matched",
                          detail="The submitted records agree. VATE matched receipt pairs derived locally "
                                 "from ADC's decision and outcome records.")
        else:
            result.update(verdict="consistent", native_outcome="source_records_consistent",
                          detail="The submitted records agree. No execution receipt pair was assessed.")
    return result


def evaluate(path, *, profile=adc_profile, api=None):
    review = Review()
    manifest, manifest_hash, files = snapshot(path)
    native = {"profile": "vate-adc-recipient-verifier/2", "manifest_sha256": manifest_hash,
              "manifest_members_verified": 0, "operations": review.operations,
              "record_conflicts": review.conflicts, "missing_or_unsupported": review.gaps,
              "processing_errors": review.errors}
    native["projection_rules"] = {
        "derived_input_encoding": "UTF-8, sorted keys, compact separators, ASCII escapes, Python json number spelling",
        "adapter_supplied": {
            "admission": ["receipt_id", "proof", "verifier", "policy", "subject.runtime",
                          "request.constraints.tool_allowlist", "decision.reason_codes"],
            "post_execution": ["receipt_id", "proof", "issuer", "admission", "execution.runtime",
                               "result.side_effects[].tool", "result.policy_violations"],
        },
        "transaction_id": "local run identity plus the proposal ID from each respective ADC source",
        "action_binding": "recomputed from the decision; the outcome independently supplies its reported binding",
        "expires_at": "recorded expiry, or the decision instant when the source omits the expiry or supplies null",
        "output_hash": "SHA-256 of the adapter's JSON encoding of the source outcome record",
    }
    # Complete inventory and companion integrity checks before interpreting the records.
    if EXECUTION in files:
        bound = execution_binding(manifest_hash, files)
        native["execution_record"] = {"file": EXECUTION, "sha256": sha(files[EXECUTION]), "bound_files": bound}
        if bound is None:
            review.gap("unsupported_execution_record_schema", {"file": EXECUTION})
    try:
        if "schema_version" in manifest and (type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1):
            review.gap("unsupported_adc_manifest_schema", {"file": "manifest.json"})
            return finish(review, native)
        if "files" not in manifest:
            review.gap("manifest_file_inventory_unavailable", {"file": "manifest.json", "sha256": manifest_hash})
            return finish(review, native)
        native["manifest_members_verified"] = len(manifest["files"])
        native["source_files"] = {name: sha(raw) for name, raw in sorted(files.items())}
        if "schema_version" not in manifest:
            review.gap("manifest_schema_version_unavailable", {"file": "manifest.json", "sha256": manifest_hash})
            return finish(review, native)
        fields = sorted(REQUIRED_FIELDS - manifest.keys())
        members = sorted(REQUIRED_FILES - manifest["files"].keys())
        if fields or members:
            # Schema-1 completeness and identity of the listed bytes are separate claims.
            review.gap("schema_1_required_evidence_missing", {"file": "manifest.json", "sha256": manifest_hash,
                       "missing_fields": fields, "unlisted_required": members})
        with record_inputs({"file": "manifest.json", "sha256": manifest_hash}):
            compare_identity(manifest, review)
        review.time_left()
        assess_snapshot(manifest, files, profile, api, review, native)
    except RuntimeError as exc:
        review.problem("verifier_execution", exc, {"component": "case_assessment", "manifest_sha256": manifest_hash})
    except RECORD_ERRORS as exc:
        review.problem("evidence_mapping", exc, {"check": "record_assessment", "manifest_sha256": manifest_hash})
    return finish(review, native)


def assess_snapshot(manifest, files, profile, api, review, native):
    if api is None:
        api = CaseReceiptAssessor(None, review)
    manifest_hash = native["manifest_sha256"]
    modern = "records" in manifest
    supported_receipts = True
    if modern:
        fmt = manifest["records"]
        supported_binding = isinstance(fmt, dict) and fmt.get("action_binding") == profile.BINDING_PROFILE
        supported_receipts = (isinstance(fmt, dict) and fmt.get("outcome_receipt") == profile.RECEIPT_SCHEMA
                              and fmt.get("signed") is False)
        if not (supported_binding and supported_receipts):
            review.gap("unsupported_adc_records_profile", {"file": "manifest.json"})
        if not supported_binding:
            # Command acknowledgments are part of the base change log, including
            # bundles made before versioned action bindings were added.
            base_rows = rows(files, "change_log.jsonl", lambda exc: review.problem("evidence_mapping", exc))
            check_sequences(base_rows, review)
            for change in base_rows:
                try:
                    acknowledgment(change.value, "new", change.source, review)
                except MappingError as exc:
                    review.problem("evidence_mapping", exc, change.source)
            return
        check_time(manifest.get("time_anchor_utc"), profile.TIME_ANCHOR_UTC, {"file": "manifest.json"},
                   "declared_time_anchor_differs_from_profile", review)
        if supported_receipts and "outcomes.jsonl" not in files:
            review.conflict("manifest_claims_an_absent_outcome_stream", {"file": "manifest.json"})
    else:
        review.gap("versioned_outcome_evidence_not_declared", {"file": "manifest.json"})
    for name in sorted(set(files) - FILES - {EXECUTION, CORRELATION}):
        review.gap("unassessed_bundle_member", {"file": name, "sha256": sha(files[name])})
    for name in sorted(set(manifest.get("execution_specific", [])) - {CORRELATION}):
        review.gap("unassessed_execution_specific_member", {"file": name, "sha256": sha(files[name])})
    complete = dict(files)

    def incomplete(exc):
        complete.pop(exc.sources[0]["file"], None)
        review.problem("evidence_mapping", exc)

    dec_rows = rows(files, "decisions.jsonl", incomplete)
    out_rows = rows(files, "outcomes.jsonl", incomplete) if supported_receipts else []
    change_rows = rows(files, "change_log.jsonl", incomplete)
    native["record_counts"] = {"decisions": len(dec_rows), "outcomes": len(out_rows), "change_log": len(change_rows)}
    decided = [r for r in dec_rows if r.value.get("verdict") is not None]
    decisions = index_records(decided, "decision", review, complete)
    for row in dec_rows:
        if "verdict" not in row.value:
            complete.pop("decisions.jsonl", None)
            review.problem("evidence_mapping", "decision record omits its verdict field", row.source)
        elif row.value["verdict"] is None:
            review.gap("proposal_without_gate_decision", row.source)
    if not supported_receipts:
        complete.pop("outcomes.jsonl", None)
    outcomes = index_records(out_rows, "outcome", review, complete)
    # A count shortfall limits coverage. It does not hide which references occur
    # in the submitted files when every row and its reference could be read.
    decision_refs_known = "decisions.jsonl" in complete
    outcome_refs_known = supported_receipts and ("outcomes.jsonl" not in files or "outcomes.jsonl" in complete)
    if modern and supported_receipts:
        check_population(manifest, files, complete, len(decided), len(out_rows), len(change_rows), review, native)
    for change in change_rows:
        try:
            acknowledgment(change.value, "new", change.source, review)
        except MappingError as exc:
            review.problem("evidence_mapping", exc, change.source)
    with record_inputs({"file": "change_log.jsonl"}):
        changes = index_changes(change_rows, review, complete)
    if files.keys() != complete.keys():
        native["incomplete_streams"] = sorted(files.keys() - complete.keys())
    if CORRELATION in files:
        check_correlation(files, dec_rows, "decisions.jsonl" in complete, review)
    check_unbound_writes(files, change_rows, review)
    # Older and newer receipt writers differ on inclusion of qualified writes.
    # Keep a qualified group separate and prefer a literal decision if one exists.
    approvals = {}
    for ref in decisions:
        qualified = ref + "+approved"
        if decisions[ref].value.get("verdict") == "VERIFY" and qualified in changes and qualified not in decisions:
            approvals[ref] = changes.pop(qualified)
    if not decisions:
        review.gap("no_recorded_decisions_to_assess", {"file": "decisions.jsonl"})
    # These contradictions can be established before the first worker is started.
    for ref, out in outcomes.items():
        if ref not in decisions and decision_refs_known:
            review.conflict("outcome_references_absent_decision",
                            dict(out.source, decision_ref=ref, proposal_id=out.value.get("proposal_id")))
    for ref, entries in changes.items():
        if ref not in decisions and decision_refs_known:
            for group in entries.values():
                for entry in group:
                    review.conflict("change_references_absent_decision", entry.source)
    run = run_id(manifest)
    pending_assessments = []
    for ref, dec in decisions.items():
        out = outcomes.get(ref)
        sources = [dec.source] + ([out.source] if out else [])
        try:
            review.time_left()
            assess_operation(dec, out, changes.get(ref, {}), manifest, run, modern,
                             "change_log.jsonl" in complete, profile, api, review,
                             outcome_refs_known, approvals.get(ref), pending_assessments)
        except RuntimeError as exc:
            review.problem("verifier_execution", exc, {"component": "receipt_assessment"}, *sources)
            if isinstance(exc, CaseTimeout) or getattr(exc, "code", None) == "WORKER_TIMEOUT":
                return
        except RECORD_ERRORS as exc:
            review.problem("evidence_mapping", exc, *sources)
    review.time_left()
    try:
        compare_auxiliary(complete, manifest, dec_rows, change_rows, review)
    except RECORD_ERRORS as exc:
        review.problem("evidence_mapping", exc, {"check": "auxiliary_records", "manifest_sha256": manifest_hash})
    review.time_left()
    try:
        check_traces(complete, manifest, dec_rows, change_rows, profile, review, native)
    except RuntimeError as exc:
        review.problem("verifier_execution", exc, {"component": "trace_record_comparison", "file": TRACE_FILE})
    except RECORD_ERRORS as exc:
        review.problem("evidence_mapping", exc, {"file": TRACE_FILE})
    else:
        review.time_left()
    for item, source_conflict in pending_assessments:
        if not assess_derived(item, source_conflict, api, review):
            review.unchecked.add("remaining_receipt_assessments_after_timeout")
            break



def error(kind, detail, sources=()):
    return {"error": {"kind": kind, "detail": detail}, "native": {"stage": kind, "detail": detail, "sources": list(sources)},
            "not_checked": ["complete_bundle_semantic_assessment"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--adc-root", type=Path, help=argparse.SUPPRESS)
    mode.add_argument("--expand-native", type=Path, help="restore a saved per-case native JSON file")
    parser.add_argument("--adc-python", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--evidence-dir", type=Path, help="trusted artifact directory for native evidence larger than a card")
    args = parser.parse_args()
    if args.expand_native:
        try:
            value = expand(parse(args.expand_native.read_bytes()), args.evidence_dir)
            sys.stdout.buffer.write(wire(value) + b"\n")
        except (ValueError, OSError, zlib.error) as exc:
            parser.exit(1, f"could not expand native evidence: {exc}\n")
        return
    try:
        raw = sys.stdin.buffer.read(16385)
        need(len(raw) <= 16384, "ADC request exceeds 16 KiB")
        req = parse(raw)
        need(isinstance(req, dict) and req.get("schema") == "adc-verify-request/1", "unsupported request")
        path = Path(text(req["bundle"], "bundle path")).absolute()
        if args.evidence_dir is not None:
            need(not args.evidence_dir.resolve().is_relative_to(path.resolve()),
                 "the artifact directory must be outside the submitted bundle")
        result = evaluate(path)
    except IntegrityError as exc:
        result = error("bundle_integrity", str(exc))
        result["native"]["evidence"] = exc.evidence
        if "manifest_sha256" in exc.evidence:
            result["native"]["manifest_sha256"] = exc.evidence["manifest_sha256"]
    except RuntimeError as exc:
        result = error("verifier_execution", str(exc)[:500])
    except (MappingError, OSError, KeyError, TypeError, IndexError, ValueError, ArithmeticError) as exc:
        result = error("evidence_mapping", f"{type(exc).__name__}: {str(exc)[:400]}", getattr(exc, "sources", []))
    result["verifier_version"] = adapter_identity()
    result["native"]["verifier_version"] = result["verifier_version"]
    result = retain(result, args.evidence_dir)
    sys.stdout.buffer.write(wire(result) + b"\n")


if __name__ == "__main__":
    main()

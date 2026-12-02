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
from adc_bundle import CORRELATION, EXECUTION, RECORD_ERRORS, CaseTimeout, IntegrityError, MappingError, execution_binding, need, parse, record_inputs, rows, sha, snapshot, wire
from adc_aux import compare_auxiliary, compare_identity
from adc_criteria import CATALOG_CHECK_FAILED
from adc_projection import ADC_RECORDS_SHA256, ADC_REFERENCE_COMMIT, admission, descriptor, gate_findings, instant, load_profile, post, run_id, text, timestamp_key
from adc_native import expand, retain
from adc_trace import DISPLAY_FILE, SCENARIO_SHA256, TRACE_FILE, TRACE_SHA256, check_traces, source_projection

CONTRACT = "vate-recipient-assessment-api-v1"
PROJECTED_MATCH = "Matched unsigned VATE admission and result receipts derived from ADC records"
ADAPTER_FILES = ("adc_aux.py", "adc_bundle.py", "adc_criteria.py", "adc_native.py", "adc_projection.py", "adc_trace.py", "verify.py")
UNEXAMINED = ("signatures_and_issuer_authority", "independent_or_physical_execution", "real_time",
              "operations_outside_submitted_records", "replay_across_submissions",
              "independent_evaluation_of_gate_policy", "independent_measurement_of_plant_metrics")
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
    subject["adc_records.py"] = ADC_RECORDS_SHA256
    subject["adc_trace.py:upstream"] = TRACE_SHA256
    subject["scenario.py:upstream"] = SCENARIO_SHA256
    return "sha256:" + sha(wire(subject))


class Review:
    def __init__(self):
        self.deadline = monotonic() + CASE_BUDGET_SECONDS
        self.conflicts = []
        self.gaps = []
        self.operations = []
        self.errors = []
        self.unchecked = set(UNEXAMINED)
        self.refused_retry_lines = set()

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
        self.standard = factory(expected_api_contract=CONTRACT, timeout_seconds=RECEIPT_TIMEOUT_SECONDS)

    def assess_receipts(self, admission_bytes, post_bytes, *, requested_checks):
        timeout = self.review.worker_timeout(RECEIPT_TIMEOUT_SECONDS)
        api = self.standard
        if timeout < RECEIPT_TIMEOUT_SECONDS:
            api = self.factory(expected_api_contract=CONTRACT, timeout_seconds=timeout)
        return api.assess_receipts(admission_bytes, post_bytes, requested_checks=requested_checks)


def index_records(items, label, review):
    indexed = {}
    for row in items:
        ref = row.value.get("decision_ref")
        if not isinstance(ref, str) or not ref:
            review.problem("evidence_mapping", "missing or invalid " + label + " reference", row.source)
        elif ref in indexed:
            review.conflict("duplicate_" + label + "_reference", indexed[ref].source, row.source)
        else:
            indexed[ref] = row
    return indexed


def index_changes(changes, review):
    indexed = defaultdict(lambda: defaultdict(list))
    for row in changes:
        ref = row.value.get("decision_ref")
        if ref is None:
            if row.value.get("role") == "agent" and row.value.get("code") != "DECISION_REQUIRED":
                review.gap("agent_change_without_decision_reference", row.source)
            continue
        parts = re.fullmatch(r"(.+)#([0-9]+)", ref) if isinstance(ref, str) else None
        if not parts:
            review.problem("evidence_mapping", "invalid change-log decision/write reference", row.source)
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


def compare_writes(decision, outcome, logged, binding, modern, log_supplied, profile, review, *,
                   retries=None, approval_writes=False):
    """Join by decision and write index; agreement of the two receipt hashes alone is insufficient."""
    dec = decision.value
    authorized = dec["writes"]
    observed = index_outcome_writes(outcome) if outcome is not None else {}
    if retries is None:
        retries = retries_by_write(logged)
    all_logs = [row for group in logged.values() for row in group]
    pending = set()
    incomplete_history = set()
    fields = [("tag", "tag"), ("new", "read_back"), ("accepted", "accepted"), ("code", "code"), ("time_ms", "time_ms")]
    if modern:
        fields.append(("requested", "requested"))

    for index in sorted(logged.keys() | observed.keys()):
        changes, writes = logged.get(index, []), observed.get(index, [])
        sources = [decision.source, *(r.source for r in changes)]
        if outcome is not None:
            sources.append(outcome.source)
        if any(r.value.get("code") == "PENDING" for r in changes) or any(w.get("code") == "PENDING" for w in writes):
            pending.add(index)
            review.gap("pending_write_history_not_assessed", dict(decision.source, write_index=index), *sources[1:])
        elif index not in retries and (len(changes) > 1 or len(writes) > 1):
            if (not log_supplied and sum(r.value.get("accepted") is True for r in changes) <= 1
                    and sum(w["accepted"] for w in writes) <= 1):
                incomplete_history.add(index)
                review.gap("incomplete_command_history", *sources)
            else:
                review.conflict("duplicate_write_index", *sources)
        if index >= len(authorized):
            review.conflict("write_not_authorized", *sources)
            continue
        tag, value = authorized[index][:2]
        for change in changes:
            entry = change.value
            if entry["tag"] != tag or entry["actor"] != dec["principal"]:
                review.conflict("logged_target_or_actor_differs", decision.source, change.source)
            need(type(entry["accepted"]) is bool and type(entry["time_ms"]) is int, "invalid change acknowledgment")
            if modern:
                if type(entry.get("write_index")) is not int or entry["write_index"] != index:
                    review.conflict("logged_write_index_differs_from_reference", decision.source, change.source)
                if entry.get("action_binding") != binding:
                    review.conflict("logged_action_binding_differs", decision.source, change.source)
                if "requested" not in entry or profile.jcs(entry["requested"]) != profile.jcs(value):
                    review.conflict("logged_request_differs_from_authorization", decision.source, change.source)
            if entry["accepted"] and profile.jcs(entry["new"]) != profile.jcs(value):
                review.conflict("logged_read_back_differs_from_authorization", decision.source, change.source)
        for write in writes:
            acknowledgment(write, "read_back", outcome.source, review)
            if write["tag"] != tag or profile.jcs(write["requested"]) != profile.jcs(value):
                review.conflict("outcome_write_differs_from_authorization", decision.source, outcome.source)
            check_time(write.get("time_utc"), instant(profile, write["time_ms"]), outcome.source,
                       "outcome_write_clock_disagrees", review)
        if changes and writes:
            history = [profile.jcs([r.value[a] for a, _ in fields]) for r in changes]
            receipts = [profile.jcs([w[b] for _, b in fields]) for w in writes]
            if (log_supplied and history != receipts) or Counter(history) - Counter(receipts):
                review.conflict("outcome_write_differs_from_change_log", *sources[1:])

    if outcome is not None:
        if log_supplied:
            if observed.keys() != logged.keys():
                review.conflict("outcome_and_change_log_list_different_writes", decision.source, outcome.source,
                                *(row.source for row in all_logs))
            last = max((r.value["time_ms"] for r in all_logs), default=dec["time_ms"])
            if type(outcome.value["time_ms"]) is not int or outcome.value["time_ms"] != last:
                review.conflict("outcome_time_differs_from_logged_step", decision.source, outcome.source,
                                *(r.source for r in all_logs))
        status = outcome.value["outcome"]
        primary = {i: group[:1] if i in retries else group for i, group in observed.items()
                   if i not in pending and i not in incomplete_history}
        if status == "APPLIED":
            settled = [w for group in primary.values() for w in group]
            incomplete = ((not approval_writes and set(observed) != set(range(len(authorized))))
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
    return pending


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


def assess_operation(decision, outcome, logged, manifest, run, modern, log_supplied, profile, api, review,
                     outcome_stream_complete=True, approved=None):
    dec = decision.value
    initial_conflicts = len(review.conflicts)
    retries = retries_by_write(logged)
    review.refused_retry_lines.update(r.source["line"] for group in retries.values() for r in group)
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
        approval_rows = [r for group in approved.values() for r in group]
        item["approval_change_log"] = [r.source for r in approval_rows]
        item["receipt_assessment_scope"] = "source_only_approval_reference"
        review.gap("approval_write_receipt_linkage_unassessed", decision.source, *item["approval_change_log"])
        for row in approval_rows:
            if row.value["actor"] != dec["principal"] or row.value["role"] != "agent":
                review.conflict("approved_write_actor_differs", decision.source, row.source)
            if row.value["accepted"] is True and status == "NOT_EXECUTED":
                review.conflict("unexecuted_step_has_command_writes", decision.source, row.source)
    outcome_time_supported = True
    need(isinstance(dec.get("writes"), list), "decision writes must be an array")
    digest = profile.record_binding(dec)
    if modern and dec.get("action_binding") != digest:
        review.conflict("decision_binding_differs_from_declared_step", decision.source)
    if verdict in ("DENY", "ABSTAIN") and (dec["writes"] or logged or status != "NOT_EXECUTED"):
        review.conflict("refused_decision_reports_execution_or_writes", decision.source)
    trace = dec.get("trace")
    rejection = verdict == "VERIFY" and (
        (isinstance(trace, dict) and bool(trace.get("rejections"))) or (status == "REJECTED" and not approved))
    supported_outcome = (outcome is not None and outcome.value.get("schema") == profile.RECEIPT_SCHEMA
                         and outcome.value.get("simulated") is True)
    if rejection:
        assess_human_rejection(decision, outcome if supported_outcome else None, logged, approved,
                              modern, log_supplied, review, item)
    if outcome is None:
        if not outcome_stream_complete:
            review.gap("outcome_unavailable_from_partially_parsed_stream", decision.source)
            item["receipt_assessment_scope"] = "unreadable_outcome_record"
            return
        if modern:
            review.conflict("modern_decision_missing_outcome", decision.source)
        else:
            review.gap("outcome_receipt_not_supplied", decision.source)
    else:
        out = outcome.value
        if not supported_outcome:
            review.gap("outside_supported_outcome_receipt_profile", outcome.source)
            return
        if out.get("issuer") != profile.ISSUER:
            review.gap("unrecognized_simulator_outcome_issuer", outcome.source)
        if "action_binding" in out and out["action_binding"] != digest:
            review.conflict("outcome_action_binding_differs", decision.source, outcome.source)
        if out["proposal_id"] != dec["proposal_id"]:
            review.conflict("outcome_proposal_differs", decision.source, outcome.source)
        if out["outcome"] != status or out.get("detail", "") != dec.get("outcome_detail", ""):
            review.conflict("reported_outcomes_disagree", decision.source, outcome.source)
        outcome_time_supported = check_time(out.get("time_utc"), instant(profile, out["time_ms"]), outcome.source,
                                            "outcome_clock_disagrees", review) is not None
    pending = compare_writes(decision, outcome, logged, digest, modern, log_supplied, profile, review,
                             retries=retries, approval_writes=bool(approved))
    if outcome is not None:
        descriptor(outcome.value["action_binding"])
    if approved or rejection:
        return
    if pending:
        item["receipt_assessment_scope"] = "source_only_unresolved_write_history"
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
    if run is None or not isinstance(manifest.get("code_commit"), str) or not manifest["code_commit"]:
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
    post_bytes = wire(post(outcome, adm, run, profile, completed_ms)) if outcome else None
    report = api.assess_receipts(wire(adm), post_bytes, requested_checks=("receipt_linkage",))
    invocation = report.get("invocation") if isinstance(report, dict) else None
    if not isinstance(invocation, dict) or invocation.get("status") != "returned":
        raise RuntimeError("receipt evaluator failed to return")
    item["receipt_assessment"] = report
    native = report.get("native_result")
    if (not isinstance(native, dict) or native.get("record_linkage") not in ("matched", "mismatch", "not_assessed")
            or not isinstance(native.get("not_checked"), list) or not all(isinstance(k, str) for k in native["not_checked"])):
        raise RuntimeError("receipt evaluator returned an invalid native result")
    review.unchecked.update("receipt_pair:" + group for group in native["not_checked"])
    if native["record_linkage"] == "not_assessed" and outcome is not None:
        review.gap("receipt_pair_not_assessed", decision.source, outcome.source)
    elif native["record_linkage"] == "mismatch":
        if len(review.conflicts) == initial_conflicts:
            review.gap("native_mismatch_requires_source_interpretation", decision.source)


def finish(review, native):
    # A verifier failure must be resolved before asking the submitter to correct evidence.
    # Keep every error and preserve observation order within each kind.
    review.errors.sort(key=lambda problem: problem["kind"] != "verifier_execution")
    native["receipt_api_calls_returned"] = sum(
        bool(op.get("receipt_assessment")) and op["receipt_assessment"]["invocation"]["status"] == "returned"
        for op in review.operations)
    result = {"native": native, "not_checked": sorted(review.unchecked)}
    if review.conflicts:
        result.update(verdict="inconsistent", native_outcome="source_contradiction", detail=review.conflicts[0]["kind"])
    elif review.errors:
        first = review.errors[0]
        result["error"] = {"kind": first["kind"], "detail": first["detail"]}
    elif review.gaps:
        result.update(verdict="cannot_tell", native_outcome="not_assessed", detail=review.gaps[0]["kind"])
    else:
        if native["receipt_api_calls_returned"]:
            result.update(verdict="consistent", native_outcome=PROJECTED_MATCH,
                          detail="The submitted records agree. VATE matched receipt pairs derived locally "
                                 "from ADC's decision and outcome records.")
        else:
            result.update(verdict="consistent", native_outcome="source_records_consistent",
                          detail="The submitted records agree. No execution receipt pair was assessed.")
    return result


def evaluate(path, checkout, adc_python, *, profile=None, api=None):
    review = Review()
    manifest, manifest_hash, files = snapshot(path)
    native = {"profile": "vate-adc-receipt-pair/1", "manifest_sha256": manifest_hash,
              "manifest_members_verified": 0, "operations": review.operations,
              "record_conflicts": review.conflicts, "missing_or_unsupported": review.gaps,
              "processing_errors": review.errors}
    # Complete inventory and companion integrity checks before interpreting the records.
    if EXECUTION in files:
        bound = execution_binding(manifest_hash, files)
        native["execution_record"] = {"file": EXECUTION, "sha256": sha(files[EXECUTION]), "bound_files": bound}
        if bound is None:
            review.gap("unsupported_execution_record_schema", {"file": EXECUTION})
        review.gap("execution_correlation_contents_unassessed", {"file": CORRELATION, "sha256": sha(files[CORRELATION])})
    try:
        if type(manifest.get("schema_version")) is not int or manifest["schema_version"] != 1:
            review.gap("unsupported_adc_manifest_schema", {"file": "manifest.json"})
            return finish(review, native)
        native["manifest_members_verified"] = len(manifest["files"])
        with record_inputs({"file": "manifest.json", "sha256": manifest_hash}):
            compare_identity(manifest, review)
        review.time_left()
        assess_snapshot(manifest, files, profile, api, checkout, adc_python, review, native)
    except RuntimeError as exc:
        review.problem("verifier_execution", exc, {"component": "case_assessment", "manifest_sha256": manifest_hash})
    except RECORD_ERRORS as exc:
        review.problem("evidence_mapping", exc, {"check": "record_assessment", "manifest_sha256": manifest_hash})
    return finish(review, native)


def assess_snapshot(manifest, files, profile, api, checkout, adc_python, review, native):
    if profile is None:
        try:
            profile = load_profile(checkout)
        except Exception as exc:
            review.problem("verifier_execution", exc, {"component": "adc_records_helper"})
            return
    try:
        from vate_recipient import AssessmentError, RecipientAssessor
    except (ImportError, OSError, SyntaxError) as exc:
        review.problem("verifier_execution", exc, {"component": "vate_receipt_api"})
        return
    if api is None:
        try:
            api = CaseReceiptAssessor(RecipientAssessor, review)
        except AssessmentError as exc:
            review.problem("verifier_execution", exc, {"component": "vate_receipt_api"})
            return

    manifest_hash = native["manifest_sha256"]
    modern = "records" in manifest
    if modern:
        fmt = manifest["records"]
        if not (isinstance(fmt, dict) and fmt.get("action_binding") == profile.BINDING_PROFILE and
                fmt.get("outcome_receipt") == profile.RECEIPT_SCHEMA and fmt.get("signed") is False):
            review.gap("unsupported_adc_records_profile", {"file": "manifest.json"})
            return
        check_time(manifest.get("time_anchor_utc"), profile.TIME_ANCHOR_UTC, {"file": "manifest.json"},
                   "declared_time_anchor_differs_from_profile", review)
        if "outcomes.jsonl" not in files:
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
    out_rows = rows(files, "outcomes.jsonl", incomplete)
    change_rows = rows(files, "change_log.jsonl", incomplete)
    if files.keys() != complete.keys():
        native["partially_parsed_streams"] = sorted(files.keys() - complete.keys())
    native["record_counts"] = {"decisions": len(dec_rows), "outcomes": len(out_rows), "change_log": len(change_rows)}
    decisions = index_records([r for r in dec_rows if r.value.get("verdict") is not None], "decision", review)
    for row in dec_rows:
        if row.value.get("verdict") is None:
            review.gap("proposal_without_gate_decision", row.source)
    outcomes = index_records(out_rows, "outcome", review)
    for change in change_rows:
        try:
            acknowledgment(change.value, "new", change.source, review)
        except MappingError as exc:
            review.problem("evidence_mapping", exc, change.source)
    with record_inputs({"file": "change_log.jsonl"}):
        changes = index_changes(change_rows, review)
    # The ADC command service uses a distinct reference after human approval.
    # Its receipt writer joins only literal decision references. Keep those
    # observations separate, and prefer a literal decision if one exists.
    approvals = {}
    for ref in decisions:
        qualified = ref + "+approved"
        if decisions[ref].value.get("verdict") == "VERIFY" and qualified in changes and qualified not in decisions:
            approvals[ref] = changes.pop(qualified)
    if not decisions and (dec_rows or out_rows or change_rows):
        review.gap("no_projectable_decisions")
    # These contradictions can be established before the first worker is started.
    for ref, out in outcomes.items():
        if ref not in decisions and "decisions.jsonl" in complete:
            review.conflict("outcome_references_absent_decision",
                            dict(out.source, decision_ref=ref, proposal_id=out.value.get("proposal_id")))
    for ref, entries in changes.items():
        if ref not in decisions and "decisions.jsonl" in complete:
            for group in entries.values():
                for entry in group:
                    review.conflict("change_references_absent_decision", entry.source)
    run = run_id(manifest)
    for ref, dec in decisions.items():
        out = outcomes.get(ref)
        sources = [dec.source] + ([out.source] if out else [])
        try:
            review.time_left()
            assess_operation(dec, out, changes.get(ref, {}), manifest, run, modern,
                             "change_log.jsonl" in complete, profile, api, review,
                             "outcomes.jsonl" not in files or "outcomes.jsonl" in complete, approvals.get(ref))
        except (AssessmentError, RuntimeError) as exc:
            review.problem("verifier_execution", exc, {"component": "receipt_assessment"}, *sources)
            if isinstance(exc, CaseTimeout) or getattr(exc, "code", None) == "WORKER_TIMEOUT":
                return
        except RECORD_ERRORS as exc:
            review.problem("evidence_mapping", exc, *sources)
    catalog = None
    if "metrics.json" in complete and isinstance(manifest.get("scenario_hash"), str):
        location = {"file": "manifest.json", "sha256": manifest_hash}
        catalog = CATALOG_CHECK_FAILED
        native["scenario_criteria"] = {"scenario": manifest["scenario"], "scenario_hash": manifest["scenario_hash"],
                                       "catalog_matched": None, "criteria_count": None}
        try:
            catalog = source_projection(checkout, adc_python, {"scenario": manifest["scenario"],
                "scenario_hash": manifest["scenario_hash"], "criteria_only": True}, location,
                timeout=review.worker_timeout(20))["catalog"]
        except RuntimeError as exc:
            review.problem("verifier_execution", exc, dict(location, component="adc_criteria_helper"))
            if isinstance(exc, CaseTimeout):
                return
        except RECORD_ERRORS as exc:
            review.problem("evidence_mapping", exc, location)
        else:
            native["scenario_criteria"].update(catalog_matched=catalog is not None,
                                               criteria_count=len(catalog["rules"]) if catalog is not None else None)
    review.time_left()
    try:
        compare_auxiliary(complete, manifest, dec_rows, change_rows, review, catalog)
    except RECORD_ERRORS as exc:
        review.problem("evidence_mapping", exc, {"check": "auxiliary_records", "manifest_sha256": manifest_hash})
    review.time_left()
    try:
        check_traces(complete, manifest, dec_rows, change_rows, checkout, adc_python, profile, review, native)
    except RuntimeError as exc:
        review.problem("verifier_execution", exc, {"component": "adc_trace_helper", "file": TRACE_FILE})
    except RECORD_ERRORS as exc:
        review.problem("evidence_mapping", exc, {"file": TRACE_FILE})
    else:
        review.time_left()


def error(kind, detail, sources=()):
    return {"error": {"kind": kind, "detail": detail}, "native": {"stage": kind, "detail": detail, "sources": list(sources)},
            "not_checked": ["complete_bundle_semantic_assessment"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--adc-root", type=Path, help="operator-selected ADC checkout")
    mode.add_argument("--expand-native", type=Path, help="restore a saved per-case native JSON file")
    parser.add_argument("--adc-python", type=Path, help="ADC Python for the published trace formatter (default: ADC .venv)")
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
        path = Path(text(req["bundle"], "bundle path"))
        need(path.is_absolute(), "ADC bundle path must be absolute")
        checkout = args.adc_root.resolve()
        if args.evidence_dir is not None:
            need(not args.evidence_dir.resolve().is_relative_to(path.resolve()),
                 "the artifact directory must be outside the submitted bundle")
        result = evaluate(path, checkout, args.adc_python or checkout / ".venv/bin/python")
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
    result["native"]["adc_reference_commit"] = ADC_REFERENCE_COMMIT
    result["native"]["supported_adc_helper_digests"] = {
        "records.py": ADC_RECORDS_SHA256, "trace.py": TRACE_SHA256, "scenario.py": SCENARIO_SHA256}
    result = retain(result, args.evidence_dir)
    sys.stdout.buffer.write(wire(result) + b"\n")


if __name__ == "__main__":
    main()

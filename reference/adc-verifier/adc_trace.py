"""Compare the facts in ADC's per-proposal history with the submitted source rows."""
from collections import defaultdict, deque
from decimal import Decimal, InvalidOperation
from itertools import product
import re

from adc_bundle import MappingError, RECORD_ERRORS, record_inputs, rows, sha

TRACE_FILE = "action_trace.jsonl"
DISPLAY_FILE = "action_trace.md"
TRACE_SCHEMA = "agentic_datacenter.action_trace/1"
DECISIONS = "decisions.jsonl"
CHANGES = "change_log.jsonl"

_OBSERVERS = {"proposal": "control path", "decision": "gate", "command": "command service",
              "approval": "control path", "refusal": "control path", "rejection": "control path",
              "check_before_write": "control path", "mandate_change": "mandate register",
              "outcome": "control path"}
_COMMAND = ("at_ms", "tag", "by", "accepted", "code", "old", "new")
_CHANGE = ("time_ms", "tag", "actor", "accepted", "code", "old", "new")
_REFUSALS = {"DECISION_REQUIRED", "DECISION_UNKNOWN", "DECISION_USED", "DECISION_EXPIRED",
             "DECISION_MISMATCH"}
_MISSING = object()


def fields_match(actual, expected, profile, review, label, *sources):
    """A missing fact is not a different value. Compare the other fields either way."""
    for field, wanted in expected.items():
        where = dict(sources[0], field=field)
        if field not in actual or wanted is _MISSING:
            review.gap(label + "_field_unavailable", where, *sources[1:])
            continue
        try:
            with record_inputs(where, *sources[1:]):
                differs = profile.jcs(actual[field]) != profile.jcs(wanted)
        except MappingError as exc:
            review.problem("evidence_mapping", exc)
            continue
        if differs:
            review.conflict(label + "_differs", where, *sources[1:])


def command_key(record, fields, profile):
    if not all(field in record for field in fields):
        return None
    return profile.jcs([record[field] for field in fields])


def compare_commands(links, changes, unbound, complete, profile, review, trace, decision, log, matches):
    """An explicit write ref selects candidates. Match distinct attempts, even within one tick."""
    available = defaultdict(deque)
    for change in changes:
        key = command_key(change.value, _CHANGE, profile)
        if key is None:
            complete = False
            review.gap("trace_command_source_fields_unavailable", change.source, trace)
        else:
            available[key].append(change)

    for index, link in links:
        where = dict(trace, link=index)
        key = command_key(link, _COMMAND, profile)
        if key is None:
            review.gap("trace_command_fields_unavailable", where)
        elif available[key]:
            matches.append({"link": index, "source": available[key].popleft().source})
        elif key in unbound:
            # The same reported observation exists, but it has no usable write reference.
            review.gap("trace_command_decision_reference_unavailable", where, unbound[key], decision, log)
        elif not complete:
            review.gap("trace_command_source_records_incomplete", where, decision, log)
        else:
            nearby = next((c for c in changes if c.value.get("time_ms") == link["at_ms"]
                           and c.value.get("tag") == link["tag"]), None)
            review.conflict("trace_command_differs_from_change_log", where, decision,
                            *([nearby.source] if nearby else []), log)

    for remaining in available.values():
        for row in remaining:
            change = row.value
            # A pre-write reference refusal can be a separate request. Its omission from
            # one proposal's history establishes neither a missing execution nor a conflict.
            if change["accepted"] is False and change["code"] in _REFUSALS:
                continue
            review.gap("recorded_command_not_shown_in_proposal_trace", row.source, trace)


def compare_history(row, decision, joined, unbound, complete, log, profile, review, served_gate, matches):
    trace, dec = row.value, decision.value
    src, original = row.source, decision.source
    context = dec.get("trace", {})
    if not isinstance(context, dict):
        review.problem("evidence_mapping", "cannot read the decision's proposal history", original)
        context = {}
    summary = {"principal": dec.get("principal", _MISSING), "contract": dec.get("contract_id", _MISSING),
               "gate": dec.get("gate")}
    if served_gate:
        review.unchecked.add("served_gate_receipt_and_signature_status")
    else:
        detail = dec.get("gate_detail") or {}
        if isinstance(detail, dict):
            given = "service_receipt" in detail or "service_decision_id" in detail
            summary.update(receipt="given" if given else "none",
                           signature=detail.get("receipt_signature", "not_checked"))
        else:
            review.gap("trace_gate_receipt_status_unavailable", src, original)
    fields_match(trace, summary, profile, review, "trace_summary", src, original)
    known = {"proposal_id", "schema", "links", "principal", "contract", "gate", "receipt",
             "signature", "physical", "stopped_by", "acted_for"}
    if trace.keys() - known:
        review.gap("unsupported_trace_attributes", src)
    if "acted_for" in trace:
        check_mandate(trace["acted_for"], dec, src, original, profile, review)

    links = trace.get("links")
    if not isinstance(links, list):
        review.problem("evidence_mapping", "trace links must be a list", src)
        return
    grouped = defaultdict(list)
    valid_links = True
    previous = None
    for index, link in enumerate(links):
        where = dict(src, link=index)
        if not isinstance(link, dict) or not isinstance(link.get("step"), str):
            review.problem("evidence_mapping", "cannot identify the trace step", where)
            valid_links = False
            continue
        step = link["step"]
        if step not in _OBSERVERS:
            review.gap("unsupported_trace_step", where)
            valid_links = False
            continue
        grouped[step].append((index, link))
        fields_match(link, {"observed_by": _OBSERVERS[step]}, profile, review, "trace_observer", where)
        at = link.get("at_ms")
        if type(at) is not int:
            review.gap("trace_event_time_unavailable", where)
        else:
            if previous is not None and at < previous:
                review.conflict("trace_events_out_of_time_order", where, src)
            previous = at

    start = dec.get("time_ms", _MISSING)
    verdict = dec.get("verdict", _MISSING)
    expected = {
        "proposal": [{"by": dec.get("principal", _MISSING), "contract": dec.get("contract_id", _MISSING),
                      "at_ms": start, "arguments": dec.get("arguments"), "rationale": dec.get("rationale", "")}],
        "decision": [] if verdict is None else [
            {"by": dec.get("gate"), "at_ms": start, "verdict": verdict,
             "decision_ref": dec.get("decision_ref", _MISSING), "reasons": dec.get("reasons") or [],
             "required_approvers": dec.get("required_approvers", 0)}],
        "outcome": [{"status": dec.get("outcome", _MISSING), "detail": dec.get("outcome_detail", "")}],
        "check_before_write": [] if "checked_at_ms" not in context else [
            {"at_ms": context["checked_at_ms"], "mandate_held": context.get("mandate_at_check")}],
    }
    if verdict is _MISSING and not grouped["decision"]:
        del expected["decision"]  # No source identifies a gate decision to compare.
    if dec.get("outcome") != "ROLLED_BACK":
        expected["outcome"][0]["at_ms"] = context.get("finished_at_ms", start)
    for step in ("approval", "refusal", "rejection"):
        events = context.get(step + "s", [])
        if isinstance(events, list) and all(isinstance(event, dict) for event in events):
            expected[step] = sorted(events, key=lambda e: e["at_ms"]) if all(
                type(e.get("at_ms")) is int for e in events) else events
        else:
            review.problem("evidence_mapping", "cannot read " + step + " events on decision", original)
    for step, wanted in expected.items():
        got = grouped[step]
        if valid_links and len(got) != len(wanted):
            review.conflict("trace_step_count_differs_from_decision", dict(src, step=step), original)
        for (index, link), event in zip(got, wanted):
            where = dict(src, link=index)
            fields_match(link, event, profile, review, "trace_" + step, where, original)
            if link.keys() - (event.keys() | {"step", "observed_by", "at_ms"}):
                review.gap("unsupported_trace_step_fields", where)
    core_order = [index for step in ("proposal", "decision", "outcome") for index, _ in grouped[step]]
    if core_order != sorted(core_order):
        review.conflict("trace_proposal_decision_outcome_out_of_order", src, original)
    for index, link in grouped["command"]:
        if link.keys() - (set(_COMMAND) | {"step", "observed_by"}):
            review.gap("unsupported_trace_step_fields", dict(src, link=index))
    if grouped["mandate_change"]:
        review.gap("trace_mandate_change_has_no_independent_register_record", src)
    compare_commands(grouped["command"], joined, unbound, complete and valid_links,
                     profile, review, src, original, log, matches)
    compare_states(trace, dec, context, grouped["command"], valid_links, profile, review, src, original)


def check_mandate(chain, decision, src, original, profile, review):
    # The history states who held each mandate. Its independent register is outside
    # the bundle; check the named principal and the grant chain available here.
    review.unchecked.add("independent_mandate_register_history")
    if not isinstance(chain, list) or not chain or not all(isinstance(link, dict) for link in chain):
        review.gap("unsupported_trace_mandate_chain", src)
        return
    principal = decision.get("principal", _MISSING)
    contract, start = decision.get("contract_id"), decision.get("time_ms")
    for index, grant in enumerate(chain):
        where = dict(src, mandate_link=index)
        fields_match(grant, {"principal": principal}, profile, review, "trace_mandate", where, original)
        if not isinstance(grant.get("given_by"), str) or type(grant.get("passed_on")) is not bool:
            review.gap("unsupported_trace_mandate_chain", where)
            return
        contracts, since, expiry = grant.get("contracts"), grant.get("since_ms"), grant.get("expires_at_ms")
        if ((contracts != "all" and not (isinstance(contracts, list) and all(isinstance(c, str) for c in contracts)))
                or type(start) is not int or type(since) is not int
                or (expiry is not None and type(expiry) is not int) or type(grant.get("ended", False)) is not bool):
            review.gap("unsupported_trace_mandate_terms", where, original)
        else:
            ended = contracts == [] or (expiry is not None and start >= expiry)
            if since > start or grant.get("ended", False) != ended:
                review.conflict("trace_mandate_dates_differ", where, original)
            if decision.get("authorized") is True and (ended or (contracts != "all" and contract not in contracts)):
                review.conflict("trace_mandate_excludes_recorded_authorization", where, original)
        if index + 1 < len(chain) and grant["passed_on"] is False:
            review.conflict("trace_mandate_continues_after_direct_grant", where)
        principal = grant["given_by"]


def compare_states(trace, dec, context, commands, complete, profile, review, src, original):
    status, verdict = dec.get("outcome"), dec.get("verdict", _MISSING)
    if status not in ("APPLIED", "ROLLED_BACK", "UNKNOWN", "NOT_EXECUTED", "REJECTED"):
        review.gap("unsupported_trace_outcome", src, original)
        return
    physical = None
    if status == "UNKNOWN":
        physical = "not_observed"
    elif dec.get("was_unknown") is True:
        physical = "resolved_by_read_back"
    elif complete and all(type(c.get("accepted")) is bool for _, c in commands):
        acknowledged = status in ("APPLIED", "ROLLED_BACK") and any(c["accepted"] for _, c in commands)
        physical = "acknowledged" if acknowledged else "no_write"
    if physical is not None:
        fields_match(trace, {"physical": physical}, profile, review, "trace_physical_state", src, original)
    if status in ("APPLIED", "ROLLED_BACK", "UNKNOWN"):
        stopped = None
    elif context.get("mandate_at_check") is False:
        stopped = "control path: the mandate had ended when the approval came in"
    elif context.get("rejections"):
        stopped = "operator"
    elif verdict is _MISSING:
        stopped = _MISSING
    elif verdict in ("DENY", "ABSTAIN"):
        stopped = "gate"
    elif verdict == "VERIFY":
        stopped = "still waiting for approval" if status == "NOT_EXECUTED" else "approval"
    elif status == "REJECTED":
        stopped = "control path or command service"
    else:
        stopped = None
    fields_match(trace, {"stopped_by": stopped}, profile, review, "trace_stop_reason", src, original)


def check_traces(files, manifest, decisions, changes, profile, review, native):
    if TRACE_FILE not in files:
        if DISPLAY_FILE in files:
            review.gap("display_without_structured_trace", {"file": DISPLAY_FILE})
        return
    trace_file = {"file": TRACE_FILE, "sha256": sha(files[TRACE_FILE])}
    log = {"file": CHANGES}
    if CHANGES in files:
        log["sha256"] = sha(files[CHANGES])
    if DECISIONS not in files or CHANGES not in files:
        review.gap("trace_source_records_unavailable", trace_file)

    errors = []
    traces = rows(files, TRACE_FILE, errors.append)
    for exc in errors:
        review.problem("evidence_mapping", exc)
    complete = not errors
    by_id = defaultdict(list)
    by_ref = defaultdict(list)
    unbound = {}
    decision_ids_complete = DECISIONS in files
    for row in decisions:
        pid = row.value.get("proposal_id")
        if isinstance(pid, str) and pid:
            by_id[pid].append(row)
        else:
            decision_ids_complete = False
            review.problem("evidence_mapping", "cannot identify proposal on decision", row.source)
    change_refs_complete = CHANGES in files
    for row in changes:
        ref = row.value.get("decision_ref")
        base, _, index = ref.rpartition("#") if isinstance(ref, str) else ("", "", "")
        if base and re.fullmatch(r"[0-9]+", index):
            by_ref[base].append(row)
        else:
            try:
                with record_inputs(row.source):
                    key = command_key(row.value, _CHANGE, profile)
            except MappingError as exc:
                review.problem("evidence_mapping", exc)
                key = None
            if key is None:
                change_refs_complete = False
            else:
                unbound[key] = row.source
    refs = {r.value["decision_ref"] for r in decisions if isinstance(r.value.get("decision_ref"), str)}

    seen = {}
    associations = []
    native["trace_check"] = {"structured_rows": len(traces), "schema": TRACE_SCHEMA, "associations": associations,
                             "display": "absent" if DISPLAY_FILE not in files else "reported_facts"}
    for row in traces:
        review.time_left()
        if row.value.get("schema") != TRACE_SCHEMA:
            complete = False
            review.gap("unsupported_trace_schema", row.source)
            continue
        pid = row.value.get("proposal_id")
        if not isinstance(pid, str) or not pid:
            complete = False
            review.problem("evidence_mapping", "cannot identify proposal on trace", row.source)
            continue
        if pid in seen:
            review.conflict("duplicate_trace_for_proposal", row.source, seen[pid].source)
        seen[pid] = row
        matches = by_id.get(pid, [])
        if len(matches) != 1:
            if not matches and decision_ids_complete:
                review.conflict("trace_without_proposal", row.source, {"file": DECISIONS})
            else:
                review.gap("trace_proposal_unresolved", row.source, *(r.source for r in matches))
            continue
        decision = matches[0]
        ref = decision.value.get("decision_ref")
        joined = by_ref.get(ref, []) if isinstance(ref, str) else []
        if isinstance(ref, str) and decision.value.get("verdict") == "VERIFY" and ref + "+approved" not in refs:
            joined = joined + by_ref.get(ref + "+approved", [])
        association = {"trace": row.source, "decision": decision.source, "commands": []}
        associations.append(association)
        try:
            with record_inputs(row.source, decision.source):
                compare_history(row, decision, joined, unbound, change_refs_complete and isinstance(ref, str),
                                log, profile, review, bool(manifest.get("execution_specific")),
                                association["commands"])
        except RECORD_ERRORS as exc:
            review.problem("evidence_mapping", exc, row.source)
    if complete:
        for pid in by_id.keys() - seen.keys():
            review.conflict("proposal_missing_from_submitted_trace", by_id[pid][0].source, trace_file)
    if DISPLAY_FILE in files:
        check_display(files[DISPLAY_FILE], seen, complete, manifest, review)


def words(value):
    return " ".join(str(value).split())


def unstyle(value):
    """Remove one optional, unescaped outer decoration from displayed text."""
    for marker in ("`", "**", "__"):
        if len(value) > 2 * len(marker) and value.startswith(marker) and value.endswith(marker):
            before_close = value[:-len(marker)]
            if (len(before_close) - len(before_close.rstrip("\\"))) % 2 == 0:
                return value[len(marker):-len(marker)]
    return value


def display_texts(value):
    # A season display writes the original text; the later display escapes it.
    # Test decoration on the raw spelling, never on a just-unescaped literal.
    raw = words(value)
    options = {}
    for text in (raw, unstyle(raw)):
        options[text] = None
        options[re.sub(r"\\([\\`*\[\]|_#])", r"\1", text)] = None
    return tuple(options)


def html_spelling(value):
    # ADC escapes angle brackets but keeps pre-existing entities. Comparing this
    # spelling also preserves literal entities mixed with angle brackets.
    return value.replace("<", "&lt;").replace(">", "&gt;")


def displayed_text_matches(shown, source):
    expected = words(source)
    choices = display_texts(shown)
    return expected in choices or html_spelling(expected) in choices


def cell(value):
    # Column names, step names, clocks and observers are controlled vocabulary.
    return display_texts(value)[-1]


def displayed_value(value):
    text = words(value)
    if re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", text):
        try:
            return Decimal(text)
        except InvalidOperation:
            pass
    return text


def link_fact(link):
    """Only information the ADC table actually exposes. It has no command actor or write index."""
    step = link["step"]
    if step == "proposal":
        return words(link["by"]), words(link.get("rationale") or "")
    if step == "decision":
        return words(link["by"]), words(link["verdict"])
    if step == "outcome":
        return words(link["status"]), words(link.get("detail") or "")
    if step == "command":
        return (words(link["tag"]), displayed_value(link["old"]), displayed_value(link["new"]),
                link["accepted"], "" if link["accepted"] else words(link.get("code")))
    if step in ("approval", "refusal", "rejection"):
        return words(link["by"]), words(link.get("why") or "")
    if step == "check_before_write":
        return (bool(link["mandate_held"]),)
    if step == "mandate_change":
        return words(link["principal"]), words(link["contracts"] or "none"), words(link["by"])
    return None


def table_fields(step, text):
    if step == "proposal":
        by, sep, why = text.partition(" proposes it:")
        if sep:
            return by.strip(), why.strip()
    if step == "decision":
        by, sep, verdict = text.rpartition(":")
        if sep:
            return by.strip(), verdict.strip()
    if step == "outcome":
        status, _, detail = text.partition(" ")
        return status, detail
    if step == "command":
        match = re.fullmatch(r"(.+?)\s*:\s*(.*?)\s*→\s*(.*?)\s*,\s*(accepted|refused\s*\(([^()]*)\))", text)
        if match:
            tag, old, new, result, code = match.groups()
            return tag.strip(), old, new, result == "accepted", code or ""
    if step in ("approval", "refusal", "rejection"):
        by, _, why = text.partition(":")
        return by.strip(), why.strip()
    if step == "check_before_write" and text in ("mandate held", "mandate no longer held"):
        return (text == "mandate held",)
    if step == "mandate_change":
        match = re.fullmatch(r"mandate of (.+?) now (.+), by (.+)", text)
        if match:
            return match.groups()
    return None


def table_facts(step, text):
    """Parse the ADC sentence first, so each displayed value is interpreted only once."""
    raw = words(text)
    for body in dict.fromkeys((raw, unstyle(raw))):
        fields = table_fields(step, body)
        if fields is None:
            continue
        options = []
        for index, field in enumerate(fields):
            if not isinstance(field, str):
                options.append((field,))
            elif step == "command" and index in (1, 2):
                options.append(tuple(dict.fromkeys(displayed_value(v) for v in display_texts(field))))
            else:
                options.append(display_texts(field))
        yield from product(*options)


def display_facts(row):
    facts = defaultdict(deque)
    bad_steps = set()
    for index, link in enumerate(row.value["links"]):
        if not isinstance(link, dict) or not isinstance(link.get("step"), str):
            bad_steps.add(None)
            continue
        step = link["step"]
        try:
            fact = link_fact(link)
            if fact is not None:
                encoded = tuple(html_spelling(v) if isinstance(v, str) else v for v in fact)
                if step == "command":
                    # The current table's point-name cell uses apostrophes for backticks.
                    encoded = (encoded[0].replace("`", "'"), *encoded[1:])
                for spelling in {fact, encoded}:
                    facts[(step, words(link["observed_by"]), spelling)].append((index, link["at_ms"]))
        except (KeyError, TypeError):
            bad_steps.add(step)
    return facts, bad_steps


def mandate_display(line, chain):
    prefix, sep, text = line.partition(":")
    if not sep or not isinstance(chain, list) or not all(isinstance(grant, dict) for grant in chain):
        return None
    for_ended = prefix == "Had no mandate in force. The last on record"
    if for_ended != any(grant.get("ended") for grant in chain):
        return False
    # ADC adds one sentence terminator after the final name, which may itself end in a dot.
    parts = text.removesuffix(".").split(";")
    if len(parts) != len(chain):
        return False
    for part, grant in zip(parts, chain):
        match = re.fullmatch(r"(.+?), (withdrawn by|(?:expired, )?(?:passed on by|given by)) (.+)", part.strip())
        if not match:
            return None
        who, how, giver = match.groups()
        if (not displayed_text_matches(who, grant.get("principal"))
                or not displayed_text_matches(giver, grant.get("given_by") or "the register")):
            return False
        if grant.get("ended") and grant.get("contracts") == []:
            if how != "withdrawn by":
                return False
        elif (how.startswith("expired, ") != bool(grant.get("ended"))
              or how.endswith("passed on by") != bool(grant.get("passed_on")) or how == "withdrawn by"):
            return False
    return True


def display_lines(raw, review):
    """Keep line digests, including the span of a prose claim wrapped across lines."""
    paragraph = []

    def location(number, data, end=None):
        where = {"file": DISPLAY_FILE, "line": number, "sha256": sha(data)}
        if end is not None and end != number:
            where["end_line"] = end
        return where

    def joined():
        first, last = paragraph[0][0], paragraph[-1][0]
        return (" ".join(part for _, _, part in paragraph),
                location(first, b"".join(data for _, data, _ in paragraph), last))

    for number, data in enumerate(raw.splitlines(keepends=True), 1):
        if number % 128 == 0:
            review.time_left()
        try:
            line = data.decode("utf-8").strip()
        except UnicodeError:
            line = None
        if line and not line.startswith("#") and "|" not in line and not re.fullmatch(r"(?:[-*_]\s*){3,}", line):
            paragraph.append((number, data, line))
            continue
        if paragraph:
            yield joined()
            paragraph.clear()
        if line is None or line:
            yield line, location(number, data)
    if paragraph:
        yield joined()


def check_display(raw, traces, trace_complete, manifest, review):
    # ADC's Markdown changed its escaping between releases. Read factual cells under
    # their column names; no local scenario or rendering of the document is required.
    digest = {"file": DISPLAY_FILE, "sha256": sha(raw)}
    review.unchecked.add("action_trace_markdown_typography_and_absolute_warmup")
    headings = set()
    display_ids = defaultdict(set)
    for pid in traces:
        display_ids[pid].add(pid)
        display_ids[html_spelling(pid)].add(pid)
    row = None
    columns = None
    facts = {}
    used = set()
    bad_steps = set()
    clock_origin = None
    first_time = None
    heading_seen = False
    event_sections = set()
    for line, where in display_lines(raw, review):
        if line is None:
            review.problem("evidence_mapping", "cannot decode trace display line as UTF-8", where)
            row = None
            continue
        if re.fullmatch(r"(?:[-*_]\s*){3,}", line):
            continue
        heading = re.fullmatch(r"#{1,6}\s+(.+?)\s*:\s*(.+?)\s*#*", line)
        if heading:
            heading_seen = True
            raw_pid, raw_contract = heading.groups()
            possible = {pid for spelling in display_texts(raw_pid) for pid in display_ids.get(spelling, ())}
            if len(possible) > 1:
                review.gap("ambiguous_display_proposal", where, *(traces[pid].source for pid in sorted(possible)))
                row = None
                continue
            pid = next(iter(possible), cell(raw_pid))
            contract = cell(raw_contract)
            if (pid not in traces and not heading.group(2).strip().startswith("`")
                    and not any(other.value.get("contract") == contract for other in traces.values())):
                review.gap("unrecognized_display_section", where)
                row = None
                continue
            if pid in headings:
                review.gap("duplicate_display_proposal_section", where)
            headings.add(pid)
            row = traces.get(pid)
            columns = None
            if row is None:
                report = review.conflict if trace_complete else review.gap
                report("display_proposal_unresolved", where, {"file": TRACE_FILE})
                continue
            actual = row.value.get("contract")
            if isinstance(actual, str) and not (displayed_text_matches(raw_contract, actual)
                    or displayed_text_matches(raw_contract, actual.translate(str.maketrans("`|<>", "'¦‹›")))):
                review.conflict("display_contract_differs_from_trace", where, row.source)
            if not isinstance(row.value.get("links"), list):
                review.gap("display_links_unavailable", where, row.source)
                row = None
                continue
            facts, bad_steps = display_facts(row)
            used = set()
            continue
        if not heading_seen:
            if re.match(r"^#{1,6}\s+", line):
                title = re.sub(r"^#{1,6}\s+", "", line).strip()
                if title.startswith("What became of each action in ") and manifest.get("scenario") is not None:
                    scenario = title.removeprefix("What became of each action in ")
                    if not displayed_text_matches(scenario, manifest["scenario"]):
                        review.conflict("display_scenario_differs_from_manifest", where, {"file": "manifest.json"})
            elif re.search(r"\b(?:ALLOW|DENY|VERIFY|ABSTAIN|APPLIED|REJECTED|NOT_EXECUTED|ROLLED_BACK|"
                           r"accepted|refused|acknowledged|no_write|resolved_by_read_back)\b", line):
                review.gap("unsupported_trace_display_statement", where)
            else:
                review.unchecked.add("non_tabular_introductory_prose")
            continue
        if row is None:
            continue
        sentence = words(line)
        if sentence.startswith("Receipt:"):
            summary = re.fullmatch(r"Receipt:\s*(.*?)\.\s*Signature:\s*(.*?)\.\s*At the plant:\s*(.*?)\."
                                   r"(?:\s*Stopped by:\s*(.*?)\.)?", sentence)
            if summary is None:
                review.gap("unsupported_trace_display_statement", where, row.source)
            else:
                for field, shown in zip(("receipt", "signature", "physical", "stopped_by"), summary.groups()):
                    if field not in row.value:
                        review.gap("display_state_source_unavailable", dict(where, field=field), row.source)
                    elif (shown is None) != (row.value[field] is None) or (
                            shown is not None and not displayed_text_matches(shown, row.value[field])):
                        review.conflict("display_states_differ_from_trace", dict(where, field=field), row.source)
            continue
        if sentence.startswith(("Acted under the mandate of:", "Had no mandate in force. The last on record:")):
            matches = mandate_display(sentence, row.value.get("acted_for"))
            if matches is not True:
                report = review.conflict if matches is False else review.gap
                report("display_mandate_unconfirmed", where, row.source)
            continue
        if "|" not in line:
            review.gap("unsupported_trace_display_statement", where, row.source)
            continue
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip("|"))]
        if all(re.fullmatch(r":?-+:?", c) for c in cells):
            continue
        names = [cell(c).lower() for c in cells]
        if len(names) == 4 and set(names) == {"time", "step", "what", "observed by"}:
            columns = names
            continue
        if columns is None or len(cells) != len(columns):
            review.gap("unsupported_trace_display_columns", where, row.source)
            continue
        event = dict(zip(columns, cells))
        step = cell(event["step"])
        event_sections.add(pid)
        recognized = False
        for fact in table_facts(step, event["what"]):
            recognized = True
            candidates = facts.get((step, cell(event["observed by"]), fact))
            while candidates and candidates[0][0] in used:
                candidates.popleft()
            if candidates:
                index, at_ms = candidates.popleft()
                used.add(index)
                break
        else:
            if not recognized:
                review.gap("unsupported_trace_display_event", where, row.source)
            else:
                report = review.gap if step in bad_steps or None in bad_steps else review.conflict
                report("display_event_not_in_structured_trace", where, row.source)
            continue
        stamp = re.fullmatch(r"(-?\d{1,16}):([0-5][0-9])", cell(event["time"]))
        if stamp is None or type(at_ms) is not int:
            review.gap("trace_display_event_time_unavailable", where, row.source)
        else:
            origin = at_ms // 1000 - (int(stamp[1]) * 60 + int(stamp[2]))
            if clock_origin is None:
                clock_origin, first_time = origin, where
            elif origin != clock_origin:
                review.conflict("display_relative_time_differs_from_trace", where, first_time, row.source)
    for pid in (traces.keys() & headings) - event_sections:
        review.gap("display_has_no_readable_action_table", traces[pid].source, digest)
    for pid in traces.keys() - headings:
        review.gap("display_proposal_section_unavailable", traces[pid].source, digest)

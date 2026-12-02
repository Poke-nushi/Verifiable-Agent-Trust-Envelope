"""Cross-check the submitted action trace and its human-readable rendering."""
from collections import Counter
import builtins
import os.path
from pathlib import Path
import re
import stat
import subprocess
import sys
from types import ModuleType, SimpleNamespace

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from adc_bundle import CaseTimeout, MappingError, parse, record_inputs, rows, sha, wire

TRACE_PATH = "packages/agentic-datacenter-scenarios/src/agentic_datacenter/scenarios/trace.py"
TRACE_SHA256 = "c7b0829f1914e3783e23661c7c8d85547b649e49ce3bb21b59f897bceb31580b"
SCENARIO_PATH = "packages/agentic-datacenter-scenarios/src/agentic_datacenter/scenarios/scenario.py"
SCENARIO_SHA256 = "e8dd10e979dd23ea5657d116a54455991aede9b00133968e3f12004705f29eb5"
TRACE_FILE = "action_trace.jsonl"
DISPLAY_FILE = "action_trace.md"


def normalized_display(data):
    return "\n".join(line.rstrip() for line in data.splitlines()).rstrip()


def display_origin(traces, markdown):
    # A custom scenario may not be in the local catalog. The text reports elapsed
    # minutes. In that case check the relative clock against a single common origin.
    first = next((link for t in traces for link in t["links"]), None)
    stamp = re.search(r"^\| (-?[0-9]+):([0-5][0-9]) \|", markdown, re.MULTILINE)
    if first is None or stamp is None:
        return 0
    relative = int(stamp[1]) * 60 + int(stamp[2])
    return first["at_ms"] // 1000 - relative


def configured_scenario(catalog, scenario_id):
    # iterdir() surfaces catalog read errors. Inspect the requested entry before any peers.
    entries = {path.stem: path for path in catalog.LIBRARY.iterdir() if path.suffix == ".yaml"}
    path = entries.get(scenario_id)
    if path is None:
        if any(os.path.isfile(other) for other in entries.values()):
            return None
        raise RuntimeError("configured ADC scenario catalog has no definitions")
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise RuntimeError(f"configured ADC scenario {path.name} is not a regular file")
        return catalog.load_scenario(path)
    except (OSError, ValueError) as exc:
        # ADC wraps local YAML read and validation failures in ScenarioError (a ValueError).
        raise RuntimeError(f"cannot load configured ADC scenario {path.name} ({type(exc).__name__})") from exc


def make_projection(checkout, payload):
    # The formatter and trace producer are the published ADC serialization code.
    # Neither the ADC verifier nor the pack, its case labels or expected verdicts are loaded.
    from agentic_datacenter.scenarios import scenario as catalog
    if (sha((checkout / SCENARIO_PATH).read_bytes()) != SCENARIO_SHA256
            or sha(Path(catalog.__file__).read_bytes()) != SCENARIO_SHA256):
        raise RuntimeError("configured ADC scenario reader differs from the supported revision")
    scenario_id = payload["scenario"]
    if not isinstance(scenario_id, str):
        raise MappingError("scenario identifier must be a string", {"file": "manifest.json"})
    candidate = configured_scenario(catalog, scenario_id)
    known = candidate is not None and candidate.id == scenario_id and candidate.hash() == payload["scenario_hash"]
    if payload.get("criteria_only"):
        if not known:
            return {"catalog": None}
        return {"catalog": {"duration_s": candidate.duration_s,
                            "last_event_s": max((e.at_s for e in candidate.timeline), default=None),
                            "rules": [c.model_dump() for c in candidate.pass_criteria]}}
    data = (checkout / TRACE_PATH).read_bytes()
    if sha(data) != TRACE_SHA256:
        raise RuntimeError("configured ADC trace helper differs from the supported revision")
    module = ModuleType("pinned_adc_trace")
    exec(compile(data, str(checkout / TRACE_PATH), "exec", dont_inherit=True), module.__dict__)
    scenario = candidate if known else SimpleNamespace(id=scenario_id, timeline=[], warmup_s=0)
    action_trace, render_trace = module.action_trace, module.render_trace
    with record_inputs({"file": "decisions.jsonl"}, {"file": "change_log.jsonl"}):
        predicted = action_trace(payload["decisions"], payload["changes"], scenario)
    result = {"expected": predicted, "catalog_match": known}
    if payload["markdown"] is not None:
        try:
            if not known:
                scenario.warmup_s = display_origin(payload["submitted"], payload["markdown"])
            display = render_trace(payload["submitted"], scenario)
            result["display_matches"] = normalized_display(display) == normalized_display(payload["markdown"])
        except (KeyError, TypeError, ValueError, IndexError, AttributeError) as exc:
            result["render_error"] = str(exc)[:200]
    return result


def worker_reply(checkout, raw):
    try:
        payload = parse(raw)
        try:
            return wire(make_projection(checkout, payload))
        except MappingError as exc:
            if not exc.sources:
                raise
            return wire({"input_error": str(exc)[:200], "source_files": [s["file"] for s in exc.sources]})
    except Exception as exc:
        # Only the submitted-data stages above can attribute a failure to the bundle.
        return wire({"configuration_error": f"{type(exc).__name__}: {str(exc)[:260]}"})


def usable_catalog(catalog):
    if catalog is None:
        return True
    if not isinstance(catalog, dict) or type(catalog.get("duration_s")) is not int:
        return False
    if "last_event_s" not in catalog or type(catalog["last_event_s"]) not in (int, type(None)):
        return False
    rules = catalog.get("rules")
    return isinstance(rules, list) and all(
        isinstance(rule, dict) and isinstance(rule.get("metric"), str)
        and all(key in rule and type(rule[key]) in (int, float, type(None)) for key in ("min", "max"))
        for rule in rules)


def usable_trace(reply, payload):
    expected = reply.get("expected")
    if type(reply.get("catalog_match")) is not bool or not isinstance(expected, list):
        return False
    if len(expected) != len(payload["decisions"]) or not all(
        isinstance(row, dict) and isinstance(row.get("proposal_id"), str) and isinstance(row.get("schema"), str)
        and isinstance(row.get("links"), list) and all(isinstance(link, dict) for link in row["links"])
        for row in expected
    ):
        return False
    display = reply.keys() & {"display_matches", "render_error"}
    if payload["markdown"] is None:
        return not display
    return ((display == {"display_matches"} and type(reply["display_matches"]) is bool)
            or (display == {"render_error"} and isinstance(reply["render_error"], str)))


def source_projection(checkout, python, payload, location, *, timeout=20, files=None):
    try:
        result = subprocess.run([str(python), "-I", "-B", str(Path(__file__).resolve()), str(checkout)],
                                input=wire(payload), capture_output=True, timeout=timeout, check=True)
    except subprocess.TimeoutExpired as exc:
        raise CaseTimeout("ADC source projection helper timed out") from exc
    except subprocess.CalledProcessError as exc:
        detail = f"ADC source projection helper exited with status {exc.returncode}"
        if exc.stderr:
            # Cards may be published. Preserve a diagnostic fingerprint without copying local stderr.
            tail = exc.stderr.rstrip().rsplit(b"\n", 1)[-1]
            name = tail.partition(b":")[0][:64].decode("ascii", errors="replace")
            category = vars(builtins).get(name)
            label = name + ", " if isinstance(category, type) and issubclass(category, Exception) else ""
            detail += f" (stderr: {label}{len(exc.stderr)} bytes, SHA-256 {sha(exc.stderr)})"
        raise RuntimeError(detail) from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError("ADC source projection helper could not be run: " + str(exc)[:200]) from exc
    try:
        projected = parse(result.stdout)
    except MappingError as exc:
        raise RuntimeError("ADC source projection helper did not return readable JSON") from exc
    invalid = "ADC source projection helper returned an invalid response"
    if not isinstance(projected, dict):
        raise RuntimeError(invalid)
    if "configuration_error" in projected:
        if projected.keys() != {"configuration_error"} or not isinstance(projected["configuration_error"], str):
            raise RuntimeError(invalid)
        raise RuntimeError(projected["configuration_error"])
    if "input_error" in projected:
        names = projected.get("source_files")
        permitted = {"manifest.json"} if payload.get("criteria_only") else {"manifest.json", "decisions.jsonl", "change_log.jsonl"}
        if (projected.keys() != {"input_error", "source_files"} or not isinstance(projected["input_error"], str)
                or not isinstance(names, list) or not names
                or not all(isinstance(name, str) and name in permitted for name in names)):
            raise RuntimeError(invalid)
        sources = []
        for name in dict.fromkeys(names):
            source = dict(location) if name == location.get("file") else {"file": name}
            if files is not None and name in files:
                source["sha256"] = sha(files[name])
            sources.append(source)
        raise MappingError(projected["input_error"], *sources)
    if payload.get("criteria_only"):
        if "catalog" not in projected or not usable_catalog(projected["catalog"]):
            raise RuntimeError(invalid)
    elif not usable_trace(projected, payload):
        raise RuntimeError(invalid)
    return projected


def check_traces(files, manifest, decisions, changes, checkout, python, profile, review, native):
    if TRACE_FILE not in files:
        if DISPLAY_FILE in files:
            review.gap("display_without_structured_trace", {"file": DISPLAY_FILE})
        return
    if "decisions.jsonl" not in files or "change_log.jsonl" not in files:
        review.gap("trace_source_records_unavailable", {"file": TRACE_FILE})
        return
    traces = rows(files, TRACE_FILE)
    loc = {"file": TRACE_FILE, "sha256": sha(files[TRACE_FILE])}
    with record_inputs({"file": DISPLAY_FILE}):
        markdown = files[DISPLAY_FILE].decode("utf-8") if DISPLAY_FILE in files else None
    payload = {"scenario": manifest["scenario"], "scenario_hash": manifest.get("scenario_hash"),
               "decisions": [r.value for r in decisions], "changes": [r.value for r in changes],
               "submitted": [r.value for r in traces], "markdown": markdown}
    projected = source_projection(checkout, python, payload, loc, timeout=review.worker_timeout(20), files=files)
    known = projected["catalog_match"]
    native["trace_check"] = {"structured_rows": len(traces), "catalog_scenario_hash_matched": known,
                             "renderer_sha256": TRACE_SHA256}
    if not known:
        review.unchecked.add("scenario_mandates_and_absolute_trace_warmup")
    expected = {r["proposal_id"]: (r, d) for r, d in zip(projected["expected"], decisions, strict=True)}
    if len(expected) != len(decisions):
        raise MappingError("ambiguous proposal identities", {"file": "decisions.jsonl"})
    seen = set()
    commands_by_ref = {}
    for change in changes:
        # The pinned producer can omit a separately refused retry from the
        # proposal narrative. Its row and receipt still undergo the write checks.
        if change.source["line"] in review.refused_retry_lines:
            continue
        ref = change.value.get("decision_ref")
        if isinstance(ref, str):
            commands_by_ref.setdefault(ref.rpartition("#")[0], []).append(change)
    for row in traces:
        trace, source = row.value, row.source
        pid = trace.get("proposal_id")
        if not isinstance(pid, str):
            raise MappingError("invalid trace proposal identity", source)
        if pid not in expected:
            if "decisions.jsonl" in files:
                review.conflict("trace_without_proposal", source)
            continue
        exp, decision = expected[pid]
        if pid in seen:
            review.conflict("duplicate_trace_for_proposal", source, decision.source)
        seen.add(pid)
        if trace.get("schema") != exp["schema"]:
            review.gap("unsupported_trace_schema", source)
            continue
        current = dict(trace)
        links = current.pop("links", None)
        if not isinstance(links, list) or any(not isinstance(l, dict) for l in links):
            raise MappingError("invalid trace links", source)
        exp = dict(exp)
        expected_links = exp.pop("links")
        if not known and ("acted_for" in current or any(l.get("step") == "mandate_change" for l in links)):
            review.gap("trace_mandate_context_unavailable", source)
            current.pop("acted_for", None)
            links = [l for l in links if l.get("step") != "mandate_change"]
        if manifest.get("execution_specific"):
            # Served-gate receipt fields are in a separate execution-specific attachment.
            for name in ("receipt", "signature"):
                exp.pop(name, None)
                current.pop(name, None)
        if any(k not in current or profile.jcs(current[k]) != profile.jcs(v) for k, v in exp.items()):
            review.conflict("trace_summary_differs_from_decision", source, decision.source)
        if set(current) - set(exp):
            review.gap("unsupported_trace_attributes", source)
        found = [profile.jcs(link) for link in links]
        wanted = [profile.jcs(link) for link in expected_links]
        joined = commands_by_ref.get(decision.value.get("decision_ref"), [])
        # ADC renders command links from the human reason. Also bind them to the
        # actual decision reference. A missing narrative link can otherwise occur
        # on both sides of the render comparison while a write is still recorded.
        linked = Counter()
        for change in joined:
            with record_inputs(change.source):
                c = change.value
                link = {"step": "command", "at_ms": c["time_ms"], "observed_by": "command service",
                        "tag": c["tag"], "old": c.get("old"), "new": c.get("new"),
                        "accepted": c["accepted"], "code": c.get("code"), "by": c.get("actor")}
                linked[profile.jcs(link)] += 1
        if found != wanted or linked - Counter(found):
            review.conflict("trace_links_differ_from_source_records", source, decision.source,
                            *(c.source for c in joined))
    for pid in sorted(expected.keys() - seen):
        review.conflict("proposal_missing_from_submitted_trace", expected[pid][1].source, loc)
    if DISPLAY_FILE in files:
        display_loc = {"file": DISPLAY_FILE, "sha256": sha(files[DISPLAY_FILE])}
        if projected.get("display_matches") is not True:
            review.gap("human_trace_not_confirmed_by_structured_trace", display_loc, loc)


if __name__ == "__main__":
    sys.stdout.buffer.write(worker_reply(Path(sys.argv[1]), sys.stdin.buffer.read()))

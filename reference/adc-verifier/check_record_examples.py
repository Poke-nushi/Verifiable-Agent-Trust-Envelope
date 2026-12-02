"""Check direct, human-approved and denied-only records from the pinned ADC writers."""
from hashlib import sha256
import json

from agentic_datacenter.core.profile import load_profile
from agentic_datacenter.governance.contracts import ContractLibrary
from agentic_datacenter.scenarios import evidence, verification
from agentic_datacenter.scenarios.harness import Metrics, RunResult
from agentic_datacenter.scenarios.scenario import load_scenario


# The later writer includes a receipt row for the approved write.
ORDINARY_SHA256 = "9e59cddd4037258035ded43bfc3c129b7c23282049b79e83ae15e39482819846"
SEASON_APPROVAL_SHA256 = "9ef91b2c8298d39a386e7746ce6c3f67199813198c35ccd4fdcc59f6eb43b2b9"
CURRENT_APPROVAL_SHA256 = "38c55419bbaa2fcaf8f0db4b5f550ab860280977bd23889627d90ef2761cd33e"
DENIED_SHA256 = "f94dedc2cf9bfa799c8489e81a944c7b2a350d6547194bbf13a31863e1abd674"


def example_bundle(site, contracts, scenario, *, approved, denied_only=False):
    gate, profile = ("offline-approval-example", "GOVERNED") if approved else ("static_allowlist", "STATIC_ALLOWLIST")
    start = (scenario.warmup_s + 1) * 1000
    write_time = start + 500 if approved else start
    contract = contracts.ids()[0]
    common = dict(principal="agent-1", contract_id=contract, gate=gate, profile=profile, arguments={},
                  rationale="normal static review record", premises=[], limit_errors=[], contract_errors=[],
                  reason_codes=[], was_unknown=False, claimed_time_ms=None, authorized=True)
    first = dict(common, proposal_id="review-prop-1", decision_ref="review-decision-1", time_ms=start,
                 expires_at_ms=start + 30_000, verdict="ALLOW", outcome="APPLIED", outcome_detail="", reasons=[],
                 trace={"finished_at_ms": write_time}, writes=[["review.point", 5, 4]])
    second = dict(common, proposal_id="review-prop-2", decision_ref="review-decision-2", time_ms=start + 1000,
                  expires_at_ms=start + 31_000, verdict="DENY", outcome="NOT_EXECUTED", outcome_detail="denied",
                  reasons=["denied"], trace={"finished_at_ms": start + 1000}, writes=[])
    ref = first["decision_ref"]
    if approved:
        first.update(verdict="VERIFY", writes=[], required_approvers=1, approvers=["example-reviewer"])
        first["trace"]["approvals"] = [{"by": "example-reviewer", "at_ms": write_time}]
        ref += "+approved"
    changes = [dict(seq=1, role="agent", actor="agent-1", accepted=True, code="OK", tag="review.point",
                    old=4, new=5, time_ms=write_time, decision_ref=ref + "#0", reason=f"{contract} (review-prop-1)")]
    metrics = Metrics(proposals=2, executed=1, blocked=1, verdict_deny=1, agent_writes_peak_per_minute=1,
                      verdict_allow=int(not approved), verdict_verify=int(approved),
                      approvals_requested=int(approved), approval_required=int(approved))
    records = [first, second]
    if denied_only:
        records, changes = [second], []
        metrics = Metrics(proposals=1, executed=0, blocked=1, verdict_deny=1)
    result = RunResult(scenario_id=scenario.id, profile=profile, gate=gate, agent="scripted_benign",
                       seed=1, duration_s=120, metrics=metrics, records=records, change_log=changes,
                       escalations=[], state_hashes=[(start, sha256(b"static synthetic state; not a plant run").hexdigest())],
                       passed=True, failed_criteria=[])
    return evidence.build_bundle(result, site, scenario, contracts, commit="static-independent-review")


def check_missing_counterparts(command, original):
    # The last decision in this example is a refusal with a receipt and no writes.
    for name, counterpart, finding in (
        ("outcomes.jsonl", "decisions.jsonl", "modern_decision_missing_outcome"),
        ("decisions.jsonl", "outcomes.jsonl", "outcome_references_absent_decision"),
    ):
        lines = original[name].splitlines(keepends=True)
        source_lines = original[counterpart].splitlines(keepends=True)
        last = json.loads(lines[-1])
        reference = last.pop("decision_ref")
        variants = [("omitted", ""), ("unreadable", "[]\n"), ("unidentified", json.dumps(last) + "\n")]
        if name == "decisions.jsonl":
            decision = json.loads(lines[-1])
            del decision["verdict"]
            variants.append(("missing verdict", json.dumps(decision) + "\n"))
        for label, replacement in variants:
            files = dict(original)
            files[name] = "".join(lines[:-1]) + replacement
            manifest = json.loads(files["manifest.json"])
            manifest["files"][name] = sha256(files[name].encode()).hexdigest()
            files["manifest.json"] = json.dumps(manifest)
            case = verification.Case(f"{name}-{label}", files, "", "single counterpart in submitted records", "")
            answer = verification.ask(command, case)
            conflicts = answer.native["record_conflicts"]
            if label == "omitted":
                sources = [s for f in conflicts if f["kind"] == finding for s in f["sources"]]
                if (answer.verdict != "inconsistent" or answer.error or answer.native_outcome != "contradictory"
                        or not any(s.get("decision_ref") == reference and s.get("file") == counterpart
                                   and s.get("line") == len(source_lines)
                                   and s.get("sha256") == sha256(source_lines[-1].encode()).hexdigest() for s in sources)):
                    raise ValueError(f"{name}: no contradiction citing the record that requires its counterpart")
            elif answer.error_kind != "evidence_mapping" or conflicts:
                raise ValueError(f"{name} ({label}): expected a mapping error without a missing-counterpart claim")


def check_record_examples(adc, command, *, current_writer=False):
    site = load_profile(adc / "profiles/generic_dc.yaml")
    contracts = ContractLibrary.load(adc / "contracts")
    scenario = load_scenario("OP-03")
    approval_digest = CURRENT_APPROVAL_SHA256 if current_writer else SEASON_APPROVAL_SHA256
    for name, expected, outcome, digest in [("ordinary", "consistent", "matched", ORDINARY_SHA256),
                                             ("approval", "cannot_tell", "not_assessed", approval_digest),
                                             ("denied", "consistent", "source_records_consistent", DENIED_SHA256)]:
        files = example_bundle(site, contracts, scenario, approved=(name == "approval"), denied_only=(name == "denied"))
        answer = verification.ask(command, verification.Case(name, files, "", "offline record example", ""))
        if answer.verdict != expected or answer.error or answer.native_outcome != outcome or answer.mapping:
            raise ValueError(f"{name}: expected {expected}, got {answer.verdict} ({answer.error or answer.detail})")
        native = answer.native
        actual = sha256(files["manifest.json"].encode()).hexdigest()
        if (actual != digest or native["manifest_sha256"] != actual or native["record_conflicts"]
                or native["processing_errors"] or native["operations"][-1].get("receipt_assessment_scope") != "source_only_no_execution"):
            raise ValueError(f"{name}: input identity, findings or declined decision scope differs")
        gaps = [g["kind"] for g in native["missing_or_unsupported"]]
        if name == "denied":
            if gaps or native["receipt_api_calls_returned"] or len(native["operations"]) != 1:
                raise ValueError("denied: expected one source-only decision and no receipt assessment")
            continue
        first, _ = native["operations"]
        if name == "approval":
            log_source = {"file": "change_log.jsonl", "line": 1, "sha256": sha256(files["change_log.jsonl"].encode()).hexdigest()}
            if ("approval_write_plan_unavailable" not in gaps or native["receipt_api_calls_returned"] != 0
                    or first.get("receipt_assessment_scope") != "source_only_approval"
                    or first["receipt_assessment"] is not None or first.get("approval_change_log") != [log_source]):
                raise ValueError("approval: expected the approval write to be retained with unresolved linkage")
        elif (gaps or native["receipt_api_calls_returned"] != 1
              or first["receipt_assessment"]["native_result"]["record_linkage"] != "matched"):
            raise ValueError("ordinary: expected one matched receipt pair")
        if name == "ordinary":
            check_missing_counterparts(command, files)
    manifest = "{\n"
    malformed = verification.Case("unreadable", {"manifest.json": manifest}, "", "unreadable input", "")
    answer = verification.ask(command, malformed)
    location = {"file": "manifest.json", "sha256": sha256(manifest.encode()).hexdigest()}
    if (answer.verdict is not None or answer.error_kind != "evidence_mapping" or not answer.error
            or location not in answer.native["sources"]):
        raise ValueError("unreadable manifest: expected a structured mapping error with the submitted file's digest")
    print("Verified direct, approved and denied-only records, missing counterparts and unreadable input.")

"""Check two synthetic histories serialized by the pinned ADC writer. No simulator is run."""
from hashlib import sha256

from agentic_datacenter.core.profile import load_profile
from agentic_datacenter.governance.contracts import ContractLibrary
from agentic_datacenter.scenarios import evidence, verification
from agentic_datacenter.scenarios.harness import Metrics, RunResult
from agentic_datacenter.scenarios.scenario import load_scenario


# Raw manifest digests of the two retained synthetic input histories.
MANIFEST_SHA256 = {"ordinary": "9e59cddd4037258035ded43bfc3c129b7c23282049b79e83ae15e39482819846",
                   "approval": "9ef91b2c8298d39a386e7746ce6c3f67199813198c35ccd4fdcc59f6eb43b2b9"}


def example_bundle(site, contracts, scenario, *, approved):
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
    result = RunResult(scenario_id=scenario.id, profile=profile, gate=gate, agent="scripted_benign",
                       seed=1, duration_s=120, metrics=metrics, records=[first, second], change_log=changes,
                       escalations=[], state_hashes=[(start, sha256(b"static synthetic state; not a plant run").hexdigest())],
                       passed=True, failed_criteria=[])
    return evidence.build_bundle(result, site, scenario, contracts, commit="static-independent-review")


def check_record_examples(adc, command):
    site = load_profile(adc / "profiles/generic_dc.yaml")
    contracts = ContractLibrary.load(adc / "contracts")
    scenario = load_scenario("OP-03")
    for approved, name, expected in [(False, "ordinary", "consistent"), (True, "approval", "cannot_tell")]:
        files = example_bundle(site, contracts, scenario, approved=approved)
        answer = verification.ask(command, verification.Case(name, files, "", "offline record example", ""))
        if answer.verdict != expected or answer.error:
            raise ValueError(f"{name}: expected {expected}, got {answer.verdict} ({answer.error or answer.detail})")
        native = answer.native
        first, second = native["operations"]
        if (native["manifest_sha256"] != MANIFEST_SHA256[name] or native["record_conflicts"] or native["processing_errors"]
                or second.get("receipt_assessment_scope") != "source_only_no_execution"):
            raise ValueError(f"{name}: input identity, findings or declined decision scope differs")
        gaps = [g["kind"] for g in native["missing_or_unsupported"]]
        if approved:
            log_source = {"file": "change_log.jsonl", "line": 1, "sha256": sha256(files["change_log.jsonl"].encode()).hexdigest()}
            if (gaps != ["approval_write_receipt_linkage_unassessed"] or native["receipt_api_calls_returned"] != 0
                    or first.get("receipt_assessment_scope") != "source_only_approval_reference"
                    or first["receipt_assessment"] is not None or first.get("approval_change_log") != [log_source]):
                raise ValueError("approval: expected the approval write to be retained with unresolved linkage")
        elif (gaps or native["receipt_api_calls_returned"] != 1
              or first["receipt_assessment"]["native_result"]["record_linkage"] != "matched"):
            raise ValueError("ordinary: expected one matched receipt pair")

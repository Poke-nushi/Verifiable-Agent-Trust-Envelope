"""Project admitted simulator records to unsigned inputs for VATE's receipt-pair API."""
from datetime import datetime, timezone
import re
import types
from pathlib import Path

from adc_bundle import need, sha, wire

PROFILE = "VATE-AL2-Verifier-Admission-v0.3"
ISSUER = "urn:vate:example:adc-receipt-projection"
ADC_REFERENCE_COMMIT = "6fe3a7bd11d452532ab5391ec8c2a3bee9e91cea"
ADC_RECORDS_PATH = "packages/agentic-datacenter-scenarios/src/agentic_datacenter/scenarios/records.py"
ADC_RECORDS_SHA256 = "887d36a817e45c52f561920edda69870ee2f60b141749423b58e3fa2b8a88692"


def load_profile(checkout):
    """Use ADC's canonical step digest and nominal clock from operator-selected, pinned code."""
    source = Path(checkout) / ADC_RECORDS_PATH
    data = source.read_bytes()
    observed = sha(data)
    if observed != ADC_RECORDS_SHA256:
        raise RuntimeError(f"configured ADC records helper differs from the supported revision "
                           f"(observed SHA-256 {observed}, expected {ADC_RECORDS_SHA256})")
    module = types.ModuleType("pinned_adc_records")
    exec(compile(data, str(source), "exec", dont_inherit=True), module.__dict__)
    return module


def text(value, name):
    need(isinstance(value, str) and bool(value), "missing or invalid " + name)
    return value


def instant(profile, value):
    need(type(value) is int, "simulated time must be an integer in milliseconds")
    return profile.time_utc(value)


_RFC3339 = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2})[Tt]([0-9]{2}:[0-9]{2}:[0-9]{2})"
                      r"(?:\.([0-9]+))?([Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")


def timestamp_key(value):
    """Compare instants exactly, including fractions beyond Python's microsecond precision."""
    match = _RFC3339.fullmatch(value) if isinstance(value, str) else None
    need(match, "unsupported RFC 3339 timestamp")
    date, clock, fraction, offset = match.groups()
    zone = "+00:00" if offset.upper() == "Z" else offset
    moment = datetime.fromisoformat(date + "T" + clock + zone)
    return moment.astimezone(timezone.utc), (fraction or "").rstrip("0")


def descriptor(binding):
    need(isinstance(binding, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", binding),
         "unrecognized ADC action digest")
    return {"type": "profile_defined_digest", "preimage_profile": "adc-action-binding/1",
            "canonicalization": "RFC8785", "digest": {"alg": "sha-256", "value": binding[7:]}}


def gate_findings(decision):
    """Keep what ADC reported about the gate, with its own words and tri-state premises."""
    found = {k: decision[k] for k in ("contract_errors", "limit_errors", "gate_overreach") if decision.get(k)}
    premises = [p for p in decision.get("premises", []) if p["holds"] is not True]
    if premises:
        found["premises_not_established"] = premises
    return found


def run_id(manifest):
    fields = ("scenario_hash", "gate", "agent", "identity", "seed", "duration_s")
    if not all(manifest.get(key) is not None for key in fields):
        return None
    return "urn:vate:adc:simulated-run:" + sha(wire({k: manifest[k] for k in fields}))


def admission(row, manifest, run, profile):
    dec = row.value
    contract = text(dec["contract_id"], "contract")
    actor = text(dec["principal"], "principal")
    proposal = text(dec["proposal_id"], "proposal_id")
    gate = text(dec["gate"], "gate")
    need(isinstance(dec["arguments"], dict) and isinstance(dec["writes"], list)
         and all(isinstance(w, list) and len(w) >= 2 and isinstance(w[0], str) for w in dec["writes"]),
         "cannot reconstruct the authorized step")
    binding = profile.record_binding(dec)
    return {
        "version": "vate-0.3", "profile": PROFILE, "receipt_type": "admission",
        "receipt_id": f"{run}:{dec['decision_ref']}", "proof": {"format": "none"},
        "issued_at": instant(profile, dec["time_ms"]), "expires_at": instant(profile, dec["expires_at_ms"]),
        "verifier": {"id": ISSUER}, "evidence": [],
        "subject": {"actor": actor, "principal": actor, "runtime": run},
        "policy": {"policy_id": gate, "policy_version": manifest["code_commit"], "policy_ref": f"{run}:gate:{gate}"},
        "request": {"request_id": proposal, "transaction_id": f"{run}:{proposal}", "action": contract,
                    "input_hash": "sha-256:" + binding[7:], "action_binding": descriptor(binding),
                    "constraints": {"tool_allowlist": [contract]}},
        "decision": {"outcome": "allow", "reason_codes": ["POLICY_MATCH"]},
        "adc_projection": {"source": row.source, "binding_in_source": "action_binding" in dec,
                           "time_anchor_in_manifest": "time_anchor_utc" in manifest},
    }


def post(row, adm, run, profile, completed_ms=None):
    out = row.value
    proposal = text(out["proposal_id"], "proposal_id")
    writes = out["writes"]
    binding = descriptor(out["action_binding"])
    started = min((w["time_ms"] for w in writes), default=out["time_ms"])
    stamp = out["time_utc"]
    canonical = instant(profile, out["time_ms"])
    # Canonicalize only equivalent source instants. A discrepant declared time
    # remains the outcome's own value and has a separate ADC source finding.
    if timestamp_key(stamp) == timestamp_key(canonical):
        stamp = canonical
    return {
        "version": "vate-0.3", "profile": PROFILE, "receipt_type": "post_execution",
        "receipt_id": f"{run}:post:{proposal}", "proof": {"format": "none"},
        "issued_at": stamp, "issuer": {"id": ISSUER, "role": "broker"},
        "admission": {"receipt_id": adm["receipt_id"], "uri": adm["receipt_id"],
                      "digest": {"alg": "sha-256", "value": sha(wire(adm))}, "decision": "allow"},
        "execution": {"transaction_id": f"{run}:{proposal}", "runtime": run,
                      "started_at": instant(profile, started),
                      "finished_at": stamp if completed_ms is None else instant(profile, completed_ms),
                      "effective_request_hash": "sha-256:" + binding["digest"]["value"], "action_binding": binding},
        "result": {"outcome": {"APPLIED": "success", "REJECTED": "failed"}[out["outcome"]],
                   "output_hash": "sha-256:" + sha(wire(out)),
                   "side_effects": [{"resource": w["tag"], "tool": adm["request"]["action"], "value": w["read_back"]}
                                    for w in writes if w["accepted"]],
                   # ADC gate findings belong in the assessment detail. Only the projected
                   # receipt's constraints belong here; the linkage evaluator checks them.
                   "policy_violations": []},
        "adc_projection": {"source": row.source, "source_issuer": out["issuer"]},
    }

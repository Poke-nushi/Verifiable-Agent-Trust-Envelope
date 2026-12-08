"""Read one recorded purchase from a terminal A2A Task and a separately delivered VATE receipt."""
from __future__ import annotations

import argparse
import base64
from decimal import Decimal
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE.parent / name) for name in (
    "receipt-linkage-example", "recipient-assessment", "vate-verifier-core",
)]
from recipient_example import parse_receipt
from vate_recipient import AssessmentError, RecipientAssessor
from vate_verifier_core import safe_decimal_amount


UPSTREAM = "bea7adcf5db7c051e209cbebf4e323395d841bc3"
RECEIPTS = ROOT / "examples/receipts"
ADMISSION = RECEIPTS / "admission-attenuate-max-amount.example.json"
POSTS = {
    "within": RECEIPTS / "post-execution-success.example.json",
    "over": RECEIPTS / "post-execution-effective-constraints-exceeded.example.json",
}
AUTHORITY = "urn:example:purchase-task-recorder"
EVIDENCE_TYPE = "application/vnd.agentactioncapsule.a2a-task-evidence+json"


def select_source(source: Path) -> None:
    """Use the same native recorder, verifier and capsule implementation for capture and replay."""
    source = source.resolve()
    head = subprocess.check_output(["git", "-C", source, "rev-parse", "HEAD"], text=True).strip()
    paths = ["examples/a2a-task-evidence", "python/capsule_emit"]
    changes = subprocess.check_output(["git", "-C", source, "status", "--porcelain", "--", *paths])
    if head != UPSTREAM or changes:
        raise ValueError(f"use a clean capsule-evidence checkout at {UPSTREAM}")
    sys.path[:0] = [str(source / paths[0]), str(source / "python")]


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def read_bytes(path: Path) -> bytes:
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError(f"file exceeds 1 MiB: {path.name}")
    return raw


def split_task(task: dict):
    from evidence_extension import EXTENSION_URI

    evidence = [a for a in task["artifacts"] if EXTENSION_URI in a.get("extensions", [])]
    business = [a for a in task["artifacts"] if EXTENSION_URI not in a.get("extensions", [])]
    if len(evidence) != 1 or len(evidence[0]["parts"]) != 1:
        raise ValueError("expected one task-evidence artifact containing one part")
    part = evidence[0]["parts"][0]
    if part.get("mediaType") != EVIDENCE_TYPE:
        raise ValueError("unexpected evidence part media type")
    bundle = parse_receipt(base64.b64decode(part["raw"], validate=True))
    return bundle, evidence[0], business


def native_result(task: dict, business: list, bundle: dict, authority: str, trust):
    from verifier import ObservedTaskContext, verify_evidence_bundle

    observed = ObservedTaskContext(
        authority, task["id"], task["contextId"], task["status"]["state"],
        frozenset(a["artifactId"] for a in business),
    )
    return verify_evidence_bundle(bundle, observed_task=observed, trust=trust)


def citation_in(bundle: dict, business: list, transaction: str) -> str | None:
    if len(business) != 1:
        return None
    artifact = business[0]
    if artifact["artifactId"] != transaction or artifact.get("name") != "commerce.purchase":
        return None
    parts = artifact.get("parts")
    if (not isinstance(parts, list) or len(parts) != 1
            or not isinstance(parts[0], dict) or set(parts[0]) != {"text"}):
        return None
    text = parts[0]["text"]
    if not isinstance(text, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", text):
        return None
    projection = {"artifactId": transaction, "name": artifact["name"],
                  "contentCommitment": sha(text.encode("ascii"))}
    payload = bundle.get("taskEvidencePayload")
    if not isinstance(payload, dict) or payload.get("nonEvidenceArtifacts") != [projection]:
        return None
    return text.removeprefix("sha256:")


def payload_digests_match(payload: dict, evidence_id: str, capsule: dict) -> bool:
    """Check the recorder's evidence ID and the signed capsule's input digest against the same payload."""
    from capsule_emit.verify import verify_input_digest
    from evidence_extension import canonical_json_digest

    return evidence_id == canonical_json_digest(payload) and verify_input_digest(capsule, payload).ok


def reference_matches(task: dict, evidence_artifact: dict, bundle: dict) -> bool:
    from capsule_emit.canonicalization import compute_capsule_id
    from evidence_extension import EXTENSION_URI, RECORD_PROFILE_URI, canonical_json_digest

    try:
        reference = task["metadata"][EXTENSION_URI]
        payload, manifest, capsule = (bundle[key] for key in ("taskEvidencePayload", "manifest", "capsule"))
        if not all(isinstance(item, dict) for item in (reference, payload, manifest, capsule)):
            return False
        producer = {"capsuleId": capsule["capsule_id"], "keyId": capsule["key_id"],
                    "signature": capsule["signature"]}
        return (
            reference == evidence_artifact["metadata"][EXTENSION_URI] == bundle["taskEvidenceReference"]
            and reference["extensionVersion"] == bundle["extensionVersion"] == "1"
            and reference["recordProfile"] == bundle["recordProfile"] == RECORD_PROFILE_URI
            and reference["terminalState"] == task["status"]["state"] == "TASK_STATE_COMPLETED"
            and reference["deliveryMode"] == "EVIDENCE_ARTIFACT"
            and reference["evidenceStatus"] == "EVIDENCE_STATUS_EXTERNALLY_REGISTERED"
            and reference["evidenceId"] == bundle["evidenceId"]
            and payload_digests_match(payload, bundle["evidenceId"], capsule)
            and reference["coreManifestDigest"] == bundle["coreManifestDigest"] == canonical_json_digest(manifest)
            and manifest["taskEvidencePayload"] == payload and manifest["producerEnvelope"] == producer
            and compute_capsule_id(capsule) == capsule["capsule_id"]
        )
    except (KeyError, TypeError, AttributeError, ValueError):
        # A readable Task can omit a reference or carry incomplete evidence.
        return False


def task_blocker(report: dict) -> str | None:
    """Identify the first unmet prerequisite for using this Task's receipt citation."""
    if not report["selected_purchase"]:
        return "purchase_selection_mismatch"
    states = report["upstream"]
    evidence_checks = (
        "contentBinding", "taskBinding", "producerSignature", "localInclusion", "checkpointSignature",
    )
    if not report["task_reference"] or any(states[name] != "PASS" for name in evidence_checks):
        return "task_evidence_unverified"
    if states["identityAuthorityBinding"] != "PASS" or states["externalRegistration"] != "PASS":
        return "trust_not_verified"
    if report["cited_receipt_sha256"] is None:
        return "receipt_citation_unverified"
    return None


def missing_receipt_reason(review: dict, admission: dict, limit: dict | None) -> str:
    """Check the receiver's admission before telling it to wait for another file."""
    issues = {(issue["input"], issue["kind"]) for issue in review["input_issues"]}
    if issues != {("post", "not_supplied")}:
        return "admission_not_usable"
    attenuation = admission.get("attenuation", {})
    if (admission["decision"]["outcome"] != "attenuate" or attenuation.get("require_new_permit")
            or attenuation.get("mode") == "require_new_permit"):
        return "admission_not_usable"
    # The receipt API has checked the admission schema, including any max_amount.
    if limit is None or safe_decimal_amount(limit["value"]) is None:
        return "amount_not_comparable"
    return "awaiting_receipt"


def assess(task_raw: bytes, selection: dict, admission_raw: bytes, post_raw: bytes | None) -> dict:
    from verifier import TrustConfig

    task, admission = parse_receipt(task_raw), parse_receipt(admission_raw)
    bundle, evidence, business = split_task(task)
    trust = TrustConfig({selection["ts_url"]: selection["ts_public_key_pem"].encode("ascii")},
                        {selection["authority"]: frozenset([selection["producer_key"]])})
    native = native_result(task, business, bundle, selection["authority"], trust)
    states = {k: value["state"] for k, value in native.to_dict().items()}
    request = admission["request"]
    expected_purchase = (
        sha(admission_raw) == selection["admission_file_sha256"]
        and request["action"] == "commerce.purchase"
        and (task["id"], task["contextId"]) == (request["a2a_task_id"], request["a2a_context_id"])
    )
    limit = None
    if expected_purchase:
        limit = admission.get("attenuation", {}).get("effective_constraints", {}).get("max_amount")
    cited = citation_in(bundle, business, request["transaction_id"])
    raw_match = None if cited is None or post_raw is None else sha(post_raw) == cited
    result = {
        "task_file_sha256": sha(task_raw), "evidence_id": bundle.get("evidenceId"), "upstream": states,
        "selected_purchase": expected_purchase, "task_reference": reference_matches(task, evidence, bundle),
        "cited_receipt_sha256": cited, "receipt_supplied": post_raw is not None,
        "received_receipt_matches": raw_match,
        "vate": None, "receipt_task_matches": None, "limit": limit, "receipt_amount": None,
        "reported_amount": "not_assessed", "not_assessed_reason": None,
    }
    result["not_assessed_reason"] = task_blocker(result)
    if result["not_assessed_reason"] is not None:
        return result
    if raw_match is False:
        result["not_assessed_reason"] = "receipt_digest_mismatch"
        return result

    assessor = RecipientAssessor(expected_api_contract="vate-recipient-assessment-api-v1")
    review = assessor.assess_receipts(admission_raw, post_raw)["native_result"]
    if post_raw is None:
        result["not_assessed_reason"] = missing_receipt_reason(review, admission, limit)
        return result
    result["vate"] = {
        "record_linkage": review["record_linkage"], "core": review["core_result"],
        "amount_failures": review["side_effect_check_failures"], "not_checked": review["not_checked"],
    }
    if review["core_result"] is None:
        result["not_assessed_reason"] = "vate_inputs_invalid"
        result["vate"]["input_issues"] = review["input_issues"]
        return result
    post = parse_receipt(post_raw)
    execution = post["execution"]
    result["receipt_task_matches"] = ((execution.get("a2a_task_id"), execution.get("a2a_context_id"))
                                      == (task["id"], task["contextId"]))
    if not result["receipt_task_matches"]:
        result["not_assessed_reason"] = "receipt_task_mismatch"
        return result
    effects = post["result"]["side_effects"]
    if (limit and len(effects) == 1 and effects[0].get("type") == request["action"]
            and effects[0].get("amount", {}).get("currency") == limit["currency"]):
        result["receipt_amount"] = effects[0]["amount"]
    amount = result["receipt_amount"]
    matched = review["record_linkage"] == "matched"
    limit_violation = review["core_result"]["reason_codes"] == ["POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED"]
    if not matched and not limit_violation:
        result["not_assessed_reason"] = "vate_linkage_mismatch"
    elif amount is None:
        result["not_assessed_reason"] = "amount_not_comparable"
    elif matched:
        result["reported_amount"] = "within_limit"
    elif (review["side_effect_check_failures"]
          and Decimal(str(amount["value"])) > Decimal(str(limit["value"]))):
        result["reported_amount"] = "over_limit"
    else:
        result["not_assessed_reason"] = "vate_linkage_mismatch"
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--receiver", type=Path, required=True, help="receiver's trusted selection")
    parser.add_argument("--task", type=Path, required=True, help="saved GetTask result")
    parser.add_argument("--admission", type=Path, default=ADMISSION)
    parser.add_argument("--post", type=Path, help="omit when the receipt has not arrived")
    args = parser.parse_args()
    try:
        select_source(args.upstream)
        result = assess(read_bytes(args.task), parse_receipt(read_bytes(args.receiver)),
                        read_bytes(args.admission), read_bytes(args.post) if args.post else None)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError,
            AssessmentError, subprocess.CalledProcessError) as exc:
        parser.exit(2, f"could not assess purchase: {exc}\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

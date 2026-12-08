"""Buyer's offline assessment of signed merchant and observer order reports."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "recipient-jcs-signature-authority")]
import jcs_recipient_trial as jcs
from order_replay import local_path
import order_review
from authority import b
from package_intake import decode as decode_json
from post_report_grant import assess_post_grant, validate_post_grants


STORE_CLAIM = "merchant_accepted_order"
OBSERVER_CLAIM = "observer_saw_order"
CONCLUSIONS = {STORE_CLAIM: "merchant_reported_acceptance", OBSERVER_CLAIM: "observer_reported_readback"}


def order_binding(effective):
    return b.action_binding(b.decode(effective))


def input_directories(buyer, delivery):
    buyer, delivery = local_path(buyer), local_path(delivery)
    order_review.need(buyer.is_dir() and delivery.is_dir(), "EXPECTED_ORDER_INPUT_DIRECTORIES")
    overlap = (any(buyer.samefile(parent) for parent in (delivery, *delivery.parents))
               or any(delivery.samefile(parent) for parent in buyer.parents))
    order_review.need(not overlap, "OVERLAPPING_ORDER_INPUT_DIRECTORIES")
    return buyer, delivery


def read(directory, name, limit=jcs.LIMIT, *, optional=False):
    order_review.need(name not in ("", ".", "..") and Path(name).name == name, "EXPECTED_LOCAL_ORDER_FILENAME")
    path = local_path(directory / name)
    try:
        return order_review.read_file(path, limit)
    except FileNotFoundError:
        if optional:
            return None
        raise


def receiver_policy(trial, raw):
    policy = b.decode(raw)
    legacy = trial.legacy
    fields = ("contract", "purchase", "admission_ref", "issuers", "grants", "evaluation_time")
    if not legacy.exact(policy, fields) or policy["contract"] != "mock-store-order-report-grants-v1":
        raise ValueError("Expected the mock-store order policy and its six fields")
    try:
        b.validate_reference(policy["admission_ref"])
    except ValueError as exc:
        raise ValueError("Invalid admission_ref") from exc
    if not isinstance(policy["issuers"], dict) or not policy["issuers"]:
        raise ValueError("issuers must contain the buyer's enrolled issuers")
    keys = {}
    for identity, entry in policy["issuers"].items():
        if not (legacy.text(identity) and legacy.exact(entry, ("role", "key")) and legacy.text(entry["role"])
                and legacy.exact(entry["key"], ("key_sha256", "spki_der_base64"))):
            raise ValueError("Invalid issuers entry")
        key = entry["key"]
        fingerprint = key["key_sha256"]
        if not isinstance(fingerprint, str) or not jcs.HEX.fullmatch(fingerprint):
            raise ValueError("Invalid issuers key_sha256")
        if keys.setdefault(fingerprint, key) != key:
            raise ValueError("Conflicting issuers key entries for the same key_sha256")
    groups = policy["grants"]
    if not isinstance(groups, dict) or groups.keys() - CONCLUSIONS.keys():
        raise ValueError("grants must map supported order claims to grant arrays")
    count = 0
    for claim, grants in groups.items():
        try:
            validate_post_grants(legacy, grants, keys)
        except ValueError as exc:
            raise ValueError(f"{claim}: {exc}") from exc
        count += len(grants)
    if count > 64:
        raise ValueError("Expected at most 64 grants across all claims")
    key_policy = {"contract": legacy.POLICY_CONTRACT, "evaluation_time": policy["evaluation_time"],
                  "verification_keys": list(keys.values()), "grants": []}
    return policy, b.encode(key_policy)


def check_order_times(admission, statement, view, selected_at, evaluated_at):
    """Check the ledger commit independently, then the chronology claimed by the report."""
    ledger = view["order_timing"]
    recorded, commit_window = None, "not_assessed"
    timestamp = b.core.parse_time
    if view["readback_status"] == "recorded":
        recorded = timestamp(ledger["recorded_at"])
        if admission is not None:
            try:
                permit = b.decode(admission)
                within = timestamp(permit["issued_at"]) <= recorded <= timestamp(permit["expires_at"])
                commit_window = "matched" if within else "mismatch"
            except (ValueError, TypeError, KeyError, OverflowError):
                commit_window = "mismatch"
    if statement is None:
        return commit_window, "not_assessed"
    try:
        started = timestamp(statement["execution"]["started_at"])
        finished = timestamp(statement["execution"]["finished_at"])
        selected = timestamp(selected_at)
        evaluated = timestamp(evaluated_at)
        consistent = (selected <= started <= finished <= timestamp(statement["issued_at"]) <= evaluated
                      and (ledger["received_at"] is None or selected <= timestamp(ledger["received_at"]) <= evaluated)
                      and (recorded is None or started <= recorded <= finished))
    except (ValueError, TypeError, KeyError, OverflowError):
        consistent = False
    if not consistent or commit_window == "mismatch" or ledger["status"] == "conflict":
        return commit_window, "mismatch"
    complete = commit_window == "matched" and ledger["status"] == "no_conflict"
    return commit_window, "matched" if complete else "not_assessed"


def verifier_identity(verifier):
    sources = {**order_review.reader_sources(), **verifier["source_files"], **verifier["authority_source"]}
    for name in ("reference/mock-store/order_report_issuer.py", "reference/mock-store/order_replay.py",
                 "reference/recipient-inbox/recipient_inbox.py", "reference/recipient-inbox/package_intake.py",
                 "reference/recipient-jcs-signature-authority/jcs_recipient_trial.py",
                 "reference/recipient-jcs-signature-authority/post_report_grant.py"):
        sources[name] = jcs.file_sha(order_review.ROOT / name)
    return {"signature_profile": jcs.SIGNATURE_PROFILE, "node_sha256": verifier["executable_sha256"],
            "source_files": sources}


def assess_order(trial, buyer, delivery, *, issuer, selection):
    """The selection, request originals and readback come from the buyer."""
    buyer, delivery = input_directories(buyer, delivery)
    policy_raw = read(buyer, selection, jcs.POLICY_LIMIT)
    selected, original, effective = [read(buyer, name + ".json")
                                     for name in ("selected_request", "original", "effective")]
    try:
        policy, key_policy = receiver_policy(trial, policy_raw)
        choice = policy["purchase"]
        order_review.need("approved_at" in choice["approval"], "MISSING_PURCHASE_APPROVAL_TIME")
        order_review.need("selected_at" in choice, "MISSING_PURCHASE_SELECTION_TIME")
        operation, offer = order_review.selected_purchase(choice, selected, original)
    except (ValueError, KeyError, TypeError, OverflowError) as exc:
        raise ValueError(f"{selection}: {exc}") from exc
    admission = read(delivery, "admission.json", optional=True)
    selected_admission = admission is not None and b.reference(admission) == policy["admission_ref"]
    request = {"admission_binding": "not_assessed", "decision_allows_immediate_execution": None}
    if admission is not None:
        try:
            request = order_review.check_admission_inputs(admission, choice, selected, original, effective)
        except (ValueError, KeyError, TypeError):
            request["admission_binding"] = "mismatch"

    post = read(delivery, issuer + ".json", optional=True)
    proof = read(delivery, issuer + ".jws", jcs.PROOF_LIMIT, optional=True)
    statement = None
    if post is not None:
        try:
            parsed = decode_json(post.decode("utf-8"))
            statement = parsed if isinstance(parsed, dict) else {}
        except (ValueError, RecursionError):
            statement = {}
    reported = statement or {}
    actor, result = reported.get("issuer"), reported.get("result")
    stated_issuer = ({k: actor[k] for k in ("id", "role")}
                    if isinstance(actor, dict) and all(trial.legacy.text(actor.get(k)) for k in ("id", "role")) else None)
    claim = result.get("mock_store_claim") if isinstance(result, dict) else None
    claim = claim if isinstance(claim, str) else None
    supported = isinstance(claim, str) and claim in CONCLUSIONS
    grants = policy["grants"].get(claim, []) if supported else []
    try:
        native, authority = assess_post_grant(trial, admission, post, proof,
            key_policy=key_policy, expected_binding=order_binding(effective), grants=grants)
    except jcs.TrialError as exc:
        if exc.code == "INVALID_POLICY":
            raise ValueError(f"{selection}: {exc}") from exc
        raise
    signature = native["signatures"]["post_execution"]
    linkage = native["receipt_assessment"]["native_result"]["record_linkage"]
    issuer_key = "not_assessed"
    if signature["status"] == "verified" and stated_issuer:
        enrolled = policy["issuers"].get(stated_issuer["id"])
        matches = (enrolled is not None and enrolled["role"] == stated_issuer["role"]
                   and enrolled["key"]["key_sha256"] == signature["key_sha256"])
        issuer_key = "matched" if matches else "mismatch"

    readback_raw = read(buyer, "readback.json", optional=True)
    row = received_at = None
    if readback_raw is not None:
        try:
            readback = b.decode(readback_raw)
            order_review.need(readback["source"] == choice["source"] and readback["principal"] == choice["principal"],
                              "UNEXPECTED_READBACK_SOURCE")
            row, received_at = b.encode(readback["view"]), readback["received_at"]
            b.core.parse_time(received_at)
        except (ValueError, TypeError, KeyError, OverflowError) as exc:
            raise ValueError(f"readback.json: {exc}") from exc
    view = order_review.compare_order(row, statement, operation, offer,
        received_at=received_at, max_store_clock_lead_seconds=choice.get("max_store_clock_lead_seconds"))
    row_matches = (view["readback_status"] == "recorded"
                   and all(state == "matched" for state in view["selected_terms"].values())
                   and all(state == "matched" for state in view["report_readback"].values()))
    commit_window, timing = check_order_times(admission, statement, view, choice["selected_at"], native["receiver_evaluation_time"])
    accepted = (supported and issuer_key == "matched" and authority == "granted" and selected_admission and linkage == "matched"
                and request["admission_binding"] == "matched" and request["decision_allows_immediate_execution"] is True
                and row_matches and timing == "matched")
    evidence = {"admission.json": admission, issuer + ".json": post, issuer + ".jws": proof, "readback.json": readback_raw}
    return {"conclusion": CONCLUSIONS[claim] if accepted else "withheld", "reported_claim": claim,
            "missing_evidence": [name for name, raw in evidence.items() if raw is None],
            "verifier": verifier_identity(native["verifier"]),
            "reported_issuer": stated_issuer, "issuer_key": issuer_key,
            "signature": signature["status"], "signature_reason": signature["reason"],
            "verified_key_sha256": signature["key_sha256"] if signature["status"] == "verified" else None,
            "post_sha256": signature["source_sha256"], "proof_sha256": signature["proof_sha256"],
            "receiver_policy_sha256": jcs.sha(policy_raw), "receiver_evaluation_time": native["receiver_evaluation_time"],
            "readback_sha256": jcs.sha(readback_raw) if readback_raw is not None else None,
            "grant": authority, "selected_admission": selected_admission,
            "receipt_linkage": linkage, **request, "order": view,
            "order_commit_window": commit_window, "report_timing": timing}

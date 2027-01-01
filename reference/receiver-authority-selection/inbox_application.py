"""A receiving application using the pinned S3 receipt APIs and a durable Inbox."""

from contextlib import contextmanager
from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
_PACKAGE = "_vate_receiver_authority_selection_" + sha256(str(HERE).encode()).hexdigest()[:16]
_MISSING = object()
NS = "urn:example:order-review"


def load(folder, name):
    path = ROOT / "reference" / folder / (name + ".py")
    spec = spec_from_file_location(_PACKAGE + "." + name, path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


api = load("recipient-assessment", "vate_recipient")
inbox = load("recipient-inbox", "recipient_inbox")
records = load("required-records", "required_records")
trial = load("recipient-signature-authority", "recipient_trial")
Engine, Inbox, encoded = inbox.Engine, inbox.Inbox, inbox.encoded


@contextmanager
def sibling_imports(**modules):
    """Scope the pinned examples' unqualified sibling imports to this local run."""
    path = sys.path[:]
    old = {name: sys.modules.get(name, _MISSING) for name in modules}
    try:
        sys.modules.update(modules)
        yield
    finally:
        sys.path[:] = path
        for name, module in old.items():
            if module is _MISSING:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module


def openssl_selection():
    configured = os.environ.get("VATE_TRIAL_OPENSSL")
    expected = os.environ.get("VATE_TRIAL_OPENSSL_SHA256")
    candidates = [configured] if configured is not None else [
        shutil.which("openssl"),
        *(f"{prefix}/opt/openssl@{major}/bin/openssl" for prefix in ("/opt/homebrew", "/usr/local") for major in (3, 4)),
    ]
    for name in candidates:
        try:
            if not name or not Path(name).is_file() or not os.access(name, os.X_OK):
                continue
            path = Path(name).resolve(strict=True)
            fingerprint = sha256(path.read_bytes()).hexdigest()
            if expected is not None and fingerprint != expected:
                continue
            version = subprocess.run([str(path), "version"], stdin=subprocess.DEVNULL, capture_output=True,
                                     env={"PATH": "/usr/bin:/bin", "OPENSSL_CONF": os.devnull},
                                     timeout=10, check=True)
        except (OSError, subprocess.SubprocessError):
            if configured is not None:
                raise
            continue
        if re.match(rb"OpenSSL [34]\.", version.stdout):
            return str(path), fingerprint
    raise RuntimeError("select an installed OpenSSL 3 or 4 and matching digest with VATE_TRIAL_OPENSSL and VATE_TRIAL_OPENSSL_SHA256")


class ReceivingApplication:
    def __init__(self, database, *, create=False, signatures=True):
        self.crypto = openssl_selection() if signatures else (None, None)
        self.box = Inbox(database, Engine(ROOT, *self.crypto), create=create)
        self.assessor = api.RecipientAssessor(expected_api_contract=api.API_CONTRACT, source_root=ROOT)

    def plan(self, contexts, policy, *, later=False):
        basis = self.box.put(b"Receiver-selected S3 receipt pairs A and B", "text/plain")
        checks = ["receipt_linkage"]
        if policy is not None:
            checks.append("signatures_and_issuer_authority")
        rows = [dict(requirement_id=name, subject=dict(kind="operation", operation_id=name, native_context=context),
                     record_kind="post_execution", binding_profile="vate_receipt_operation_context",
                     obligation="required", basis_refs=[basis], due_at="2026-10-20T12:00:00Z",
                     requested_native_checks=checks) for name, context in contexts.items()]
        review = dict(document_type="receiver_review_set_design", design_revision=2, review_set_id="orders",
                      revision=1, namespace=NS, collection_scope="receiver_selected_set_only",
                      population_basis_refs=[basis], requirements=rows)
        cutoff = "2026-10-20T15:00:00Z" if later else "2026-10-20T11:00:00Z"
        return encoded(dict(document_type=inbox.PLAN, version=1, receiver_id="receiver", review_set=review,
            review_set_selected_at="2026-10-20T09:00:00Z", assessment_cutoff=cutoff, assessment_time=cutoff,
            inventory_state="closed", collection_basis_ref=basis, selection_basis_ref=basis,
            native_policy_refs=dict(s3=None, signature=self.box.put(encoded(policy)) if policy is not None else None),
            revision_basis_ref=self.box.put(b"Review after second delivery", "text/plain") if later else None))

    def receive(self, name, originals, proofs, received_at):
        evaluation = self.assessor.assess_receipts(originals["admission"], originals["post"],
                                                    requested_checks=["receipt_linkage"])
        delivery = dict(document_type=inbox.DELIVERY, version=1, event_id="arrival-" + name, entry_id=name,
                        source_namespace=NS, native_input_kind="receipt_pair", received_at=received_at,
                        receipt_basis_ref=self.box.put(encoded({"arrived": received_at})),
                        originals={k: self.box.put(raw) for k, raw in originals.items()},
                        detached_proofs={k: self.box.put(raw) for k, raw in proofs.items()})
        self.box.receive(encoded(delivery))
        return evaluation

    def review(self, plan, destination):
        prepared = self.box.prepare(plan)
        state = self.box.run(prepared["run_id"])
        if state["status"] != "completed":
            raise RuntimeError(state)
        self.box.export(state["run_id"], destination)
        return state, self.box.get(state["report_ref"])

    def replay(self, destination):
        binary, digest = self.crypto
        reviewer = records.Reviewer(path_bases={"inbox": destination}, source_root=ROOT,
                                    openssl=binary, openssl_sha256=digest)
        with sibling_imports(required_records=records):
            bridge = load("required-records", "native_bridge")
            with sibling_imports(native_bridge=bridge):
                return reviewer.assess((destination / "selection.json").read_bytes())


def receiver_contexts():
    """Select both expected operations from the receiver's existing review set."""
    path = ROOT / "reference/required-records/examples/operation-B-missing/review-set.json"
    review = json.loads(path.read_bytes())
    return {r["requirement_id"]: r["subject"]["native_context"] for r in review["requirements"]}


def signed_inputs():
    """A saved S3 pair and a synthetic second transaction, signed with public test keys."""
    contexts = receiver_contexts()
    binary, digest = openssl_selection()
    with sibling_imports(recipient_trial=trial):
        fixtures = load("recipient-signature-authority", "trial_fixtures").Fixtures(binary)
    if fixtures.binary_sha256 != digest:
        raise RuntimeError("selected OpenSSL changed")
    admission, post = json.loads(fixtures.admission), json.loads(fixtures.post)
    admission["request"]["transaction_id"] = post["execution"]["transaction_id"] = contexts["B"]["transaction_id"]
    post["admission"]["digest"]["value"] = sha256(encoded(admission)).hexdigest()
    pairs = {"A": dict(admission=fixtures.admission, post=fixtures.post),
             "B": dict(admission=encoded(admission), post=encoded(post))}
    proofs = {"A": dict(admission=fixtures.admission_proof, post=fixtures.post_proof),
              "B": dict(admission=fixtures.sign("admission", pairs["B"]["admission"], 0),
                        post=fixtures.sign("post_execution", pairs["B"]["post"], 1))}
    first = deepcopy(fixtures.policy)
    first["evaluation_time"] = "2026-10-20T11:00:00Z"
    for grant in first["grants"]:
        grant["valid_until"] = "2026-10-21T00:00:00Z"
    second = deepcopy(first)
    second["evaluation_time"] = "2026-10-20T15:00:00Z"
    # Retire A's reporting grant, keep its verification key and authorize both B receipts.
    second["grants"] = [second["grants"][0]] + [
        dict(g, transaction_id=contexts["B"]["transaction_id"]) for g in first["grants"]]
    return pairs, proofs, contexts, first, second

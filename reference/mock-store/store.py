"""Mock checkout with separate merchant and VATE SQLite stores."""
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3

from authority import NOW, POLICY, PRINCIPAL, FixtureAuthority, b, purchase, request_id

EXPIRES = "2026-11-27T09:01:01Z"


def admission_link(admission, source_uri):
    """Locate the stored original and bind the complete receipt on the v0.3 object basis."""
    return {"receipt_id": admission["receipt_id"], "uri": source_uri,
            "digest": {"alg": "sha-256", "value": b.core.digest_value(admission)},
            "decision": admission["decision"]["outcome"]}


class Store:
    purchase_policy = POLICY

    def __init__(self, directory: Path, *, verifier_id="did:web:shop.example"):
        directory.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.directory = directory
        self.db_path = directory / "merchant.sqlite"
        with self.db() as db:
            db.executescript("""
                CREATE TABLE carts (id TEXT PRIMARY KEY, sku TEXT NOT NULL, yen INTEGER NOT NULL,
                                    revision INTEGER NOT NULL DEFAULT 1, owner TEXT NOT NULL,
                                    declined INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE approvals (id TEXT PRIMARY KEY REFERENCES carts, offer BLOB NOT NULL,
                    approval BLOB NOT NULL, selected_request BLOB NOT NULL, original BLOB NOT NULL,
                    effective BLOB NOT NULL, receipt BLOB NOT NULL);
                CREATE TABLE confirmation_requests (id TEXT PRIMARY KEY REFERENCES carts, offer BLOB NOT NULL);
                CREATE TABLE orders (id TEXT PRIMARY KEY REFERENCES carts, record BLOB NOT NULL, checkpoint BLOB NOT NULL);
            """)
        self.authority = FixtureAuthority(policy=self.purchase_policy)
        self.proofs = {}
        state = b.durable_state_module().DurableStateStore.create(directory / "vate-state",
                    scope="mock checkout", verifier_id=verifier_id)
        self.now = NOW
        self.boundary = b.DispatchBoundary(execute=self._commit_order, clock=lambda: self.now)
        self.verifier = b.core.VateVerifier(verifier_id=state.verifier_id, policy=self.purchase_policy, state_store=state,
            dispatch_boundary=self.boundary, runtime_evidence_verifier=self.authority.runtime.as_runtime_verifier(),
            caller_authorizer=self.authority.actor.as_caller_authorizer())

    @contextmanager
    def db(self):
        with closing(sqlite3.connect(self.db_path)) as connection:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys=ON")
            with connection:
                yield connection

    def add_cart(self, cart, sku="notebook-set", *, owner=PRINCIPAL, price_minor=5000):
        with self.db() as db:
            db.execute("INSERT INTO carts(id,sku,yen,owner) VALUES (?,?,?,?)", (cart, sku, price_minor, owner))

    def cart_owner(self, cart):
        with self.db() as db:
            row = db.execute("SELECT owner FROM carts WHERE id=?", (cart,)).fetchone()
        return row["owner"] if row else None

    def checkout_rows(self, principal):
        with self.db() as db:
            rows = db.execute("""SELECT c.id, c.sku, c.yen, c.revision, c.declined, a.offer, o.record
                                 FROM carts c LEFT JOIN orders o ON o.id=c.id
                                 LEFT JOIN approvals a ON a.id=c.id WHERE c.owner=?""", (principal,))
            return {row["id"]: row for row in rows}

    def decline(self, cart):
        """Merchant fixture decision for this operation, serialized with order creation."""
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM orders WHERE id=?", (cart,)).fetchone():
                raise ValueError("order already committed")
            if db.execute("UPDATE carts SET declined=1 WHERE id=?", (cart,)).rowcount != 1:
                raise KeyError(cart)

    @staticmethod
    def decline_response():
        return 403, {"status": "merchant_declined", "scope": "operation"}

    @staticmethod
    def _offer_amount(price_minor):
        return {"currency": "JPY", "value": str(price_minor)}

    @classmethod
    def _offer(cls, db, cart):
        row = db.execute("SELECT * FROM carts WHERE id=?", (cart,)).fetchone()
        if row is None:
            raise KeyError(cart)
        return {"operation_id": "purchase-" + cart, "revision": str(row["revision"]), "expires_at": EXPIRES,
                "terms": {"order_id": cart, "sku": row["sku"], "amount": cls._offer_amount(row["yen"])}}

    def offer(self, cart):
        with self.db() as db:
            return self._offer(db, cart)

    def revise(self, cart, *, yen, sku="notebook-set"):
        with self.db() as db:
            db.execute("UPDATE carts SET yen=?, sku=?, revision=revision+1 WHERE id=?", (yen, sku, cart))

    @contextmanager
    def _approval_slot(self, cart):
        """Hold the offer fixed and publish the proof only after the approval commits."""
        with self.boundary.update():
            runtime_count, actor_count = len(self.authority.runtime_grants), len(self.authority.actor_grants)
            proofs = {}
            try:
                with self.db() as db:
                    db.execute("BEGIN IMMEDIATE")
                    b.need(db.execute("SELECT 1 FROM approvals WHERE id=?", (cart,)).fetchone() is None,
                           "STORE_ALREADY_APPROVED")
                    quote = self._offer(db, cart)
                    owner = db.execute("SELECT owner FROM carts WHERE id=?", (cart,)).fetchone()["owner"]
                    yield db, quote, owner, proofs
            except BaseException:
                del self.authority.runtime_grants[runtime_count:]
                del self.authority.actor_grants[actor_count:]
                raise
            self.proofs.update(proofs)

    @staticmethod
    def _save_approval(db, proofs, quote, statement, admission, proof):
        cart = quote["terms"]["order_id"]
        db.execute("INSERT INTO approvals VALUES (?,?,?,?,?,?,?)", (cart, b.encode(quote), statement,
                   admission.request, admission.original, admission.effective, admission.receipt))
        proofs[cart] = proof

    def provision_approval(self, cart, statement, *, operator_offer=None):
        """Trusted test setup. No HTTP endpoint can issue proofs or grant authority."""
        with self._approval_slot(cart) as (db, quote, owner, proofs):
            expected_approver = "agent" if operator_offer is None else "mock-store-operator"
            if operator_offer is not None:
                b.need(quote == operator_offer, "STORE_OFFER_REVISION_MISMATCH")
            b.need(statement.get("operation_id") == quote["operation_id"] and
                   statement.get("revision") == quote["revision"] and statement.get("approver") == expected_approver
                   and "held_receipt_ref" not in statement, "STORE_APPROVAL_SCOPE_MISMATCH")
            instruction = self.authority.issue(quote, statement, owner, now=self.now)
            admission = self.verifier.admit(instruction.request, original=instruction.original, now=self.now,
                evidence_artifacts={"urn:example:mock-shop:runtime-proof": instruction.runtime_token},
                caller_proof=instruction.actor_proof)
            b.need(b.decode(admission.assessment)["decision_allows_immediate_execution"], "STORE_NOT_ADMITTED")
            self._save_approval(db, proofs, quote, b.encode(statement), admission, instruction.actor_proof)

    def approval(self, cart):
        with self.db() as db:
            return db.execute("SELECT * FROM approvals WHERE id=?", (cart,)).fetchone()

    @classmethod
    def check_terms(cls, quote, approval):
        # The native profile knows order ID and amount. The store also binds the complete offer.
        request = b.decode(approval["selected_request"])
        b.validate_admission(request, purchase(quote, policy=cls.purchase_policy))
        b.need(request["request_id"] == request_id(quote, b.decode(approval["approval"])) and b.encode(quote) == approval["offer"],
               "STORE_OFFER_REVISION_MISMATCH")

    def pending_offer(self, cart):
        with self.db() as db:
            row = db.execute("SELECT offer FROM confirmation_requests WHERE id=?", (cart,)).fetchone()
        return b.decode(row[0]) if row and self.approval(cart) is None else None

    def operator_approve(self, reviewed_offer):
        cart = reviewed_offer["terms"]["order_id"]
        b.need(self.pending_offer(cart) == reviewed_offer, "NO_MATCHING_CONFIRMATION_REQUEST")
        statement = {"operation_id": reviewed_offer["operation_id"], "revision": reviewed_offer["revision"],
                     "approver": "mock-store-operator", "approved_at": int(self.now.timestamp())}
        self.provision_approval(cart, statement, operator_offer=reviewed_offer)

    def confirm(self, cart, *, principal=PRINCIPAL, expected_receipt_ref=None):
        with self.db() as db:
            row = db.execute("SELECT owner,declined FROM carts WHERE id=?", (cart,)).fetchone()
        if row is None or row["owner"] != principal:
            return 404, {"status": "unavailable"}
        if row["declined"]:
            return self.decline_response()
        quote = self.offer(cart)
        approval = self.approval(cart)
        if approval is None:
            with self.db() as db:
                db.execute("BEGIN IMMEDIATE")
                if db.execute("SELECT declined FROM carts WHERE id=?", (cart,)).fetchone()[0]:
                    return self.decline_response()
                quote = self._offer(db, cart)
                db.execute("INSERT INTO confirmation_requests VALUES (?,?) ON CONFLICT(id) DO UPDATE SET offer=excluded.offer",
                           (cart, b.encode(quote)))
            return 403, {"status": "approval_required", "operation": quote}
        if expected_receipt_ref is not None or "held_receipt_ref" in b.decode(approval["approval"]):
            if expected_receipt_ref != b.reference(approval["receipt"]):
                return 409, {"status": "selected_admission_required"}
        key = b.decode(approval["selected_request"])["request_id"]
        try:
            # A consumed attempt goes directly to reconciliation with its original receipt.
            admission = self.verifier.restore_admission(key)
            self.check_terms(quote, approval)
            self.verifier.dispatch(admission, caller_proof=self.proofs[cart])
        except b.Invalid as exc:
            if exc.cause in {"INPUT_HASH_MISMATCH", "STORE_OFFER_REVISION_MISMATCH"}:
                return 409, {"status": "terms_changed", "reason": exc.cause, "operation": quote}
            if exc.cause in {"DURABLE_OPERATION_ALREADY_ATTEMPTED", "DISPATCH_ALREADY_ATTEMPTED"}:
                return self._previous_result(cart, approval, exc.cause)
            if exc.cause in {"CALLER_PROOF_REQUIRED", "CALLER_AUTHORIZATION_FAILED", "RUNTIME_EVIDENCE_VERIFICATION_FAILED",
                             "BUYER_APPROVAL_WITHDRAWN", "BUYER_APPROVAL_INACTIVE", "UNSELECTED_PERMIT"}:
                return 403, {"status": "not_authorized", "reason": exc.cause}
            return 503, {"status": "reconcile_before_retry", "reason": exc.cause}
        except b.DispatchAttemptError:
            return self._previous_result(cart, approval, "DISPATCH_OUTCOME_UNCERTAIN")
        return 201, {"status": "created", "order": self.order(cart)}

    def _previous_result(self, cart, approval, cause):
        # A consumed VATE attempt alone does not tell the buyer an order exists.
        with self.db() as db:
            if db.execute("SELECT declined FROM carts WHERE id=?", (cart,)).fetchone()[0]:
                return self.decline_response()
            row = db.execute("SELECT * FROM orders WHERE id=?", (cart,)).fetchone()
        if row and b.decode(row["checkpoint"])["receipt_ref"] == b.reference(approval["receipt"]):
            return 200, {"status": "already_recorded", "order": b.decode(row["record"]), "reason": cause}
        return 202, {"status": "reconcile_before_retry", "reason": cause}

    def _commit_order(self, effective, checkpoint):
        operation, check = b.decode(effective), b.decode(checkpoint)
        cart = operation["payload"]["order_id"]
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            policy = db.execute("SELECT owner,declined FROM carts WHERE id=?", (cart,)).fetchone()
            b.need(not policy["declined"], "STORE_DECLINED")
            approval = db.execute("SELECT * FROM approvals WHERE id=?", (cart,)).fetchone()
            quote = self._offer(db, cart)
            self.check_terms(quote, approval)
            b.need(approval["effective"] == effective and b.reference(approval["receipt"]) == check["receipt_ref"]
                   and check["caller_authorization"]["principal"] == policy["owner"], "STORE_DISPATCH_MISMATCH")
            record = {"order_id": cart, "operation_id": operation["operation_id"], "revision": quote["revision"],
                      "sku": quote["terms"]["sku"], "amount": operation["payload"]["amount"],
                      "tool": operation["payload"]["tool"], "recorded_at": b.core.iso(self.now)}
            db.execute("INSERT INTO orders VALUES (?,?,?)", (cart, b.encode(record), checkpoint))

    def order(self, cart):
        with self.db() as db:
            row = db.execute("SELECT record FROM orders WHERE id=?", (cart,)).fetchone()
            return b.decode(row[0]) if row else None

    def order_ids(self):
        with self.db() as db:
            return [row[0] for row in db.execute("SELECT id FROM orders ORDER BY id")]

    def _execution_record(self, cart):
        with self.db() as db:
            row = db.execute("SELECT record,checkpoint FROM orders WHERE id=?", (cart,)).fetchone()
        if row is None:
            return None
        order, check = b.decode(row["record"]), b.decode(row["checkpoint"])
        times = {"started_at": check["checked_at"], "finished_at": order["recorded_at"]}
        return {"order": order, "execution": times}, check

    def observed_execution(self, cart):
        """The read-only view exposes the order and the two store-recorded times."""
        record = self._execution_record(cart)
        return record[0] if record is not None else None

    def post_receipt(self, cart):
        """Read back the committed merchant row and its dispatch checkpoint."""
        record = self._execution_record(cart)
        if record is None:
            return None
        view, check = record
        order = view["order"]
        admission = b.decode(self.approval(cart)["receipt"])
        return {"version": b.core.VERSION, "profile": b.core.PROFILE, "receipt_type": "post_execution",
                "receipt_id": "result-" + cart, "issued_at": order["recorded_at"],
                "issuer": {"id": self.verifier.verifier_id, "role": "verifier"},
                "admission": admission_link(admission, check["receipt_ref"]["uri"]),
                "execution": {**view["execution"], "transaction_id": order["operation_id"],
                              "runtime": check["caller_authorization"]["runtime"],
                              "effective_request_hash": "sha-256:" + admission["request"]["action_binding"]["digest"]["value"]},
                "result": {"outcome": "success", "output_hash": b.object_hash(order), "policy_violations": [],
                           "side_effects": [{"type": b.ACTION, "tool": order["tool"], "amount": order["amount"]}]},
                "proof": {"format": "none"}}

    def audit(self, cart, post):
        saved = self.approval(cart)
        artifacts = {b.reference(saved[k])["uri"]: saved[k] for k in ("selected_request", "original", "effective")}
        binding = b.assess_request_binding(saved["receipt"], artifacts,
                    expected_admission_request_ref=b.reference(saved["selected_request"]))
        result = {"saved_request_matches": binding["binding_requirement_met"], "receipt_linkage": "not_assessed",
                  "linkage_reasons": [], "merchant_order_matches": None,
                  "scope": "local report/readback agreement under one fixture operator"}
        if post is not None:
            linked = self.verifier.validate_post_execution_linkage(b.decode(saved["receipt"]), post)
            order = self.order(cart)
            claimed = post.get("result") if isinstance(post, dict) else None
            agrees = (isinstance(claimed, dict) and order is not None and claimed.get("outcome") == "success"
                      and claimed.get("policy_violations") == []
                      and claimed.get("output_hash") == b.object_hash(order)
                      and claimed.get("side_effects") == [{"type": b.ACTION, "tool": order["tool"], "amount": order["amount"]}])
            result.update(receipt_linkage=linked["outcome"], linkage_reasons=linked["reason_codes"],
                          merchant_order_matches=agrees if order is not None else None)
        return result

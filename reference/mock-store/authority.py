"""Issue test-only, order-specific approvals from a trusted local fixture source."""
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
import shutil
import sys

REF = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REF / "caller-authority"))
import caller_jwt as caller
from fixture_support import sign_fixture

b, jwt = caller.b, caller.jwt
NOW = b.core.parse_time("2026-11-27T09:00:01Z")
SECOND = int(NOW.timestamp())
SELECTED_AT = NOW + timedelta(seconds=1)
CHECKOUT_AT = SELECTED_AT + timedelta(seconds=1)
PRINCIPAL = "did:web:buyer.example"
ACTOR = "did:web:assistant.example"
RUNTIME = "urn:example:mock-shop:runtime"
AUDIENCE = "https://shop.example"
TARGET = {"audience": AUDIENCE, "resource": AUDIENCE + "/checkout"}
TOOL = "merchant.checkout.confirm"
POLICY = {"policy_id": "mock-store", "policy_version": "1", "policy_ref": "urn:example:mock-shop:policy",
          "allowed_actions": [b.ACTION], "max_amount": {"currency": "JPY", "value": "5000"}}


TRUST_CONTEXT = {
    "operator": "one local fixture operator controls authority, sessions, merchant, and trial artifacts",
    "authority_source": "FixtureAuthority provisions synthetic grants and ephemeral signing keys locally",
    "readback_source": "mock-store/order-read: authenticated loopback GET of the same operator's SQLite order row",
    "claim_scope": "local report/readback agreement; not independent evidence of execution",
    "unmeasured": ["real egress", "network consent", "external merchant", "payment or shipment"],
}


def purchase(quote, *, policy=POLICY):
    return {"preimage_profile": b.PREIMAGE_PROFILE, "operation_id": quote["operation_id"],
            "action": b.ACTION, "target": TARGET,
            "payload": {"tool": TOOL, "order_id": quote["terms"]["order_id"], "amount": quote["terms"]["amount"]},
            "constraints": {"max_amount": policy["max_amount"], "tool_allowlist": [TOOL]}}


def request_id(quote, statement):
    # Merchant-selected pin for all offered terms, including fields outside purchase-cap.
    return "req-" + b.digest(b.encode({"offer": quote, "reported_approval": statement}))["value"]


@dataclass(frozen=True)
class Instruction:
    request: bytes
    original: bytes
    runtime_token: bytes
    actor_proof: bytes


class FixtureAuthority:
    """Trust and grants are provisioned here, never accepted from the HTTP client."""
    def __init__(self, *, policy=POLICY):
        self.policy = policy
        node = shutil.which("node")
        if not node:
            raise RuntimeError("The existing VATE ES256 backend requires Node.js 22+ on PATH.")
        self.node = Path(node).resolve()
        backend = {"node": self.node, "node_sha256": jwt.file_sha(self.node),
                   "max_token_age_seconds": 60, "max_policy_age_seconds": 50}
        self.runtime_grants = []
        self.actor_grants = []
        self.runtime = jwt.RuntimeJwtVerifier(expected_profile=jwt.PROFILE, **backend,
            trust_policy_provider=lambda: jwt.RuntimeTrustPolicy(SECOND-2, SECOND+90, tuple(self.runtime_grants)))
        self.actor = caller.CallerJwtAuthorizer(expected_profile=caller.PROFILE, **backend,
            authority_id="urn:example:mock-shop:authority",
            authority_policy_provider=lambda: caller.AuthorityPolicy(SECOND-2, SECOND+90, tuple(self.actor_grants)))

    def issue(self, quote, statement, principal=PRINCIPAL, *, now=NOW):
        original = purchase(quote, policy=self.policy)
        key = request_id(quote, statement)
        req = {"version": b.core.VERSION, "profile": b.core.PROFILE, "request_id": key,
               "transaction_id": original["operation_id"], "action": b.ACTION, "target": TARGET,
               "actor": ACTOR, "principal": principal, "runtime": RUNTIME, "audience": AUDIENCE,
               "issued_at": b.core.iso(now), "expires_at": quote["expires_at"],
               "input_hash": b.object_hash(original), "constraints": original["constraints"],
               "evidence_refs": [{"type": "local_policy", "uri": self.policy["policy_ref"],
                                  "media_type": "application/json", "digest": b.digest(b.encode(self.policy))}]}
        original_raw = b.encode(original)
        issued = int(now.timestamp())
        times = {"iat": issued, "nbf": issued, "exp": SECOND+80, "aud": AUDIENCE}
        issuer = "urn:example:mock-shop:runtime-issuer"
        runtime_claims = {**times, "iss": issuer, "sub": RUNTIME,
                          "vate_context_hash": b.runtime_context_hash(b.encode(req), original_raw)}
        token, runtime_key = sign_fixture(self.node, b.encode({"alg": "ES256", "typ": jwt.TOKEN_TYPE, "kid": key}),
                                          b.encode(runtime_claims))
        req["evidence_refs"].append({"type": "runtime_attestation", "uri": "urn:example:mock-shop:runtime-proof",
                                     "media_type": jwt.MEDIA_TYPE, "digest": b.digest(token)})
        request_raw = b.encode(req)
        claims = {**times, "iss": ACTOR, "sub": ACTOR, "grant_id": key,
                  "request_sha256": b.digest(request_raw)["value"], "original_sha256": b.digest(original_raw)["value"]}
        proof, actor_key = sign_fixture(self.node, b.encode({"alg": "ES256", "typ": caller.TOKEN_TYPE, "kid": key}),
                                        b.encode(claims))
        self.runtime_grants.append(jwt.RuntimeIssuerGrant(issuer, key, runtime_key, RUNTIME,
                                   AUDIENCE, SECOND-10, SECOND+90))
        cap = self.policy["max_amount"]
        self.actor_grants.append(caller.DelegationGrant(key, principal, ACTOR, key, actor_key, RUNTIME,
            AUDIENCE, TARGET["resource"], b.ACTION, cap["currency"], cap["value"], (TOOL,), SECOND-10, SECOND+90))
        return Instruction(request_raw, original_raw, token, proof)

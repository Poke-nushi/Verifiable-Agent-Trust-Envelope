import { isUint8Array } from "node:util/types";
import { digestDescriptorForBytes } from "./digest.js";
import { bindingCanonicalBytes, bindingNeed as need, parseRequestBindingJson, RequestBindingError, REQUEST_BINDING_LIMITS } from "./request-binding-json.js";
import type { DigestDescriptor, JsonValue } from "./types.js";

export interface RequestBindingReference {
  uri: string;
  media_type: "application/json";
  digest: DigestDescriptor;
}

// Values below have crossed the strict JSON parser. Every accessed structure
// is validated before use; public entry points accept bytes, not JS objects.
type ObjectValue = { [key: string]: any };
const isObject = (value: unknown): value is ObjectValue => value !== null && typeof value === "object" && !Array.isArray(value);
const nonempty = (value: unknown): value is string => typeof value === "string" && value.length > 0;
const hex = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{64}(?![\s\S])/.test(value);
const same = (a: unknown, b: unknown): boolean => {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((item, i) => same(item, b[i]));
  if (isObject(a) && isObject(b)) {
    const keys = Object.keys(a);
    return keys.length === Object.keys(b).length && keys.every(key => Object.hasOwn(b, key) && same(a[key], b[key]));
  }
  return false;
};
function exact(value: unknown, required: string[], optional: string[] = []): asserts value is ObjectValue {
  need(isObject(value) && required.every(key => Object.hasOwn(value, key))
    && Object.keys(value).every(key => required.includes(key) || optional.includes(key)), "SCHEMA_INVALID");
}
function text(value: unknown): asserts value is string { need(nonempty(value), "SCHEMA_INVALID"); }
function validateReference(value: unknown): asserts value is RequestBindingReference {
  exact(value, ["uri", "media_type", "digest"]);
  exact(value.digest, ["alg", "value"]);
  need(value.digest.alg === "sha-256" && hex(value.digest.value), "SCHEMA_INVALID");
  need(value.media_type === "application/json" && value.uri === "urn:sha256:" + value.digest.value, "SCHEMA_INVALID");
}

function objectHash(value: JsonValue): string {
  return "sha-256:" + digestDescriptorForBytes(bindingCanonicalBytes(value)).value;
}
class Unavailable extends RequestBindingError {}
function snapshot(raw: unknown): Uint8Array {
  need(isUint8Array(raw), "SCHEMA_INVALID");
  need(raw.byteLength <= REQUEST_BINDING_LIMITS.maxBytes, "ARTIFACT_TOO_LARGE");
  try {
    return new Uint8Array(raw);
  } catch (error) {
    // A view over a detached buffer still passes the type check.
    if (error instanceof TypeError) throw new RequestBindingError("SCHEMA_INVALID");
    throw error;
  }
}
function resolve(ref: RequestBindingReference, artifacts: ReadonlyMap<string, Uint8Array>,
                 cache?: Map<string, ObjectValue>): ObjectValue {
  // Every reference must bind its URI to the same digest, even on a cache hit.
  validateReference(ref);
  const cached = cache?.get(ref.uri);
  if (cached !== undefined) return cached;
  if (!artifacts.has(ref.uri)) throw new Unavailable("ARTIFACT_NOT_SUPPLIED");
  const raw = snapshot(artifacts.get(ref.uri));
  need(same(digestDescriptorForBytes(raw), ref.digest), "DIGEST_MISMATCH");
  const result = parseRequestBindingJson(raw);
  need(isObject(result), "SCHEMA_INVALID");
  cache?.set(ref.uri, result);
  return result;
}
function amount(value: unknown): bigint {
  need(typeof value === "string" && /^(?:0|[1-9][0-9]{0,17})(?:\.[0-9]{1,8})?(?![\s\S])/.test(value), "INVALID_DECIMAL_AMOUNT");
  const [integer, fraction = ""] = value.split(".");
  return BigInt(integer!) * 100000000n + BigInt(fraction.padEnd(8, "0"));
}
function money(value: unknown): asserts value is ObjectValue {
  exact(value, ["currency", "value"]);
  need(typeof value.currency === "string" && /^[A-Z]{3}(?![\s\S])/.test(value.currency), "SCHEMA_INVALID");
  amount(value.value);
}

// Match the core's supported RFC3339 subset, including calendar validity and
// all six fractional digits. Millisecond-only Date comparisons lose bindings.
function timestamp(value: unknown): bigint | null {
  if (typeof value !== "string") return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})[Tt]([01]\d|2[0-3]):([0-5]\d):([0-5]\d)(?:\.(\d{1,6}))?([Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)(?![\s\S])/.exec(value);
  if (!match) return null;
  const year = Number(match[1]), month = Number(match[2]), day = Number(match[3]);
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > 31) return null;
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(Number(match[4]), Number(match[5]), Number(match[6]), 0);
  if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day) return null;
  const zone = match[8]!;
  const offset = zone.length === 1 ? 0 : (zone[0] === "-" ? -1 : 1) * (Number(zone.slice(1, 3)) * 60 + Number(zone.slice(4)));
  return BigInt(date.getTime()) * 1000n + BigInt((match[7] ?? "").padEnd(6, "0")) - BigInt(offset) * 60000000n;
}

// Shared by both admission readers. A drift test checks every type and hint.
const REQUEST_BINDING_EVIDENCE_HINTS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  admission_receipt: [], admission_request: [], agent_card: [], attenuation_candidate: [],
  delegated_payment_token: ["stripe_spt"], did_document: [], http_message_signature: [], local_policy: [], mission_permit: [],
  oap_decision: ["oap_aport"], oauth_access_token: ["mcp-oauth"], oauth_transaction_token: ["mcp-oauth"],
  oid4vp_presentation: [], openid_subject: ["openid-connect"], payment_authority: ["x402"],
  payment_mandate: ["ap2", "ap2_human_not_present"], payment_required_state: ["x402"], policy_snapshot: [],
  post_execution_receipt: [], runtime_attestation: ["spiffe"], runtime_disclosure: [], signed_agent_card: [],
  status_bundle: [], ucp_checkout_session: ["ucp"], vc_status: [], verifiable_credential: ["oap_aport"], web_bot_auth_signature: [],
});
function validEvidence(ref: unknown): boolean {
  if (!isObject(ref) || typeof ref.type !== "string" || !Object.hasOwn(REQUEST_BINDING_EVIDENCE_HINTS, ref.type)) return false;
  if (!nonempty(ref.uri) || !nonempty(ref.media_type) || !isObject(ref.digest)
    || ref.digest.alg !== "sha-256" || !hex(ref.digest.value)) return false;
  return !Object.hasOwn(ref, "protocol_hint") || (typeof ref.protocol_hint === "string" && REQUEST_BINDING_EVIDENCE_HINTS[ref.type]!.includes(ref.protocol_hint));
}
function validateAdmission(request: ObjectValue, original: ObjectValue): void {
  exact(request, ["version", "profile", "request_id", "transaction_id", "issued_at", "expires_at", "action", "target", "actor", "principal", "runtime", "audience", "input_hash", "constraints", "evidence_refs"]);
  need(request.version === "vate-0.3" && request.profile === "VATE-AL2-Verifier-Admission-v0.3", "SCHEMA_INVALID");
  for (const key of ["request_id", "transaction_id", "actor", "principal", "runtime", "audience"]) text(request[key]);
  const issued = timestamp(request.issued_at), expires = timestamp(request.expires_at);
  need(issued !== null && expires !== null && issued <= expires, "INVALID_REQUEST_WINDOW");
  need(Array.isArray(request.evidence_refs) && request.evidence_refs.length > 0 && request.evidence_refs.every(validEvidence), "SCHEMA_INVALID");
  const evidenceKeys = request.evidence_refs.map((ref: ObjectValue) => JSON.stringify([ref.type, ref.uri]));
  need(new Set(evidenceKeys).size === evidenceKeys.length, "DUPLICATE_EVIDENCE_REFERENCE");
  need(request.input_hash === objectHash(original), "INPUT_HASH_MISMATCH");
  need(request.transaction_id === original.operation_id && request.action === original.action && same(request.target, original.target)
    && request.audience === original.target.audience && same(request.constraints, original.constraints), "ADMISSION_REQUEST_MISMATCH");
}
function receiptEvidenceReferences(receipt: ObjectValue, request: ObjectValue): void {
  const expected = new Map<string, ObjectValue>(request.evidence_refs.map((ref: ObjectValue) => [JSON.stringify([ref.type, ref.uri]), ref]));
  need(Array.isArray(receipt.evidence) && receipt.evidence.length === expected.size, "RECEIPT_EVIDENCE_MISMATCH");
  const seen = new Set<string>();
  const projection = (value: ObjectValue): ObjectValue => Object.fromEntries(
    ["type", "uri", "digest", "protocol_hint"].filter(key => Object.hasOwn(value, key)).map(key => [key, value[key]]));
  for (const item of receipt.evidence) {
    need(isObject(item) && typeof item.type === "string" && typeof item.uri === "string", "RECEIPT_EVIDENCE_MISMATCH");
    const key = JSON.stringify([item.type, item.uri]);
    need(expected.has(key) && !seen.has(key), "RECEIPT_EVIDENCE_MISMATCH");
    seen.add(key);
    const ref = expected.get(key)!;
    need(same(projection(item), projection(ref)), "RECEIPT_EVIDENCE_MISMATCH");
    need(!Object.hasOwn(item, "media_type") || item.media_type === ref.media_type, "RECEIPT_EVIDENCE_MISMATCH");
  }
}
function receiptContext(receipt: ObjectValue, request: ObjectValue): string {
  need(receipt.version === "vate-0.3" && receipt.profile === "VATE-AL2-Verifier-Admission-v0.3" && receipt.receipt_type === "admission", "SCHEMA_INVALID");
  text(receipt.receipt_id);
  need(isObject(receipt.request), "SCHEMA_INVALID");
  for (const key of ["request_id", "transaction_id", "action", "input_hash", "constraints"]) need(same(receipt.request[key], request[key]), "RECEIPT_REQUEST_MISMATCH");
  need(isObject(receipt.subject), "SCHEMA_INVALID");
  for (const key of ["principal", "actor", "runtime"]) need(same(receipt.subject[key], request[key]), "RECEIPT_SUBJECT_MISMATCH");
  const decision = receipt.decision;
  need(isObject(decision) && ["allow", "attenuate", "deny"].includes(decision.outcome), "SCHEMA_INVALID");
  need(Array.isArray(decision.reason_codes) && decision.reason_codes.length > 0 && decision.reason_codes.every(nonempty), "SCHEMA_INVALID");
  const issued = timestamp(receipt.issued_at), expires = timestamp(receipt.expires_at);
  need(issued !== null && expires !== null && issued <= expires, "INVALID_RECEIPT_WINDOW");
  if (decision.outcome !== "deny") need(timestamp(request.issued_at)! <= issued && expires <= timestamp(request.expires_at)!, "RECEIPT_WINDOW_EXCEEDS_REQUEST");
  return decision.outcome;
}

export {
  type ObjectValue, isObject, nonempty, hex, same, exact, text, validateReference,
  objectHash, Unavailable, resolve, snapshot, amount, money, timestamp, REQUEST_BINDING_EVIDENCE_HINTS,
  validateAdmission, receiptEvidenceReferences, receiptContext,
};

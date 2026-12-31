import { isUint8Array } from "node:util/types";
import { digestDescriptorForBytes } from "./digest.js";
import { bindingCanonicalBytes, bindingNeed as need, parseRequestBindingJson, RequestBindingError, REQUEST_BINDING_LIMITS } from "./request-binding-json.js";
import type { DigestDescriptor } from "./types.js";
import {
  type ObjectValue, type RequestBindingReference, isObject, nonempty, same, exact, text,
  validateReference, objectHash, Unavailable, resolve, amount, money, validateAdmission,
  receiptEvidenceReferences, receiptContext,
} from "./binding-support.js";

export { parseRequestBindingJson, RequestBindingError, REQUEST_BINDING_LIMITS } from "./request-binding-json.js";
export const REQUEST_BINDING_CONTRACT = "vate-request-binding-v1";
export const REQUEST_BINDING_PREIMAGE_PROFILE = "vate-purchase-cap-request-v1";
export const REQUEST_BINDING_TRANSFORMATION_PROFILE = "vate-max-amount-only-v1";
export const REQUEST_BINDING_CANONICALIZATION = "vate-v0.3-fixture-json";

export type { RequestBindingReference } from "./binding-support.js";
export interface RequestBindingOptions {
  requiredContract?: string;
  expectedAdmissionRequestRef?: RequestBindingReference | null;
}
export interface RequestBindingCheck {
  name: string;
  status: "checked" | "not_checked";
  pass: boolean | null;
  cause?: string;
}
export interface RequestBindingAssessment {
  contract: "vate-request-binding-assessment-v1";
  required_contract: string;
  receipt_digest: DigestDescriptor;
  status: "checked" | "not_checked";
  pass: boolean | null;
  binding_requirement_met: boolean;
  decision_allows_immediate_execution: boolean;
  checks: RequestBindingCheck[];
}

/** Reference exact bytes, independently of their JSON whitespace or key order. */
export function requestBindingReference(bytes: Uint8Array): RequestBindingReference {
  need(isUint8Array(bytes), "SCHEMA_INVALID");
  const digest = digestDescriptorForBytes(bytes);
  return { uri: "urn:sha256:" + digest.value, media_type: "application/json", digest };
}
/** Hash strict original JSON under the existing Python fixture basis. */
export function requestBindingObjectHash(bytes: Uint8Array): string {
  return objectHash(parseRequestBindingJson(bytes));
}
function constraints(value: unknown): asserts value is ObjectValue {
  exact(value, ["max_amount", "tool_allowlist"]);
  money(value.max_amount);
  const allowed = value.tool_allowlist;
  need(Array.isArray(allowed) && allowed.length > 0 && allowed.length <= 32 && allowed.every(nonempty), "SCHEMA_INVALID");
  need(new Set(allowed).size === allowed.length, "SCHEMA_INVALID");
}
function validateOperation(value: unknown): asserts value is ObjectValue {
  exact(value, ["preimage_profile", "operation_id", "action", "target", "payload", "constraints"]);
  need(value.preimage_profile === REQUEST_BINDING_PREIMAGE_PROFILE && value.action === "commerce.purchase", "UNSUPPORTED_OPERATION_PROFILE");
  text(value.operation_id);
  exact(value.target, ["resource", "audience"]);
  Object.values(value.target).forEach(text);
  exact(value.payload, ["tool", "order_id", "amount"]);
  text(value.payload.tool);
  text(value.payload.order_id);
  money(value.payload.amount);
  constraints(value.constraints);
}
function payloadWithin(operation: ObjectValue): boolean {
  const payload = operation.payload, cap = operation.constraints.max_amount;
  return payload.amount.currency === cap.currency && amount(payload.amount.value) <= amount(cap.value)
    && operation.constraints.tool_allowlist.includes(payload.tool);
}

function reconstruct(original: ObjectValue, attenuation: unknown, codes: string[]): ObjectValue {
  exact(attenuation, ["mode", "original_request_hash", "effective_request_hash", "changes", "effective_constraints", "require_new_permit"]);
  need(typeof attenuation.require_new_permit === "boolean", "SCHEMA_INVALID");
  need(["narrow", "require_new_permit"].includes(attenuation.mode), "UNSUPPORTED_TRANSFORMATION");
  need(attenuation.mode !== "require_new_permit" || attenuation.require_new_permit, "SCHEMA_INVALID");
  need(Array.isArray(attenuation.changes) && attenuation.changes.length === 1, "UNSUPPORTED_TRANSFORMATION");
  const change = attenuation.changes[0];
  exact(change, ["op", "path", "from", "to", "reason_code"]);
  need(change.op === "replace" && change.path === "/constraints/max_amount/value", "UNSUPPORTED_TRANSFORMATION");
  need(change.reason_code === "LOCAL_POLICY_MAX_AMOUNT_NARROWED" && codes.includes(change.reason_code), "ATTENUATION_REASON_MISMATCH");
  const old = original.constraints.max_amount.value;
  need(typeof change.from === "string" && change.from === old, "ATTENUATION_FROM_MISMATCH");
  need(amount(change.to) < amount(old), "CONSTRAINT_NOT_NARROWED");
  return { ...original, constraints: { ...original.constraints, max_amount: { ...original.constraints.max_amount, value: change.to } } };
}

/** Receiver-side content checks. No fetch, signature verification or dispatch. */
export function assessRequestBinding(receiptBytes: Uint8Array, artifacts: ReadonlyMap<string, Uint8Array>, options: RequestBindingOptions = {}): RequestBindingAssessment {
  need(isObject(options), "SCHEMA_INVALID");
  const required = options.requiredContract === undefined ? REQUEST_BINDING_CONTRACT : options.requiredContract;
  text(required);
  need(receiptBytes instanceof Uint8Array && artifacts instanceof Map, "SCHEMA_INVALID");
  const raw = receiptBytes.byteLength > REQUEST_BINDING_LIMITS.maxBytes ? receiptBytes : Uint8Array.from(receiptBytes);
  const report: RequestBindingAssessment = { contract: "vate-request-binding-assessment-v1", required_contract: required,
    receipt_digest: digestDescriptorForBytes(raw), status: "not_checked", pass: null, binding_requirement_met: false,
    decision_allows_immediate_execution: false, checks: [] };
  let check = "receipt.json";
  const passed = () => report.checks.push({ name: check, status: "checked", pass: true });
  try {
    const receipt: unknown = parseRequestBindingJson(raw);
    need(isObject(receipt), "SCHEMA_INVALID");
    passed();
    check = "binding.contract";
    if (!Object.hasOwn(receipt, "request_binding")) throw new Unavailable("BINDING_NOT_DECLARED");
    const binding = receipt.request_binding;
    exact(binding, ["contract", "preimage_profile", "canonicalization", "transformation_profile", "admission_request_ref", "original_ref"], ["effective_ref"]);
    if (required !== REQUEST_BINDING_CONTRACT || binding.contract !== REQUEST_BINDING_CONTRACT
      || binding.preimage_profile !== REQUEST_BINDING_PREIMAGE_PROFILE || binding.canonicalization !== REQUEST_BINDING_CANONICALIZATION
      || binding.transformation_profile !== REQUEST_BINDING_TRANSFORMATION_PROFILE) throw new Unavailable("UNSUPPORTED_BINDING_PROFILE");
    for (const key of ["admission_request_ref", "original_ref", "effective_ref"]) if (Object.hasOwn(binding, key)) validateReference(binding[key]);
    passed();
    check = "receiver.admission_request";
    const expected = options.expectedAdmissionRequestRef;
    if (expected == null) throw new Unavailable("EXPECTED_ADMISSION_REQUEST_NOT_SUPPLIED");
    validateReference(expected);
    need(same(binding.admission_request_ref, expected), "ADMISSION_REFERENCE_MISMATCH");
    passed();
    check = "original.artifact";
    const original = resolve(binding.original_ref, artifacts);
    passed();
    check = "admission.artifact";
    const request = resolve(binding.admission_request_ref, artifacts);
    passed();
    check = "original.profile";
    validateOperation(original);
    passed();
    check = "original.admission_binding";
    validateAdmission(request, original);
    passed();
    check = "receipt.context";
    const decision = receiptContext(receipt, request);
    passed();
    check = "receipt.evidence_references";
    receiptEvidenceReferences(receipt, request);
    passed();
    check = "effective.artifact";
    if (decision === "deny") {
      need(!Object.hasOwn(binding, "effective_ref") && !Object.hasOwn(receipt, "attenuation") && !Object.hasOwn(receipt.request, "action_binding"), "DENIED_EFFECTIVE_REQUEST");
      passed();
    } else {
      if (!Object.hasOwn(binding, "effective_ref")) throw new Unavailable("EFFECTIVE_REFERENCE_NOT_SUPPLIED");
      const effective = resolve(binding.effective_ref, artifacts);
      validateOperation(effective);
      passed();
      check = "attenuation.reconstruction";
      if (decision === "allow") {
        need(!Object.hasOwn(receipt, "attenuation"), "UNEXPECTED_ATTENUATION");
        need(same(effective, original), "ALLOW_REQUEST_CHANGED");
      } else {
        need(same(effective, reconstruct(original, receipt.attenuation, receipt.decision.reason_codes)), "EFFECTIVE_RECONSTRUCTION_MISMATCH");
        need(receipt.attenuation.original_request_hash === objectHash(original), "ORIGINAL_HASH_MISMATCH");
        need(receipt.attenuation.effective_request_hash === objectHash(effective), "EFFECTIVE_HASH_MISMATCH");
        need(same(receipt.attenuation.effective_constraints, effective.constraints), "EFFECTIVE_CONSTRAINTS_MISMATCH");
      }
      passed();
      check = "effective.action_binding";
      need(same(receipt.request.action_binding, { type: "profile_defined_digest", preimage_profile: REQUEST_BINDING_PREIMAGE_PROFILE,
        canonicalization: REQUEST_BINDING_CANONICALIZATION, digest: digestDescriptorForBytes(bindingCanonicalBytes(effective)) }), "ACTION_BINDING_MISMATCH");
      passed();
      check = "effective.payload_constraints";
      need(payloadWithin(original) && payloadWithin(effective), "PAYLOAD_EXCEEDS_CONSTRAINTS");
      passed();
    }
    report.status = "checked";
    report.pass = report.binding_requirement_met = true;
    report.decision_allows_immediate_execution = decision === "allow" || decision === "attenuate" && !receipt.attenuation.require_new_permit;
  } catch (error) {
    if (!(error instanceof RequestBindingError)) throw error;
    const unavailable = error instanceof Unavailable;
    report.status = unavailable ? "not_checked" : "checked";
    report.pass = unavailable ? null : false;
    report.checks.push({ name: check, status: report.status, pass: report.pass, cause: error.cause });
  }
  report.checks.push({ name: "evidence.authentication", status: "not_checked", pass: null, cause: "EVIDENCE_AUTHENTICATION_NOT_PERFORMED" });
  report.checks.push({ name: "execution.actual_input", status: "not_checked", pass: null, cause: "EXECUTION_OBSERVATION_NOT_SUPPLIED" });
  return report;
}

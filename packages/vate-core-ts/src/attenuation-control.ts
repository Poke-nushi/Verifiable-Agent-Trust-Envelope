import { isUint8Array } from "node:util/types";
import { digestDescriptorForBytes } from "./digest.js";
import {
  type ObjectValue as Obj, type RequestBindingReference, amount, exact, hex, isObject,
  money, nonempty, objectHash, receiptContext, receiptEvidenceReferences, resolve,
  same, snapshot, text, timestamp, validateAdmission, validateReference,
} from "./binding-support.js";
import {
  bindingCanonicalBytes, bindingMemberNames, bindingNeed as need, parseRequestBindingJson as parse,
  copyBindingJson as copy, RequestBindingError, REQUEST_BINDING_LIMITS,
} from "./request-binding-json.js";
import { REQUEST_BINDING_CANONICALIZATION, requestBindingReference } from "./request-binding.js";
import type { AdmissionDecision, PostExecutionOutcome } from "./types.js";

const PROFILE = "vate-attenuation-control-operation-v1";
const ALLOW = "unattenuated_allow", DENY = "denied", HOLD = "substantive_term_hold";
const NARROW = "envelope_narrowing", PARTIAL = "partial_scope_projection";
const modes = { [NARROW]: "narrow", [PARTIAL]: "deny_if_not_accepted", [HOLD]: "require_new_permit" };
type Kind = typeof ALLOW | typeof DENY | keyof typeof modes;
const DISCLOSE = "information.disclose";
const envelope = ["tool_allowlist", "max_amount", "target_resource", "expires_at"];
const timeTerms = ["expires_at", "deadline"];
const SCHEMA = "SCHEMA_INVALID", RAW = "POST_EXEC_UNVERIFIED_RAW_EFFECT";
const UNFULFILLED = "POST_EXEC_EFFECTIVE_TERM_UNFULFILLED", EXCEEDED = "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED";
const NOT_NARROWED = "CONSTRAINT_NOT_NARROWED", FROM = "ATTENUATION_FROM_MISMATCH";
const own = Object.hasOwn;

export interface AttenuationControlOptions {
  expectedAdmissionRequestRef?: RequestBindingReference | null;
  callerPolicy?: {
    allow_envelope_narrowing?: boolean;
    accept_partial?: boolean;
    required_fields?: readonly string[];
    required_terms?: readonly string[];
  } | null;
  postExecutionReceipt?: Uint8Array | null;
  purposeRequirements?: { needed_fields?: readonly string[]; needed_terms?: readonly string[] } | null;
}
interface Layer {
  status: string;
  pass: boolean | null;
  reason_codes: string[];
}
export interface AttenuationControlAssessment {
  contract: "vate-attenuation-control-assessment-v1";
  admission_layer: Layer & {
    status: "checked"; pass: boolean; verifier_gate_open: boolean; outcome: AdmissionDecision | null;
    control_kind: Kind | null;
  };
  caller_acceptance_layer: Layer & { caller_should_execute: boolean | null };
  execution_effect_layer: Layer & { verified_effects: string[]; outcome?: PostExecutionOutcome };
  purpose_layer: Layer & {
    purpose_status: "not_checked" | "not_executed" | "satisfied" | "unmet_despite_valid_execution";
    missing_for_purpose: string[];
  };
  deterministic_summary: {
    human_summary_authoritative: false;
    outcome: AdmissionDecision | null;
    control_kind: Kind | null;
    admitted_items: string[];
    narrowed_or_omitted: { path: string; reason_code: string; reason_visibility: string }[];
    gate_status: "open" | "closed" | "not_checked";
    verified_effects: string[];
  };
}

function reason(error: unknown): string {
  if (error instanceof RequestBindingError) return error.cause;
  throw error;
}

function localOption(value: unknown): Obj {
  try {
    // Local options have no wire order. Compare keys by Unicode code point
    // before reporting the first invalid number, including array-index names.
    const option = copy(value, 0, obj => sorted(Object.keys(obj)));
    // Parsed policy inputs still have their own JSON domain and size limit.
    bindingCanonicalBytes(option);
    need(isObject(option), SCHEMA);
    return option;
  } catch (error) {
    if (error instanceof TypeError) throw new RequestBindingError("UNSUPPORTED_JSON_VALUE");
    throw error;
  }
}

function sorted(items: Iterable<string>): string[] {
  // Python compares Unicode scalar values, including keys above the BMP.
  return Array.from(items).sort((a, b) => {
    const right = Array.from(b);
    let i = 0;
    for (const char of a) {
      const other = right[i++];
      if (other === undefined) return 1;
      if (char !== other) return char.codePointAt(0)! - other.codePointAt(0)!;
    }
    return i - right.length;
  });
}

function instant(value: unknown): bigint {
  const time = timestamp(value);
  need(time !== null, "INVALID_TIMESTAMP");
  return time;
}
function names(value: unknown, min = 0, max = Infinity): Set<string> {
  need(Array.isArray(value) && value.length >= min && value.length <= max && value.every(nonempty), SCHEMA);
  const set = new Set<string>(value);
  need(set.size === value.length, SCHEMA);
  return set;
}
function strictSubset(values: Set<string>, old: string[]): boolean {
  const previous = new Set(old);
  return values.size < previous.size && [...values].every(key => previous.has(key));
}
function covers(scope: string, resource: string): boolean {
  return scope === resource || scope === "*" || (scope.endsWith("/*") &&
    !scope.slice(0, -1).includes("*") && resource.startsWith(scope.slice(0, -1)));
}
function safeSegment(key: string): boolean {
  return !["", ".", "..", "constructor", "__proto__", "prototype"].includes(key) && !/[\x00-\x1f]/.test(key);
}
function unescapeSegment(key: string): string {
  // A single pass preserves the literal "~1" encoded by "~01".
  return key.replace(/~[01]/g, s => s === "~0" ? "~" : "/");
}
function safePath(path: unknown): boolean {
  if (typeof path !== "string" || !path.startsWith("/") || /~(?![01])/.test(path)) return false;
  const parts = path.slice(1).split("/").map(unescapeSegment);
  return ["constraints", "target", "runtime", "tools", "approval"].includes(parts[0]!) && parts.every(safeSegment);
}
function term(value: unknown): void {
  if (isObject(value)) money(value);
  else if (typeof value === "number") need(Number.isSafeInteger(value), "UNSAFE_JSON_INTEGER");
  else if (typeof value !== "boolean") text(value);
}
function validateOperation(op: Obj): void {
  exact(op, ["preimage_profile", "operation_id", "action", "target", "constraints"]);
  need(op.preimage_profile === PROFILE && [DISCLOSE, "commerce.order", "reservation.modify"].includes(op.action), SCHEMA);
  text(op.operation_id);
  const { target, constraints } = op;
  exact(target, ["resource", "audience", op.action === DISCLOSE ? "requested_fields" : "requested_terms"]);
  text(target.resource);
  text(target.audience);
  need(!target.resource.includes("*"), SCHEMA);
  if (op.action === DISCLOSE) names(target.requested_fields, 1, 64);
  else {
    const terms = target.requested_terms;
    need(isObject(terms) && Object.keys(terms).length >= 1 && Object.keys(terms).length <= 32, SCHEMA);
    for (const key of bindingMemberNames(terms)) {
      const value = terms[key];
      text(key);
      need(safeSegment(key), "INVALID_TERM_NAME");
      term(value);
      if (key === "quantity") need(typeof value === "number" && value >= 0, SCHEMA);
      if (timeTerms.includes(key)) instant(value);
    }
  }
  exact(constraints, ["tool_allowlist"], [...envelope, "approval"]);
  names(constraints.tool_allowlist, 1);
  if (own(constraints, "target_resource")) {
    text(constraints.target_resource);
    need(covers(constraints.target_resource, target.resource), "TARGET_OUTSIDE_SCOPE");
  }
  if (own(constraints, "expires_at")) instant(constraints.expires_at);
  if (own(constraints, "approval")) {
    exact(constraints.approval, ["mode"], ["policy_ref"]);
    Object.values(constraints.approval).forEach(text);
  }
  if (own(constraints, "max_amount")) {
    money(constraints.max_amount);
    const terms = target.requested_terms ?? {};
    need(!own(terms, "amount") || isObject(terms.amount), SCHEMA);
  }
}

function totals(prices: Obj[]): Map<string, bigint> {
  const result = new Map<string, bigint>();
  for (const price of prices) {
    result.set(price.currency, (result.get(price.currency) ?? 0n) + amount(price.value));
  }
  return result;
}
function within(op: Obj): boolean {
  const cap = op.constraints.max_amount;
  const prices = Object.values(op.target.requested_terms ?? {}).filter(isObject);
  return !cap || [...totals(prices)].every(([currency, total]) => currency === cap.currency && total <= amount(cap.value));
}
function smaller(old: Obj, next: unknown): boolean {
  money(next);
  return next.currency === old.currency && amount(next.value) < amount(old.value);
}
function narrow(constraints: Obj, key: string, old: any, next: any): void {
  need(envelope.includes(key) && own(constraints, key), NOT_NARROWED);
  need(same(constraints[key], old), FROM);
  if (key === "max_amount") need(smaller(old, next), NOT_NARROWED);
  else if (key === "tool_allowlist") need(strictSubset(names(next, 1), old), NOT_NARROWED);
  else if (key === "target_resource") {
    text(next);
    need(old !== next && covers(old, next), NOT_NARROWED);
  } else need(instant(next) < instant(old), NOT_NARROWED);
  constraints[key] = copy(next);
}
function replay(original: Obj, changes: Obj[], fresh: boolean): [Obj, keyof typeof modes] {
  need(changes.length <= 68, NOT_NARROWED);
  const result = copy(original) as Obj;
  const { target, constraints } = result;
  const seen = new Set<string>();
  let projected = false;
  for (const change of changes) {
    exact(change, ["path", "op", "from", "reason_code"], ["to", "reason_visibility", "reason_withheld"]);
    const { path, op, from: old, to: next, reason_visibility: visibility = "disclosed", reason_withheld: withheld = false } = change;
    need(["replace", "remove"].includes(op) && own(change, "to") === (op === "replace"), NOT_NARROWED);
    need(validCode(change.reason_code) && ["disclosed", "withheld", "opaque"].includes(visibility)
      && withheld === (visibility !== "disclosed"), SCHEMA);
    const slot = path === "/constraints/max_amount/value" ? "/constraints/max_amount" : path;
    need(!seen.has(slot), NOT_NARROWED);
    seen.add(slot);
    if (path.startsWith("/constraints/") && op === "replace") {
      const key = slot.slice("/constraints/".length);
      if (slot !== path) {
        need(own(constraints, "max_amount"), NOT_NARROWED);
        const { currency } = constraints.max_amount;
        narrow(constraints, key, { currency, value: old }, { currency, value: next });
      } else narrow(constraints, key, old, next);
    } else if (path === "/target/requested_fields" && op === "replace") {
      need(Array.isArray(old) && same(target.requested_fields, old), FROM);
      need(strictSubset(names(next, 1, 64), old), NOT_NARROWED);
      target.requested_fields = [...next];
      projected = true;
    } else if (path.startsWith("/target/requested_fields/") && op === "remove") {
      const index = path.slice("/target/requested_fields/".length);
      const fields: string[] = target.requested_fields ?? [];
      need(fields.some((field, i) => String(i) === index && field === old), FROM);
      fields.splice(Number(index), 1);
      projected = true;
    } else if (path.startsWith("/target/requested_terms/") && path.split("/").length === 4) {
      const terms = target.requested_terms ?? Object.create(null);
      const key = unescapeSegment(path.slice("/target/requested_terms/".length));
      need(own(terms, key) && same(terms[key], old), FROM);
      if (op === "remove") {
        delete terms[key];
        projected = true;
      } else {
        term(next);
        need(typeof old === typeof next && !same(old, next), NOT_NARROWED);
        if (typeof old === "number") need(next >= 0 && next < old, NOT_NARROWED);
        else if (isObject(old)) need(smaller(old, next), NOT_NARROWED);
        else if (timeTerms.includes(key)) need(instant(next) < instant(old), NOT_NARROWED);
        terms[key] = copy(next);
        fresh = true;
      }
    } else throw new RequestBindingError("UNSUPPORTED_TRANSFORMATION");
  }
  validateOperation(result);
  return [result, fresh ? HOLD : projected ? PARTIAL : NARROW];
}

const validCode = (value: unknown) => typeof value === "string" && /^[A-Z][A-Z0-9_]*(?![\s\S])/.test(value);
const validHash = (value: unknown) => typeof value === "string" && /^sha-256:[0-9a-f]{64}(?![\s\S])/.test(value);
const descriptor = (value: unknown) => isObject(value) && value.alg === "sha-256" && hex(value.value);
function fields(obj: unknown, required: string[], optional: string[] = []): asserts obj is Obj {
  need(isObject(obj) && required.every(k => nonempty(obj[k])) && optional.every(k => !own(obj, k) || nonempty(obj[k])), SCHEMA);
}

// Validate the AL2 projection before comparing content with the selected request.
// AL2 permits annotations outside the profile's closed operation and edit shapes.
function identity(r: Obj, type: string): void {
  need(isObject(r) && r.version === "vate-0.3" && r.profile === "VATE-AL2-Verifier-Admission-v0.3"
    && r.receipt_type === type && nonempty(r.receipt_id) && timestamp(r.issued_at) !== null, SCHEMA);
  if (own(r, "proof")) {
    fields(r.proof, [], ["alg", "kid", "signature_ref"]);
    need(!own(r.proof, "format") || ["detached_jws", "jwt", "vc_proof", "external", "none"].includes(r.proof.format), SCHEMA);
  }
}
function attenuationShape(att: Obj, codes: string[]): void {
  need(isObject(att) && Object.values(modes).includes(att.mode) && typeof att.require_new_permit === "boolean"
    && (att.mode !== modes[HOLD] || att.require_new_permit)
    && validHash(att.original_request_hash) && validHash(att.effective_request_hash)
    && att.original_request_hash !== att.effective_request_hash, SCHEMA);
  need(Array.isArray(att.changes) && att.changes.length > 0, SCHEMA);
  for (const edit of att.changes) {
    need(isObject(edit) && ["add", "replace", "remove"].includes(edit.op)
      && safePath(edit.path) && codes.includes(edit.reason_code), SCHEMA);
  }
  const c = att.effective_constraints;
  need(isObject(c) && Object.keys(c).length && !own(c, "resource") && !own(c, "max_amount_usd"), SCHEMA);
  if (own(c, "max_amount")) {
    const cap = c.max_amount;
    need(isObject(cap) && typeof cap.currency === "string" && /^[A-Z]{3}$/.test(cap.currency)
      && ((typeof cap.value === "number" && cap.value >= 0) ||
        (typeof cap.value === "string" && /^(0|[1-9][0-9]*)(\.[0-9]+)?$/.test(cap.value))), SCHEMA);
  }
  if (own(c, "tool_allowlist")) need(Array.isArray(c.tool_allowlist) && c.tool_allowlist.every(nonempty), SCHEMA);
  if (own(c, "target_resource")) text(c.target_resource);
  if (own(c, "approval")) fields(c.approval, ["mode"], ["policy_ref"]);
  if (own(c, "expires_at")) need(timestamp(c.expires_at) !== null, SCHEMA);
}
function context(r: Obj, request: Obj): AdmissionDecision {
  identity(r, "admission");
  const expires = timestamp(r.expires_at);
  need(expires !== null && expires >= instant(r.issued_at), SCHEMA);
  fields(r.verifier, ["id"], ["key_id"]);
  fields(r.subject, ["principal", "actor", "runtime"]);
  fields(r.policy, ["policy_id", "policy_version", "policy_ref"]);
  fields(r.request, ["request_id", "transaction_id", "action"]);
  need(validHash(r.request.input_hash) && Array.isArray(r.evidence), SCHEMA);
  fields(r.decision, ["outcome"], ["human_readable_summary"]);
  const { outcome, reason_codes: codes, reason_visibility: visibility, reason_withheld: withheld } = r.decision;
  need(["allow", "attenuate", "deny"].includes(outcome), SCHEMA);
  need((visibility === undefined || ["disclosed", "opaque", "withheld"].includes(visibility))
    && (withheld === undefined || typeof withheld === "boolean")
    && (!withheld || ["opaque", "withheld"].includes(visibility))
    && Array.isArray(codes) && codes.every(nonempty), SCHEMA);
  if (outcome === "attenuate") attenuationShape(r.attenuation, codes);
  else need(!own(r, "attenuation"), SCHEMA);
  receiptContext(r, request);
  need(codes.every(validCode) && new Set(codes).size === codes.length
    && (!codes.includes("FAIL_CLOSED") || (outcome === "deny" && codes.length > 1 && codes.at(-1) === "FAIL_CLOSED"))
    && (!codes.includes("POLICY_MATCH") || (outcome === "allow" && codes.at(-1) === "POLICY_MATCH")), SCHEMA);
  fields(r.request, [], ["a2a_context_id", "a2a_task_id"]);
  for (const key of ["target", "audience"]) {
    if (own(r.request, key)) need(same(r.request[key], request[key]), "RECEIPT_REQUEST_MISMATCH");
  }
  if (own(r.policy, "policy_snapshot")) {
    fields(r.policy.policy_snapshot, ["uri", "media_type"]);
    need(descriptor(r.policy.policy_snapshot.digest), SCHEMA);
  }
  // validateAdmission has already checked the full registry for each matched reference.
  receiptEvidenceReferences(r, request);
  for (const item of r.evidence) {
    const v = item.verification;
    need(isObject(v) && ["verified", "failed", "unknown", "stale", "unavailable"].includes(v.result), SCHEMA);
    instant(v.checked_at);
    fields(v, ["method"], ["status_result", "failure_reason"]);
  }
  return outcome;
}

function actionBinding(effective: Obj): Obj {
  return { type: "profile_defined_digest", preimage_profile: PROFILE, canonicalization: REQUEST_BINDING_CANONICALIZATION,
    digest: digestDescriptorForBytes(bindingCanonicalBytes(effective)) };
}
interface Admission {
  receipt: Obj; request: Obj; original: Obj; effective: Obj | null; kind: Kind; outcome: AdmissionDecision;
}
function admission(raw: Uint8Array, artifacts: ReadonlyMap<string, Uint8Array>,
                   expected: AttenuationControlOptions["expectedAdmissionRequestRef"]): Admission {
  const receipt: unknown = parse(snapshot(raw));
  need(expected != null, "EXPECTED_ADMISSION_REQUEST_NOT_SUPPLIED");
  validateReference(expected);
  need(isObject(receipt) && typeof artifacts?.get === "function" && typeof artifacts.has === "function", SCHEMA);
  const control = receipt.attenuation_control;
  exact(control, ["contract", "canonicalization", "preimage_profile", "control_kind", "admission_request_ref",
    "original_ref"], ["effective_ref"]);
  need(control.contract === "vate-attenuation-control-v1" && control.canonicalization === REQUEST_BINDING_CANONICALIZATION
    && control.preimage_profile === PROFILE, "UNSUPPORTED_BINDING_PROFILE");
  need(same(control.admission_request_ref, expected), "ADMISSION_REFERENCE_MISMATCH");
  const resolved = new Map<string, Obj>();
  const request = resolve(expected, artifacts, resolved);
  const original = resolve(control.original_ref, artifacts, resolved);
  validateOperation(original);
  validateAdmission(request, original);
  const expiry = instant(original.constraints.expires_at ?? request.expires_at);
  need(instant(request.issued_at) <= expiry && expiry <= instant(request.expires_at), "INVALID_REQUEST_WINDOW");
  const outcome = context(receipt, request);
  if (outcome === "deny") {
    need(!own(control, "effective_ref") && !own(receipt.request, "action_binding"), "DENIED_EFFECTIVE_REQUEST");
    need(control.control_kind === DENY, "CONTROL_KIND_MISMATCH");
    return { receipt, request, original, outcome, kind: DENY, effective: null };
  }
  need(own(control, "effective_ref"), "EFFECTIVE_REFERENCE_NOT_SUPPLIED");
  const effective = resolve(control.effective_ref, artifacts, resolved);
  validateOperation(effective);
  let kind: Kind = ALLOW;
  if (outcome === "allow") need(same(effective, original), "ALLOW_REQUEST_CHANGED");
  else {
    const att = receipt.attenuation;
    exact(att, ["mode", "original_request_hash", "effective_request_hash", "changes", "effective_constraints", "require_new_permit"]);
    const [rebuilt, derived] = replay(original, att.changes, att.require_new_permit);
    kind = derived;
    need(same(rebuilt, effective), "EFFECTIVE_RECONSTRUCTION_MISMATCH");
    need(att.mode === modes[kind] && att.require_new_permit === (kind === HOLD), "CONTROL_KIND_MISMATCH");
    need(att.original_request_hash === objectHash(original), "ORIGINAL_HASH_MISMATCH");
    need(att.effective_request_hash === objectHash(effective), "EFFECTIVE_HASH_MISMATCH");
    const constraints = { ...effective.constraints };
    if (kind === HOLD || kind === PARTIAL) {
      if (effective.action === DISCLOSE) constraints.admitted_fields = effective.target.requested_fields;
      else constraints.admitted_terms = effective.target.requested_terms;
    }
    need(same(att.effective_constraints, constraints), "EFFECTIVE_CONSTRAINTS_MISMATCH");
  }
  need(control.control_kind === kind, "CONTROL_KIND_MISMATCH");
  need(kind === HOLD || !["fresh_permit_required", "require_new_permit"].includes(original.constraints.approval?.mode),
    "FRESH_PERMIT_REQUIRED");
  need(within(original) && within(effective), "PAYLOAD_EXCEEDS_CONSTRAINTS");
  need(same(receipt.request.action_binding, actionBinding(effective)), "ACTION_BINDING_MISMATCH");
  need(instant(receipt.expires_at) <= instant(effective.constraints.expires_at ?? request.expires_at), "RECEIPT_WINDOW_EXCEEDS_REQUEST");
  return { receipt, request, original, outcome, kind, effective };
}

function layer(status = "not_checked", pass: boolean | null = null, reason_codes: string[] = []): Layer {
  return { status, pass, reason_codes };
}
function caller(a: Admission, policy: Obj): AttenuationControlAssessment["caller_acceptance_layer"] {
  const flags = ["allow_envelope_narrowing", "accept_partial"];
  exact(policy, [], [...flags, "required_fields", "required_terms"]);
  need(Object.keys(policy).length && flags.every(k => !own(policy, k) || typeof policy[k] === "boolean"), "INVALID_CALLER_POLICY");
  const { required_fields = [], required_terms = [] } = policy;
  const requiredFields = names(required_fields, 0, 64), requiredTerms = names(required_terms, 0, 32);
  if (a.kind === DENY) return { ...layer("blocked_by_denial", false, ["ADMISSION_DENIED"]), caller_should_execute: false };
  if (a.kind === HOLD) return { ...layer("hold_for_fresh_permit", false, ["FRESH_PERMIT_REQUIRED"]), caller_should_execute: false };
  const { target } = a.effective!;
  const reasons: string[] = [];
  if ([...requiredFields].some(k => !target.requested_fields?.includes(k))) reasons.push("CALLER_REQUIRED_FIELD_OMITTED");
  if ([...requiredTerms].some(k => !own(target.requested_terms ?? {}, k))) reasons.push("CALLER_REQUIRED_TERM_OMITTED");
  if (a.receipt.attenuation?.changes.some((c: Obj) => c.path.startsWith("/constraints/")) && !policy.allow_envelope_narrowing)
    reasons.push("CALLER_ENVELOPE_NARROWING_DISALLOWED");
  if (a.kind === PARTIAL && !policy.accept_partial) reasons.push("CALLER_PARTIAL_SCOPE_DISALLOWED");
  const status = { [ALLOW]: "proceed", [NARROW]: "proceed_with_narrowed_envelope", [PARTIAL]: "accept_partial_and_proceed" };
  return { ...layer(reasons.length ? "decline_attenuation" : status[a.kind], !reasons.length, reasons),
    caller_should_execute: !reasons.length };
}

function linkedResult(a: Admission, post: unknown): Obj {
  const schema = "POST_EXEC_SCHEMA_INVALID";
  need(isObject(post), schema);
  const { admission: link, execution: e, result } = post;
  try {
    identity(post, "post_execution");
    fields(post.issuer, ["id"], ["key_id"]);
    need(["runtime", "agent", "verifier", "broker"].includes(post.issuer.role), SCHEMA);
    fields(link, ["receipt_id", "uri"]);
    need(descriptor(link.digest) && ["allow", "attenuate"].includes(link.decision), SCHEMA);
    fields(e, ["transaction_id", "runtime"]);
    need(validHash(e.effective_request_hash) && timestamp(e.started_at) !== null && timestamp(e.finished_at) !== null, SCHEMA);
    need(isObject(result) && ["success", "partial_success", "failed", "cancelled"].includes(result.outcome)
      && validHash(result.output_hash) && Array.isArray(result.side_effects) && result.side_effects.every(isObject), SCHEMA);
  } catch (error) {
    if (error instanceof RequestBindingError) throw new RequestBindingError(schema);
    throw error;
  }
  const { receipt, effective } = a;
  need(link.receipt_id === receipt.receipt_id, "POST_EXEC_ADMISSION_RECEIPT_ID_MISMATCH");
  need(link.decision === a.outcome, "POST_EXEC_ADMISSION_DECISION_MISMATCH");
  need(link.digest.value === digestDescriptorForBytes(bindingCanonicalBytes(receipt)).value, "POST_EXEC_ADMISSION_DIGEST_MISMATCH");
  need(e.transaction_id === receipt.request.transaction_id, "POST_EXEC_TRANSACTION_MISMATCH");
  need(e.runtime === receipt.subject.runtime, "POST_EXEC_RUNTIME_MISMATCH");
  need(e.effective_request_hash === objectHash(effective!), "POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH");
  if (own(e, "action_binding")) need(same(e.action_binding, actionBinding(effective!)), "POST_EXEC_ACTION_BINDING_MISMATCH");
  fields(e, [], ["a2a_context_id", "a2a_task_id"]);
  const start = instant(e.started_at), end = instant(e.finished_at);
  need(instant(receipt.issued_at) <= start && start <= end && end <= instant(receipt.expires_at), "POST_EXEC_ADMISSION_EXPIRED");
  need(!own(result, "error") || isObject(result.error), schema);
  const violations = result.policy_violations;
  need(Array.isArray(violations) && violations.every(v => typeof v === "string" && /^[a-z][a-z0-9_]*$/.test(v)), schema);
  need(!violations.length, "POST_EXEC_POLICY_VIOLATION");
  for (const row of result.side_effects) if (own(row, "amount")) money(row.amount);
  return result;
}

function normalized(key: string, value: unknown, expected: any, completed: boolean): unknown {
  if (value === null) return null;
  try {
    if (key === "quantity") need(typeof value === "number" && value >= 0, RAW);
    if (timeTerms.includes(key)) return instant(value);
    need(typeof value === typeof expected, RAW);
    term(value);
    if (isObject(value)) {
      need(completed || value.currency === expected.currency, RAW);
      return [value.currency, amount(value.value)];
    }
    return value;
  } catch (error) {
    if (error instanceof RequestBindingError) throw new RequestBindingError(RAW);
    throw error;
  }
}
function keysAre(value: unknown, keys: string[]): boolean {
  return isObject(value) && Object.keys(value).length === keys.length && keys.every(k => own(value, k));
}
function transition(key: string, change: unknown, expected: unknown, completed: boolean, conditions: Map<string, boolean>): void {
  const checked = (v: unknown) => normalized(key, v, expected, completed);
  need(isObject(change) && own(change, "before"), RAW);
  let after: unknown;
  if (keysAre(change, ["before", "after"])) after = change.after;
  else {
    need(keysAre(change, ["before", "after_if_met", "after_if_unmet", "condition_id", "oracle"]), RAW);
    const { condition_id: id, oracle, after_if_met: yes, after_if_unmet: no } = change;
    need(nonempty(id) && keysAre(oracle, ["condition_id", "met"]) && oracle.condition_id === id
      && typeof oracle.met === "boolean" && (!conditions.has(id) || conditions.get(id) === oracle.met), RAW);
    conditions.set(id, oracle.met);
    after = oracle.met ? yes : no;
    checked(oracle.met ? no : yes);
  }
  const beforeValue = checked(change.before), afterValue = checked(after);
  if (completed) need(after !== null && same(afterValue, checked(expected)) && !same(beforeValue, afterValue), UNFULFILLED);
}
function effects(result: Obj, effective: Obj): string[] {
  const { target, constraints } = effective;
  const rows: Obj[] = result.side_effects;
  const completed = !["failed", "cancelled"].includes(result.outcome);
  const seen = new Set<string>();
  const charges = totals(rows.filter(r => own(r, "amount")).map(r => r.amount));
  const cap = constraints.max_amount;
  if (cap) need([...charges].every(([c, total]) => c === cap.currency && total <= amount(cap.value)), EXCEEDED);
  const free = () => need([...charges.values()].every(v => v === 0n), EXCEEDED);
  if (effective.action === DISCLOSE) {
    if (!cap) free();
    const admitted = new Set<string>(target.requested_fields);
    for (const row of rows) {
      need(row.effect_type === "field_disclosure" && own(row, "disclosed_fields")
        && Object.keys(row).every(k => ["effect_type", "disclosed_fields", "amount"].includes(k)), RAW);
      for (const field of names(row.disclosed_fields)) {
        need(admitted.has(field), "POST_EXEC_DISCLOSURE_EXCEEDS_ADMITTED_SCOPE");
        seen.add(field);
      }
    }
    if (result.outcome === "success") need(seen.size === admitted.size, "POST_EXEC_ADMITTED_FIELDS_INCOMPLETE");
  } else {
    const terms: Obj = target.requested_terms;
    const prices = Object.keys(terms).filter(k => isObject(terms[k]));
    if (!prices.length) free();
    const conditions = new Map<string, boolean>();
    for (const row of rows) {
      need(row.effect_type === "state_transition" && isObject(row.transitions) && Object.keys(row.transitions).length
        && Object.keys(row).every(k => ["effect_type", "transitions", "amount"].includes(k)), RAW);
      for (const key of bindingMemberNames(row.transitions)) {
        need(own(terms, key) && !seen.has(key), "POST_EXEC_UNADMITTED_OR_DUPLICATE_TERM");
        transition(key, row.transitions[key], terms[key], completed, conditions);
        seen.add(key);
      }
    }
    if (result.outcome === "success") need(seen.size === Object.keys(terms).length, UNFULFILLED);
    const due = totals(prices.filter(k => !completed || seen.has(k)).map(k => terms[k]));
    for (const c of new Set([...charges.keys(), ...due.keys()])) {
      const actual = charges.get(c) ?? 0n, limit = due.get(c) ?? 0n;
      if (completed) need(actual === limit, UNFULFILLED);
      else need(actual <= limit, EXCEEDED);
    }
  }
  return completed ? sorted(seen) : [];
}

function execution(a: Admission, report: AttenuationControlAssessment, bytes: Uint8Array):
    AttenuationControlAssessment["execution_effect_layer"] {
  const reasons = [];
  if (!report.admission_layer.verifier_gate_open) reasons.push("POST_EXEC_ADMISSION_NOT_EXECUTABLE");
  if (report.caller_acceptance_layer.caller_should_execute === false) reasons.push("POST_EXEC_CALLER_ACCEPTANCE_VIOLATED");
  if (!reasons.length) {
    try {
      const result = linkedResult(a, parse(snapshot(bytes)));
      return { ...layer("checked", true), verified_effects: effects(result, a.effective!), outcome: result.outcome };
    } catch (error) {
      const code = reason(error);
      reasons.push(["UNSUPPORTED_JSON_NUMBER", "UNSAFE_JSON_INTEGER"].includes(code) ? RAW : code);
    }
  }
  return { ...layer("checked", false, reasons), verified_effects: [] };
}

function purpose(requirements: Obj, disclosure: boolean, execution: AttenuationControlAssessment["execution_effect_layer"]):
    AttenuationControlAssessment["purpose_layer"] {
  exact(requirements, [], ["needed_fields", "needed_terms"]);
  const { needed_fields = [], needed_terms = [] } = requirements;
  const fields = names(needed_fields, 0, 64), terms = names(needed_terms, 0, 32);
  need(fields.size || terms.size, "INVALID_PURPOSE_REQUIREMENTS");
  for (const key of execution.verified_effects) (disclosure ? fields : terms).delete(key);
  const missing = sorted(new Set([...fields, ...terms]));
  const status = execution.status === "not_checked" ? "not_executed" : missing.length ? "unmet_despite_valid_execution" : "satisfied";
  return { ...layer("checked", status === "satisfied"), purpose_status: status, missing_for_purpose: missing };
}

function assess(raw: Uint8Array, artifacts: ReadonlyMap<string, Uint8Array>, options: AttenuationControlOptions):
    { report: AttenuationControlAssessment; checked?: Admission } {
  const report: AttenuationControlAssessment = {
    contract: "vate-attenuation-control-assessment-v1",
    caller_acceptance_layer: { ...layer(), caller_should_execute: null },
    execution_effect_layer: { ...layer(), verified_effects: [] },
    purpose_layer: { ...layer(), purpose_status: "not_checked", missing_for_purpose: [] },
    deterministic_summary: { human_summary_authoritative: false, outcome: null, control_kind: null, admitted_items: [],
      narrowed_or_omitted: [], gate_status: "not_checked", verified_effects: [] },
    admission_layer: { status: "checked", pass: false, reason_codes: [], verifier_gate_open: false, outcome: null, control_kind: null },
  };
  let a: Admission;
  try {
    a = admission(raw, artifacts, options.expectedAdmissionRequestRef);
  } catch (error) {
    report.admission_layer.reason_codes = [reason(error)];
    return { report };
  }
  const { kind, receipt, effective, outcome } = a;
  const gate = kind !== HOLD && kind !== DENY;
  report.admission_layer = { status: "checked", pass: true, reason_codes: [], verifier_gate_open: gate, outcome, control_kind: kind };
  if (options.callerPolicy != null) {
    try { report.caller_acceptance_layer = caller(a, localOption(options.callerPolicy)); }
    catch (error) { report.caller_acceptance_layer = { ...layer("invalid_policy", false, [reason(error)]), caller_should_execute: false }; }
  }
  if (options.postExecutionReceipt != null) report.execution_effect_layer = execution(a, report, options.postExecutionReceipt);
  const result = report.execution_effect_layer;
  if (result.pass === false) report.purpose_layer.reason_codes = ["EXECUTION_UNVERIFIED"];
  else if (options.purposeRequirements != null) {
    try { report.purpose_layer = purpose(localOption(options.purposeRequirements), effective?.action === DISCLOSE, result); }
    catch (error) { report.purpose_layer = { ...layer("invalid_requirements", false, [reason(error)]),
      purpose_status: "not_checked", missing_for_purpose: [] }; }
  }
  const target = effective?.target;
  report.deterministic_summary = {
    human_summary_authoritative: false, outcome, control_kind: kind,
    admitted_items: sorted(target?.requested_fields ?? Object.keys(target?.requested_terms ?? {})),
    narrowed_or_omitted: (receipt.attenuation?.changes ?? []).map((c: Obj) => ({
      path: c.path, reason_code: c.reason_code, reason_visibility: c.reason_visibility ?? "disclosed" })),
    gate_status: gate ? "open" : "closed", verified_effects: [...result.verified_effects],
  };
  return { report, checked: a };
}

/** Offline receipt replay with independent request selection. No dispatch or proof verification. */
export function assessAttenuationControl(admissionReceiptBytes: Uint8Array, artifacts: ReadonlyMap<string, Uint8Array>,
                                         options: AttenuationControlOptions = {}): AttenuationControlAssessment {
  return assess(admissionReceiptBytes, artifacts, options).report;
}

const LINEAGE = "vate-attenuation-lineage-comparison-v1";
const SUBJECT = ["principal", "actor", "runtime", "audience", "action"];
export interface HoldLineageOptions extends AttenuationControlOptions {
  permitBytes?: Uint8Array | null;
  authorizedPermitRef?: RequestBindingReference | null;
  priorAdmissionReceiptBytes?: Uint8Array | null;
  priorArtifacts?: ReadonlyMap<string, Uint8Array> | null;
  priorExpectedAdmissionRequestRef?: RequestBindingReference | null;
  priorAttemptState?: "not_executable" | "confirmed_unused_or_closed" | "unresolved_open" | null;
}
export interface HoldLineageAssessment {
  contract: typeof LINEAGE;
  assessment: AttenuationControlAssessment;
  lineage_layer: {
    lineage_status: "hold_resolved" | "independent_reauthorization" | "blocked_by_open_predecessor"
      | "approval_unconfirmed" | "candidate_or_hold_mismatch";
    pass: boolean;
    reason_codes: string[];
  };
}

function selectedPermit(options: HoldLineageOptions): Obj {
  const { permitBytes, authorizedPermitRef } = options;
  need(isUint8Array(permitBytes) && permitBytes.byteLength <= REQUEST_BINDING_LIMITS.maxBytes, "PERMIT_NOT_SELECTED");
  const bytes = snapshot(permitBytes);
  need(same(authorizedPermitRef, requestBindingReference(bytes)), "PERMIT_NOT_SELECTED");
  const permit: unknown = parse(bytes);
  exact(permit, [...SUBJECT, "contract", "permit_id", "approved_operation_hash", "issued_at", "expires_at",
    "resolves_hold_receipt_ref"], ["approved_max_amount"]);
  fields(permit, [...SUBJECT, "permit_id"]);
  need(permit.contract === "vate-attenuation-permit-v1" && validHash(permit.approved_operation_hash)
    && instant(permit.issued_at) <= instant(permit.expires_at), SCHEMA);
  if (permit.resolves_hold_receipt_ref !== null) validateReference(permit.resolves_hold_receipt_ref);
  if (own(permit, "approved_max_amount")) money(permit.approved_max_amount);
  return permit;
}
function bounded(price: Obj, limit: Obj): boolean {
  return price.currency === limit.currency && amount(price.value) <= amount(limit.value);
}
function fits(operation: Obj, limit: Obj): boolean {
  const cap = operation.constraints.max_amount;
  if (cap) return bounded(cap, limit);
  const prices = Object.values(operation.target.requested_terms ?? {}).filter(isObject);
  return [...totals(prices)].every(([c, v]) => c === limit.currency && v <= amount(limit.value));
}
function inheritsCandidate(held: Obj, op: Obj): boolean {
  const limits = held.constraints, current = op.constraints;
  return op.operation_id === held.operation_id && same(op.target, held.target)
    && current.tool_allowlist.every((tool: string) => limits.tool_allowlist.includes(tool))
    && (!limits.target_resource || (own(current, "target_resource") && covers(limits.target_resource, current.target_resource)))
    && (!limits.expires_at || (own(current, "expires_at") && instant(current.expires_at) <= instant(limits.expires_at)));
}

/** A selected reference records the receiver's trust decision. This function never selects a signer. */
export function assessHoldLineage(admissionReceiptBytes: Uint8Array, artifacts: ReadonlyMap<string, Uint8Array>,
                                  options: HoldLineageOptions = {}): HoldLineageAssessment {
  const { report: assessment, checked: next } = assess(admissionReceiptBytes, artifacts, options);
  const result = (status: HoldLineageAssessment["lineage_layer"]["lineage_status"], ...codes: string[]): HoldLineageAssessment => ({
    contract: LINEAGE, assessment, lineage_layer: { lineage_status: status,
      pass: status === "hold_resolved" || status === "independent_reauthorization", reason_codes: codes },
  });
  const unconfirmed = (code: string) => result("approval_unconfirmed", code);
  const mismatch = (code: string) => result("candidate_or_hold_mismatch", code);
  const { priorAdmissionReceiptBytes: raw, priorArtifacts, priorAttemptState: state, priorExpectedAdmissionRequestRef: pin } = options;
  let previous: Admission | undefined;
  let priorRef: RequestBindingReference | undefined;
  if (raw != null) {
    try {
      const bytes = snapshot(raw);
      priorRef = requestBindingReference(bytes);
      if (priorArtifacts) previous = admission(bytes, priorArtifacts, pin);
    } catch (error) {
      if (!(error instanceof RequestBindingError)) throw error;
    }
  }
  if (state === "unresolved_open" || (previous && previous.kind !== DENY && previous.kind !== HOLD && state !== "confirmed_unused_or_closed"))
    return result("blocked_by_open_predecessor", "UNFENCED_EXECUTABLE_PREDECESSOR");

  let permit: Obj;
  try { permit = selectedPermit(options); }
  catch (error) { return unconfirmed(reason(error) === "PERMIT_NOT_SELECTED" ? "PERMIT_NOT_SELECTED" : "PERMIT_SCHEMA_INVALID"); }

  const { resolves_hold_receipt_ref: ref, approved_max_amount: approved } = permit;
  if (!next || !next.effective || !assessment.admission_layer.verifier_gate_open
      || (ref && next.kind !== ALLOW && next.kind !== NARROW)) return mismatch("SUCCESSOR_NOT_EXECUTABLE");
  const { request, original, effective } = next;
  if (SUBJECT.some(k => permit[k] !== request[k])) return unconfirmed("PERMIT_SUBJECT_MISMATCH");
  const issued = instant(permit.issued_at);
  if (issued > instant(request.issued_at)) return unconfirmed("PERMIT_AFTER_SUBMISSION");
  if (instant(request.expires_at) > instant(permit.expires_at)) return unconfirmed("SUBMISSION_OUTLASTS_PERMIT");
  if (ref !== null) {
    if (!same(ref, priorRef)) return mismatch("HOLD_REFERENCE_MISMATCH");
    if (!previous || previous.kind !== HOLD || !previous.effective) return mismatch("NOT_A_HOLD");
    if (state !== "not_executable") return mismatch("PRIOR_ATTEMPT_STATE_UNCONFIRMED");
    if (["principal", "audience", "action"].some(k => previous.request[k] !== request[k])) return unconfirmed("PERMIT_SUBJECT_MISMATCH");
    if (instant(previous.receipt.issued_at) > issued) return unconfirmed("PERMIT_BEFORE_HOLD");
    if (!inheritsCandidate(previous.effective, original) || !inheritsCandidate(previous.effective, effective))
      return mismatch("PERMIT_CANDIDATE_MISMATCH");
    const limit = previous.effective.constraints.max_amount;
    if (limit && ((approved && !bounded(approved, limit)) || !fits(original, limit) || !fits(effective, limit)))
      return unconfirmed("PERMIT_AMOUNT_MISMATCH");
  } else if (raw != null) {
    if (!previous || (state !== "not_executable" && state !== "confirmed_unused_or_closed"))
      return mismatch("PRIOR_ATTEMPT_STATE_UNCONFIRMED");
  } else if (state != null || priorArtifacts != null || pin != null) return mismatch("PRIOR_ATTEMPT_STATE_UNCONFIRMED");

  if (permit.approved_operation_hash !== objectHash(original)) return unconfirmed("PERMIT_OPERATION_MISMATCH");
  if (approved && (!fits(original, approved) || !fits(effective, approved))) return unconfirmed("PERMIT_AMOUNT_MISMATCH");
  return result(ref ? "hold_resolved" : "independent_reauthorization");
}

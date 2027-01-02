import { REQUEST_BINDING_EVIDENCE_HINTS, exact, hex, isObject, nonempty, same, timestamp, type ObjectValue } from "./binding-support.js";
import { sha256Hex } from "./digest.js";
import { assertUnicode } from "./jcs.js";
import {
  JCS_AGILE_PROFILE, JcsAgileVerifier, parseAgileJson, type AgileSignatureResult, type AgileVerificationKey, type ProofAlgorithm,
} from "./jcs-agile-proof.js";
import { stableJsonBytes } from "./json.js";
import { copyBindingJson, parseRequestBindingJson } from "./request-binding-json.js";
import type { JsonValue } from "./types.js";

export const RECIPIENT_WORKFLOW = "vate-recipient-workflow-v2";
const assessment = "vate-recipient-workflow-assessment-v2";
const v1 = "vate-recipient-workflow-eval-v1", v2 = "vate-recipient-workflow-eval-v2";
const transfers = ["INVALID_REAUTHORIZATION_LINEAGE", "PREDECESSOR_ALREADY_ACCEPTED", "UNSAFE_PREDECESSOR_HANDOFF"];
type Kind = "admission" | "post_execution";
type Rules = { required_state_transitions: { target: string; before: string; after: string }[] };
interface Context {
  transaction_id: string;
  runtime: string;
  action: string;
  original_request_hash: string;
  caller_accepted_effective_request_hash?: string | null;
  expected_admission_outcome?: "executable" | "hold_for_new_permit";
  reauthorization_lineage?: { held_operation_id: string; fresh_permit_digest: string };
  handoff_predecessor?: {
    operator_id: string;
    effective_expires_at: string;
    persisted_clock_high: string | null;
    slot_state: "unclaimed" | "claimed_in_progress" | "completed_executed" | "outcome_unknown";
    clock_write_committed: boolean;
    explicit_generation_excluded: boolean;
    all_intake_routes_closed_or_governed: boolean;
    unmanaged_external_route_possible: boolean;
  };
  expected_effect_rules?: Rules;
}
interface Requirement {
  requirement_id: string;
  operation_id: string;
  record_kind: Kind;
  expected_context: Context;
  obligation: "required" | "waived_by_receiver" | "undetermined";
  due_at?: string;
  waiver_digest?: string;
}
interface Grant {
  grant_id: string;
  issuer_id: string;
  role: string;
  record_kind: Kind;
  key_sha256: string;
  allowed_algorithms: ProofAlgorithm[];
  operation_ids: string[];
  valid_from: string;
  valid_until: string;
}
interface Selection {
  revision: number;
  review_set_id: string;
  namespace: string;
  evaluator_profile: typeof v1 | typeof v2;
  assessment_cutoff: string;
  evaluation_time: string;
  included_delivery_count: number;
  inventory_state: "closed" | "partial" | "unavailable";
  previous_report_sha256: string | null;
  revision_basis_digest?: string | null;
  requirements: Requirement[];
  verifier_capabilities: { enabled_algorithms: ProofAlgorithm[] };
  authority_policy: {
    policy_id: string;
    verification_keys: AgileVerificationKey[];
    grants: Grant[];
    algorithm_cutover: { admission_pq_required_from: string | null; post_execution_pq_required_from: string | null };
  };
}
interface Delivery {
  event_id: string;
  entry_id: string;
  received_at: string | null;
  operation_id: string;
  record_kind: Kind;
  payload_sha256: string;
  proof_sha256: string | null;
}
export interface RecipientWorkflowInput {
  schema_version: typeof RECIPIENT_WORKFLOW;
  receiver_id: string;
  objects: Record<string, string>;
  deliveries: Delivery[];
  prior_saved_reports: RecipientWorkflowAssessment[];
  current_revision: Selection;
}
type Disposition = "historical_integrity_failed" | "handoff_or_lineage_unsatisfied" | "receipt_or_effect_mismatch"
  | "signature_or_authority_unsatisfied" | "missing_or_ambiguous_records" | "awaiting_records" | "all_selected_checks_satisfied";
interface Coverage {
  record_coverage: "present" | "pending" | "missing" | "unresolved" | "waived_by_receiver";
  timeliness: "on_time" | "late" | "pending" | "missing" | "not_applicable" | "not_assessed";
  coverage_reason: string;
}
interface Row extends Coverage {
  requirement_id: string;
  event_id: string | null;
  signature: AgileSignatureResult;
  issuer_authority: { status: "not_assessed" | "authorized_under_policy" | "denied"; reason: string; grant_id?: string };
  receipt_linkage: "matched" | "mismatch" | "not_assessed";
  linkage_reason: string;
  primary_reason: string;
}
export interface RecipientWorkflowAssessment {
  schema_version: typeof assessment;
  receiver_id: string;
  selection_snapshot: Selection;
  selection_sha256: string;
  delivery_prefix_sha256: string;
  inventory_sha256: string;
  archive_integrity: { ok: boolean; reason: string };
  history_summary: {
    preserved_report_count: number;
    evaluator_changed_from_previous: boolean;
    policy_changed_from_previous: boolean;
    previous_disposition: Disposition | null;
  };
  requirements: Row[];
  review_disposition: Disposition;
}

type Report = RecipientWorkflowAssessment;
type Archive = RecipientWorkflowInput;
const encode = (s: string) => new Uint8Array(new TextEncoder().encode(s));
const hash = (value: unknown) => sha256Hex(stableJsonBytes(value as JsonValue));

/** VATE v0.3 report identity for a revision link or a full external comparison. */
export function recipientWorkflowReportSha256(report: RecipientWorkflowAssessment): string {
  return hash(report);
}

function need(condition: unknown): asserts condition {
  if (!condition) throw new TypeError("SCHEMA_INVALID");
}
function instant(s: unknown): bigint {
  const time = timestamp(s);
  need(time !== null);
  return time;
}
function ids(obj: ObjectValue, ...keys: string[]) {
  for (const k of keys) need(typeof obj[k] === "string" && /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}(?![\s\S])/.test(obj[k]));
}
function kind(k: unknown): k is Kind { return k === "admission" || k === "post_execution"; }
const subject = (k: Kind, ctx: ObjectValue) => JSON.stringify([k, ctx.transaction_id, ctx.runtime]);
function verifier(plan: Selection) {
  return new JcsAgileVerifier({ expectedProfile: JCS_AGILE_PROFILE, verificationKeys: plan.authority_policy.verification_keys,
    enabledAlgorithms: plan.verifier_capabilities.enabled_algorithms });
}
const profileHash = (v: unknown) => typeof v === "string" && v.startsWith("sha-256:") && hex(v.slice(8));

function checkContext(c: unknown) {
  exact(c, ["transaction_id", "runtime", "action", "original_request_hash"], ["caller_accepted_effective_request_hash",
    "expected_admission_outcome", "reauthorization_lineage", "handoff_predecessor", "expected_effect_rules"]);
  ids(c, "transaction_id", "runtime", "action");
  need(profileHash(c.original_request_hash));
  if (c.caller_accepted_effective_request_hash != null) need(profileHash(c.caller_accepted_effective_request_hash));
  if ("expected_admission_outcome" in c) need(["executable", "hold_for_new_permit"].includes(c.expected_admission_outcome));
  if ("reauthorization_lineage" in c) {
    const line = c.reauthorization_lineage;
    exact(line, ["held_operation_id", "fresh_permit_digest"]);
    ids(line, "held_operation_id");
    need(hex(line.fresh_permit_digest));
  }
  if ("handoff_predecessor" in c) {
    const f = c.handoff_predecessor;
    const flags = ["clock_write_committed", "explicit_generation_excluded", "all_intake_routes_closed_or_governed",
      "unmanaged_external_route_possible"];
    exact(f, ["operator_id", "effective_expires_at", "slot_state", "persisted_clock_high", ...flags]);
    ids(f, "operator_id");
    need(["unclaimed", "claimed_in_progress", "completed_executed", "outcome_unknown"].includes(f.slot_state));
    instant(f.effective_expires_at);
    if (f.persisted_clock_high !== null) instant(f.persisted_clock_high);
    need(flags.every(key => typeof f[key] === "boolean"));
  }
  if ("expected_effect_rules" in c) {
    exact(c.expected_effect_rules, ["required_state_transitions"]);
    const rules = c.expected_effect_rules.required_state_transitions;
    need(Array.isArray(rules) && rules.length > 0 && rules.length <= 64);
    for (const r of rules) {
      exact(r, ["target", "before", "after"]);
      need(Object.values(r).every(nonempty) && r.before !== r.after);
    }
  }
}

function checkPlan(p: unknown, deliveryCount: number): asserts p is Selection {
  exact(p, ["revision", "review_set_id", "namespace", "evaluator_profile", "assessment_cutoff", "evaluation_time",
    "included_delivery_count", "inventory_state", "verifier_capabilities", "previous_report_sha256", "requirements", "authority_policy"],
    ["revision_basis_digest"]);
  ids(p, "review_set_id", "namespace");
  need(Number.isSafeInteger(p.revision) && p.revision >= 1 && [v1, v2].includes(p.evaluator_profile));
  need(Number.isSafeInteger(p.included_delivery_count) && p.included_delivery_count >= 0
    && p.included_delivery_count <= deliveryCount);
  need(instant(p.assessment_cutoff) <= instant(p.evaluation_time));
  need(["closed", "partial", "unavailable"].includes(p.inventory_state));
  need(p.previous_report_sha256 === null || hex(p.previous_report_sha256));
  if (p.revision === 1) need(p.revision_basis_digest === null);
  else need(p.revision_basis_digest == null || hex(p.revision_basis_digest));

  const reqs = p.requirements;
  need(Array.isArray(reqs) && reqs.length >= 1 && reqs.length <= 64);
  const names = new Set<string>(), pairs = new Set<string>(), subjects = new Set<string>();
  for (const r of reqs) {
    exact(r, ["requirement_id", "operation_id", "record_kind", "expected_context", "obligation"], ["due_at", "waiver_digest"]);
    ids(r, "requirement_id", "operation_id");
    need(kind(r.record_kind));
    const c = r.expected_context;
    checkContext(c);
    names.add(r.requirement_id);
    pairs.add(JSON.stringify([r.operation_id, r.record_kind]));
    subjects.add(subject(r.record_kind, c));
    need(["required", "waived_by_receiver", "undetermined"].includes(r.obligation));
    if ("due_at" in r || r.obligation === "required") instant(r.due_at);
    need(r.obligation === "waived_by_receiver" ? hex(r.waiver_digest) : !("waiver_digest" in r));
  }
  need([names, pairs, subjects].every(set => set.size === reqs.length));
  exact(p.verifier_capabilities, ["enabled_algorithms"]);
  const policy = p.authority_policy;
  exact(policy, ["policy_id", "verification_keys", "grants", "algorithm_cutover"]);
  ids(policy, "policy_id");
  verifier(p as Selection);
  exact(policy.algorithm_cutover, ["admission_pq_required_from", "post_execution_pq_required_from"]);
  for (const value of Object.values(policy.algorithm_cutover)) if (value !== null) instant(value);
  const keys = new Map<string, string>(policy.verification_keys.map((k: AgileVerificationKey) => [k.key_sha256, k.alg]));
  need(Array.isArray(policy.grants) && policy.grants.length <= 64);
  const grants = new Set<string>();
  for (const g of policy.grants) {
    exact(g, ["grant_id", "issuer_id", "role", "record_kind", "key_sha256", "allowed_algorithms", "operation_ids",
      "valid_from", "valid_until"]);
    ids(g, "grant_id", "issuer_id", "role");
    need(kind(g.record_kind) && keys.has(g.key_sha256) && same(g.allowed_algorithms, [keys.get(g.key_sha256)]));
    need(Array.isArray(g.operation_ids) && g.operation_ids.length >= 1 && g.operation_ids.length <= 64 &&
      new Set(g.operation_ids).size === g.operation_ids.length);
    for (const id of g.operation_ids) ids({ id }, "id");
    need(instant(g.valid_from) < instant(g.valid_until) && !grants.has(g.grant_id));
    grants.add(g.grant_id);
  }
}

function amount(value: unknown): string {
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return String(value);
  need(typeof value === "string" && /^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?![\s\S])/.test(value));
  return value;
}

function limitsValid(c: unknown, effective = false) {
  need(isObject(c) && (!effective || Object.keys(c).length > 0) && !("max_amount_usd" in c) && !("resource" in c));
  if ("max_amount" in c) {
    need(isObject(c.max_amount) && typeof c.max_amount.currency === "string" && /^[A-Z]{3}(?![\s\S])/.test(c.max_amount.currency));
    amount(c.max_amount.value);
  }
  if ("tool_allowlist" in c) need(Array.isArray(c.tool_allowlist) && c.tool_allowlist.every(nonempty));
  optionalStrings(c, "target_resource");
  if ("approval" in c) {
    strings(c.approval, "mode");
    optionalStrings(c.approval, "policy_ref");
  }
  if ("expires_at" in c) instant(c.expires_at);
}
function strings(obj: unknown, ...fields: string[]) {
  need(isObject(obj) && fields.every(k => nonempty(obj[k])));
}
function descriptor(obj: unknown) {
  need(isObject(obj) && obj.alg === "sha-256" && hex(obj.value));
}

function optionalStrings(obj: unknown, ...fields: string[]): asserts obj is ObjectValue {
  need(isObject(obj) && fields.every(k => !(k in obj) || nonempty(obj[k])));
}
function checkAction(obj: ObjectValue) {
  optionalStrings(obj, "a2a_context_id", "a2a_task_id");
  if ("action_binding" in obj) {
    const binding = obj.action_binding;
    optionalStrings(binding, "canonicalization", "preimage_profile", "uri");
    const required: Record<string, string> = { canonical_request_digest: "canonicalization",
      profile_defined_digest: "preimage_profile", external_reference: "uri" };
    need(typeof binding.type === "string" && Object.hasOwn(required, binding.type) && required[binding.type]! in binding);
    descriptor(binding.digest);
  }
}
function checkReason(obj: ObjectValue) {
  optionalStrings(obj, "human_readable_summary", "source_status_ref", "source_evidence_ref");
  if ("reason_visibility" in obj) need(["disclosed", "opaque", "withheld"].includes(obj.reason_visibility));
  if ("reason_withheld" in obj) {
    need(typeof obj.reason_withheld === "boolean");
    need(!obj.reason_withheld || ["opaque", "withheld"].includes(obj.reason_visibility));
  }
}

function checkAttenuationPath(path: string) {
  need(path.startsWith("/"));
  const [root, ...segments] = path.slice(1).split("/");
  need(root && ["approval", "constraints", "runtime", "target", "tools"].includes(root));
  need(!/[\x00-\x1f\x7f\u2028\u2029]|~(?![01])/.test(path));
  // Neither JSON Pointer escape can decode to a character in these names.
  need(segments.every(s => !["", ".", "..", "__proto__", "prototype", "constructor"].includes(s)));
}

function checkReceipt(r: unknown): asserts r is ObjectValue {
  need(isObject(r) && kind(r.receipt_type) && nonempty(r.receipt_id) &&
    r.version === "vate-0.3" && r.profile === "VATE-AL2-Verifier-Admission-v0.3");
  if ("proof" in r) {
    optionalStrings(r.proof, "alg", "kid", "signature_ref");
    if ("format" in r.proof) need(["detached_jws", "jwt", "vc_proof", "external", "none"].includes(r.proof.format));
  }
  const issue = instant(r.issued_at);
  if (r.receipt_type === "post_execution") {
    strings(r.issuer, "id", "role");
    optionalStrings(r.issuer, "key_id");
    need(["runtime", "agent", "verifier", "broker"].includes(r.issuer.role));
    const { admission: link, execution: e, result } = r;
    strings(link, "receipt_id", "uri");
    need(["allow", "attenuate"].includes(link.decision));
    descriptor(link.digest);
    strings(e, "transaction_id", "runtime");
    checkAction(e);
    need(profileHash(e.effective_request_hash) && instant(e.started_at) <= instant(e.finished_at) && instant(e.finished_at) <= issue);
    need(["success", "partial_success", "failed", "cancelled"].includes(result.outcome) && profileHash(result.output_hash));
    need(isObject(result) && Array.isArray(result.side_effects) && (!("error" in result) || isObject(result.error)));
    for (const effect of result.side_effects) optionalStrings(effect, "tool", "tool_id", "name");
    need(Array.isArray(result.policy_violations) &&
      result.policy_violations.every((v: unknown) => nonempty(v) && /^[a-z][a-z0-9_]*(?![\s\S])/.test(v)));
    return;
  }
  need(issue <= instant(r.expires_at));
  strings(r.verifier, "id");
  optionalStrings(r.verifier, "key_id");
  strings(r.subject, "principal", "actor", "runtime");
  strings(r.request, "request_id", "transaction_id", "action");
  checkAction(r.request);
  need(profileHash(r.request.input_hash));
  if ("constraints" in r.request) limitsValid(r.request.constraints);
  strings(r.policy, "policy_id", "policy_version", "policy_ref");
  if ("policy_snapshot" in r.policy) {
    const snapshot = r.policy.policy_snapshot;
    strings(snapshot, "uri", "media_type");
    descriptor(snapshot.digest);
  }
  need(Array.isArray(r.evidence));
  for (const item of r.evidence) {
    strings(item, "type", "uri");
    need(Object.hasOwn(REQUEST_BINDING_EVIDENCE_HINTS, item.type));
    if ("protocol_hint" in item) need(REQUEST_BINDING_EVIDENCE_HINTS[item.type]!.includes(item.protocol_hint));
    descriptor(item.digest);
    strings(item.verification, "method");
    optionalStrings(item.verification, "status_result", "failure_reason");
    need(["verified", "failed", "unknown", "stale", "unavailable"].includes(item.verification.result));
    instant(item.verification.checked_at);
  }
  checkReason(r.decision);
  need(["allow", "deny", "attenuate"].includes(r.decision.outcome));
  need(Array.isArray(r.decision.reason_codes) && r.decision.reason_codes.every(nonempty));
  need(("attenuation" in r) === (r.decision.outcome === "attenuate"));
  if ("attenuation" in r) {
    const a = r.attenuation;
    need(["narrow", "deny_if_not_accepted", "require_new_permit"].includes(a.mode));
    need(typeof a.require_new_permit === "boolean" && (a.mode !== "require_new_permit" || a.require_new_permit));
    need(profileHash(a.original_request_hash) && profileHash(a.effective_request_hash));
    need(a.effective_request_hash !== a.original_request_hash);
    limitsValid(a.effective_constraints, true);
    need(Array.isArray(a.changes) && a.changes.length);
    for (const c of a.changes) {
      strings(c, "path", "reason_code");
      checkReason(c);
      need(r.decision.reason_codes.includes(c.reason_code));
      need(["add", "replace", "remove"].includes(c.op));
      checkAttenuationPath(c.path);
    }
  }
}

function domain(v: JsonValue, depth = 0): void {
  if (typeof v === "string") {
    assertUnicode(v);
  } else if (v !== null && typeof v === "object") {
    need(depth < 64);
    for (const [k, item] of Object.entries(v)) {
      domain(k, depth + 1);
      domain(item, depth + 1);
    }
  }
}

function validate(bundle: unknown) {
  const copy = bundle instanceof Uint8Array ? parseRequestBindingJson(bundle) : copyBindingJson(bundle);
  domain(copy);
  const input: unknown = copy;
  exact(input, ["schema_version", "receiver_id", "objects", "deliveries", "prior_saved_reports", "current_revision"]);
  need(input.schema_version === RECIPIENT_WORKFLOW);
  ids(input, "receiver_id");
  need(Array.isArray(input.deliveries) && input.deliveries.length <= 256);
  checkPlan(input.current_revision, input.deliveries.length);
  need(Array.isArray(input.prior_saved_reports) && input.prior_saved_reports.length <= 63);
  for (const saved of input.prior_saved_reports) checkPlan(saved.selection_snapshot, input.deliveries.length);
  const receipts = new Map<string, ObjectValue>();
  need(isObject(input.objects));
  for (const [key, text] of Object.entries(input.objects)) {
    need(hex(key) && typeof text === "string" && sha256Hex(encode(text)) === key);
  }
  const events = new Set<string>(), slots = new Map<string, string>();
  for (const d of input.deliveries) {
    exact(d, ["event_id", "entry_id", "operation_id", "received_at", "record_kind", "payload_sha256", "proof_sha256"]);
    ids(d, "event_id", "entry_id", "operation_id");
    need(!events.has(d.event_id) && kind(d.record_kind));
    events.add(d.event_id);
    need(hex(d.payload_sha256) && Object.hasOwn(input.objects, d.payload_sha256));
    need(d.proof_sha256 === null || hex(d.proof_sha256) && Object.hasOwn(input.objects, d.proof_sha256));
    if (!receipts.has(d.payload_sha256)) {
      const bytes = encode(input.objects[d.payload_sha256]);
      const receipt: unknown = parseAgileJson(bytes);
      checkReceipt(receipt);
      receipts.set(d.payload_sha256, receipt);
    }
    const r = receipts.get(d.payload_sha256)!;
    need(r.receipt_type === d.record_kind && (d.received_at === null || instant(r.issued_at) <= instant(d.received_at)));
    const slot = JSON.stringify([d.entry_id, d.record_kind]);
    const identity = JSON.stringify([d.operation_id, d.payload_sha256, d.proof_sha256]);
    need(!slots.has(slot) || slots.get(slot) === identity);
    slots.set(slot, identity);
  }
  return { input: input as Archive, receipts };
}

function authority(plan: Selection, sig: AgileSignatureResult, operation: string, r?: ObjectValue): Row["issuer_authority"] {
  if (!r || sig.status !== "verified") return { status: "not_assessed", reason: "SIGNATURE_NOT_VERIFIED" };
  const issue = instant(r.issued_at), now = instant(plan.evaluation_time), policy = plan.authority_policy;
  const admission = r.receipt_type === "admission";
  const cut = admission ? policy.algorithm_cutover.admission_pq_required_from : policy.algorithm_cutover.post_execution_pq_required_from;
  if (sig.claimed_alg === "ES256" && cut !== null && issue >= instant(cut)) return { status: "denied", reason: "ALG_NOT_ALLOWED" };
  const id = admission ? r.verifier.id : r.issuer.id, role = admission ? "verifier" : r.issuer.role;
  const grant = policy.grants.find(g => g.issuer_id === id && g.role === role && g.record_kind === r.receipt_type &&
    g.key_sha256 === sig.key_sha256 && g.allowed_algorithms.some(a => a === sig.claimed_alg) && g.operation_ids.includes(operation)
    && instant(g.valid_from) <= issue && issue <= now && now < instant(g.valid_until));
  return grant ? { status: "authorized_under_policy", reason: "AUTHORIZED_GRANT", grant_id: grant.grant_id }
    : { status: "denied", reason: "NO_MATCHING_GRANT" };
}

function checkRecord(checker: JcsAgileVerifier, input: Archive, receipts: Map<string, ObjectValue>,
                     plan: Selection, req: Requirement, event?: Delivery) {
  const receipt = event && receipts.get(event.payload_sha256);
  const signature = checker.verify({
    source: event ? encode(input.objects[event.payload_sha256]!) : null,
    proof: event?.proof_sha256 == null ? null : encode(input.objects[event.proof_sha256]!),
    expectedType: "urn:vate:jcs-detached-v2:" + req.record_kind,
  });
  return { event, receipt, signature, issuer_authority: authority(plan, signature, req.operation_id, receipt) };
}

type CheckedRecord = ReturnType<typeof checkRecord>;
type Parents = Map<string, CheckedRecord>;
const trusted = (r: CheckedRecord) => r.signature.status === "verified" && r.issuer_authority.status === "authorized_under_policy";

function handoff(f: Context["handoff_predecessor"]) {
  if (f) {
    if (f.slot_state !== "unclaimed") return "PREDECESSOR_ALREADY_ACCEPTED";
    const expired = f.clock_write_committed && f.persisted_clock_high !== null &&
      instant(f.persisted_clock_high) > instant(f.effective_expires_at);
    if (f.unmanaged_external_route_possible || !f.all_intake_routes_closed_or_governed ||
        !(expired || f.explicit_generation_excluded)) return "UNSAFE_PREDECESSOR_HANDOFF";
  }
  return null;
}

function lineageIndex(plan: Selection, visible: Delivery[], parents: Parents) {
  const posted = new Set(visible.filter(e => e.record_kind === "post_execution").map(e => e.operation_id));
  const admissions = new Map<string, Requirement>(), edges = new Map<string, string[]>();
  for (const req of plan.requirements) {
    const { operation_id: op, expected_context: { reauthorization_lineage: line } } = req;
    if (req.record_kind === "admission") admissions.set(op, req);
    if (line) edges.set(op, [...(edges.get(op) ?? []), line.held_operation_id]);
  }
  // Admission and post rows can each contribute an edge, even under a waiver.
  const active = new Set<string>(), cyclic = new Map<string, boolean>();
  function reachesCycle(op: string): boolean {
    if (active.has(op)) return true;
    if (!cyclic.has(op)) {
      active.add(op);
      cyclic.set(op, (edges.get(op) ?? []).some(reachesCycle));
      active.delete(op);
    }
    return cyclic.get(op)!;
  }
  function valid(op: string, a: ObjectValue, line: NonNullable<Context["reauthorization_lineage"]>) {
    const previous = line.held_operation_id, held = parents.get(previous), req = admissions.get(previous);
    const prior = held?.receipt;
    if (previous === op || reachesCycle(op) || posted.has(previous) || !req || !held || !prior || !trusted(held)) return false;
    const permit = (e: ObjectValue) => e.type === "mission_permit" && e.digest.value === line.fresh_permit_digest;
    return admissionReason(prior, req.expected_context, false) === "ADMISSION_HELD_FOR_NEW_PERMIT" &&
      instant(prior.issued_at) <= instant(a.issued_at) && !prior.evidence.some(permit) &&
      a.evidence.some((e: ObjectValue) => permit(e) && e.verification.result === "verified" &&
        instant(e.verification.checked_at) <= instant(a.issued_at));
  }
  return { parents, admissions, valid };
}

function admissionReason(a: ObjectValue, ctx: Context, post: boolean) {
  const { request, attenuation: att } = a;
  if (request.transaction_id !== ctx.transaction_id) return "TRANSACTION_ID_MISMATCH";
  if (a.subject.runtime !== ctx.runtime) return "RUNTIME_MISMATCH";
  if (request.action !== ctx.action) return "ACTION_MISMATCH";
  if (request.input_hash !== ctx.original_request_hash || (att && att.original_request_hash !== ctx.original_request_hash))
    return "ORIGINAL_REQUEST_HASH_MISMATCH";
  if (a.decision.outcome === "deny") return post ? "POST_EXEC_ADMISSION_DENIED" : "ADMISSION_DENIED";
  if (att?.require_new_permit) return post ? "POST_EXEC_ADMISSION_DENIED" : "ADMISSION_HELD_FOR_NEW_PERMIT";
  if (ctx.expected_admission_outcome === "hold_for_new_permit") return "ADMISSION_OUTCOME_MISMATCH";
  if (att?.mode === "deny_if_not_accepted" && ctx.caller_accepted_effective_request_hash !== att.effective_request_hash)
    return "CALLER_ACCEPTANCE_MISSING";
  return null;
}

function withinLimits(limits: ObjectValue, effects: ObjectValue[]) {
  const { max_amount: cap, tool_allowlist: tools } = limits;
  const payments: string[] = [];
  for (const effect of effects) {
    if (cap && "amount" in effect) {
      if (!isObject(effect.amount) || effect.amount.currency !== cap.currency) return false;
      try { payments.push(amount(effect.amount.value)); } catch { return false; }
    }
    if (tools && ["tool", "tool_id", "name"].some(k => k in effect && !tools.includes(effect[k]))) return false;
  }
  if (!cap) return true;
  // Accumulate decimal columns, so a long fractional part never rounds a payment.
  const limit = amount(cap.value);
  const scale = (v: string) => v.includes(".") ? v.length - v.indexOf(".") - 1 : 0;
  const places = payments.reduce((n, v) => Math.max(n, scale(v)), scale(limit));
  const columns = new Int32Array(places + limit.split(".")[0]!.length);
  function add(v: string, sign: number) {
    let col = places - scale(v);
    for (let i = v.length - 1; i >= 0; i--) {
      if (v[i] === ".") continue;
      if (col >= columns.length) return false;
      columns[col] = columns[col]! + sign * (v.charCodeAt(i) - 48);
      col++;
    }
    return true;
  }
  add(limit, 1);
  for (const payment of payments) if (!add(payment, -1)) return false;
  let carry = 0;
  for (const column of columns) carry = Math.floor((carry + column) / 10);
  return carry >= 0;
}

function satisfied(rules: Rules | undefined, effects: ObjectValue[]) {
  if (!rules) return true;
  const observed = new Set<string>();
  const key = (item: ObjectValue) => JSON.stringify([item.target, item.before, item.after]);
  for (const effect of effects) {
    if (!("state_transitions" in effect)) continue;
    if (!Array.isArray(effect.state_transitions)) return false;
    for (const t of effect.state_transitions) {
      if (!isObject(t) || !["target", "before", "after"].every(k => typeof t[k] === "string")) return false;
      observed.add(key(t));
    }
  }
  return rules.required_state_transitions.every(t => observed.has(key(t)));
}

function postReason(a: ObjectValue, post: ObjectValue, ...ruleSets: (Rules | undefined)[]) {
  const { admission: link, execution: e, result } = post;
  if (link.receipt_id !== a.receipt_id) return "POST_EXEC_ADMISSION_ID_MISMATCH";
  if (link.digest.value !== hash(a)) return "POST_EXEC_ADMISSION_DIGEST_MISMATCH";
  if (link.decision !== a.decision.outcome) return "POST_EXEC_ADMISSION_DECISION_MISMATCH";
  if (e.transaction_id !== a.request.transaction_id) return "POST_EXEC_TRANSACTION_MISMATCH";
  if (e.runtime !== a.subject.runtime) return "POST_EXEC_RUNTIME_MISMATCH";
  if (e.effective_request_hash !== (a.attenuation?.effective_request_hash ?? a.request.input_hash))
    return "POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH";
  const limits = a.attenuation?.effective_constraints ?? a.request.constraints ?? {};
  if (instant(e.started_at) < instant(a.issued_at)) return "POST_EXEC_OUTSIDE_ADMISSION_WINDOW";
  if (instant(e.finished_at) > instant(a.expires_at) || (limits.expires_at && instant(e.finished_at) > instant(limits.expires_at)))
    return "POST_EXEC_ADMISSION_EXPIRED";
  if (result.policy_violations.length) return "POST_EXEC_POLICY_VIOLATIONS";
  if (!withinLimits(limits, result.side_effects)) return "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED";
  if (!ruleSets.every(rules => satisfied(rules, result.side_effects))) return "POST_EXEC_DERIVED_EFFECT_UNSATISFIED";
  return null;
}

function link(req: Requirement, record: CheckedRecord, lineage: ReturnType<typeof lineageIndex>): [Row["receipt_linkage"], string] {
  const { operation_id: op, expected_context: ctx } = req;
  const fence = req.obligation !== "waived_by_receiver" && handoff(ctx.handoff_predecessor);
  if (fence) return ["mismatch", fence];
  if (!record.receipt) return ["not_assessed", "NO_SELECTED_RECORD"];
  const post = req.record_kind === "post_execution";
  const parent = post ? lineage.parents.get(op) : record;
  if (!parent?.receipt) return ["not_assessed", "MISSING_ADMISSION_FOR_LINKAGE"];
  const a = parent.receipt, parentReq = lineage.admissions.get(op)!, base = parentReq.expected_context;
  const inherited = post && parentReq.obligation !== "waived_by_receiver" && handoff(base.handoff_predecessor);
  if (inherited) return ["mismatch", inherited];
  for (const context of post ? [ctx, base] : [ctx]) {
    const line = context.reauthorization_lineage;
    if (line && !lineage.valid(op, a, line)) return ["mismatch", "INVALID_REAUTHORIZATION_LINEAGE"];
  }
  let reason: string | null;
  if (!post) {
    reason = admissionReason(a, ctx, false);
    if (reason === "ADMISSION_HELD_FOR_NEW_PERMIT")
      return ctx.expected_admission_outcome === "hold_for_new_permit" ? ["matched", reason] : ["mismatch", "ADMISSION_OUTCOME_MISMATCH"];
  } else {
    if (!trusted(parent)) return ["not_assessed", "UNVERIFIED_ADMISSION_FOR_LINKAGE"];
    reason = admissionReason(a, base, true) ?? admissionReason(a, { ...base, ...ctx }, true) ??
      postReason(a, record.receipt, base.expected_effect_rules, ctx.expected_effect_rules);
  }
  return reason ? ["mismatch", reason] : ["matched", "LINKAGE_MATCHED"];
}

function primary(r: Omit<Row, "primary_reason">) {
  if (r.receipt_linkage === "mismatch" || r.linkage_reason === "UNVERIFIED_ADMISSION_FOR_LINKAGE") return r.linkage_reason;
  if (r.event_id !== null) {
    if (r.signature.status !== "verified") return r.signature.reason;
    if (r.issuer_authority.status !== "authorized_under_policy") return r.issuer_authority.reason;
  }
  if (r.linkage_reason === "MISSING_ADMISSION_FOR_LINKAGE") return r.linkage_reason;
  if (r.timeliness === "late") return "RECORD_LATE";
  return r.record_coverage === "present" ? r.linkage_reason : r.coverage_reason;
}

function coverage(plan: Selection, req: Requirement, count: number, unknown: boolean, entry?: Delivery): Coverage {
  const unresolved = (coverage_reason: string, timeliness: Coverage["timeliness"] = "not_assessed"): Coverage =>
    ({ record_coverage: "unresolved", timeliness, coverage_reason });
  if (req.obligation === "waived_by_receiver")
    return { record_coverage: "waived_by_receiver", timeliness: "not_applicable", coverage_reason: "RECEIVER_WAIVER" };
  if (req.obligation === "undetermined") return unresolved("OBLIGATION_UNDETERMINED");
  if (count > 1) return unresolved("AMBIGUOUS_CANDIDATES");
  if (unknown) return unresolved("UNKNOWN_ARRIVAL_TIME");
  const due = instant(req.due_at);
  const timeliness = entry ? (instant(entry.received_at) <= due ? "on_time" : "late") : "not_assessed";
  if (plan.inventory_state !== "closed") return unresolved("INVENTORY_NOT_CLOSED", timeliness);
  if (entry) return { record_coverage: "present", timeliness, coverage_reason: "RECORD_PRESENT" };
  if (instant(plan.assessment_cutoff) <= due)
    return { record_coverage: "pending", timeliness: "pending", coverage_reason: "DUE_TIME_NOT_PASSED" };
  return { record_coverage: "missing", timeliness: "missing", coverage_reason: "REQUIRED_RECORD_MISSING" };
}

function disposition(rows: Row[]): Disposition {
  if (rows.some(r => transfers.includes(r.linkage_reason))) return "handoff_or_lineage_unsatisfied";
  if (rows.some(r => r.receipt_linkage === "mismatch")) return "receipt_or_effect_mismatch";
  if (rows.some(r => r.linkage_reason === "UNVERIFIED_ADMISSION_FOR_LINKAGE"
      || (r.event_id !== null && r.issuer_authority.status !== "authorized_under_policy")))
    return "signature_or_authority_unsatisfied";
  if (rows.some(r => r.record_coverage === "missing" || r.record_coverage === "unresolved" || r.timeliness === "late"
      || r.linkage_reason === "MISSING_ADMISSION_FOR_LINKAGE")) return "missing_or_ambiguous_records";
  return rows.some(r => r.record_coverage === "pending") ? "awaiting_records" : "all_selected_checks_satisfied";
}

function revisionFault(p: Selection, previous: Report | null, count: number) {
  const old = previous?.selection_snapshot;
  if (p.revision !== count + 1 || p.previous_report_sha256 !== (previous ? recipientWorkflowReportSha256(previous) : null)
      || (old && (old.review_set_id !== p.review_set_id || old.namespace !== p.namespace)))
    return "PREVIOUS_REPORT_CHAIN_BROKEN";
  if (old) {
    if (!p.revision_basis_digest) return "REVISION_BASIS_REQUIRED";
    if (instant(p.assessment_cutoff) < instant(old.assessment_cutoff)) return "REVISION_CUTOFF_REGRESSED";
    if (instant(p.evaluation_time) < instant(old.evaluation_time)) return "REVISION_EVALUATION_TIME_REGRESSED";
    if (p.included_delivery_count < old.included_delivery_count) return "REVISION_DELIVERY_COUNT_REGRESSED";
    if (old.requirements.some(r => !p.requirements.some(n => n.requirement_id === r.requirement_id
      && n.operation_id === r.operation_id && n.record_kind === r.record_kind && same(n.expected_context, r.expected_context))))
      return "REQUIREMENT_REMOVED";
  }
  return null;
}

function evaluate({ input, receipts }: ReturnType<typeof validate>, p: Selection,
                  previous: Report | null, count: number, fault: string | null): Report {
  const cutoff = instant(p.assessment_cutoff);
  const visible = [], undated: [string, string][] = [], candidates = new Map<string, Map<string, Delivery>>();
  const prefix = input.deliveries.slice(0, p.included_delivery_count);
  for (const event of prefix) {
    if (event.received_at !== null && instant(event.received_at) > cutoff) continue;
    visible.push(event);
    const key = JSON.stringify([event.operation_id, event.record_kind]);
    if (event.received_at === null) {
      undated.push([key, event.entry_id]);
      continue;
    }
    const entries = candidates.get(key) ?? new Map<string, Delivery>();
    const prior = entries.get(event.entry_id);
    if (!prior || instant(event.received_at) < instant(prior.received_at)) entries.set(event.entry_id, event);
    candidates.set(key, entries);
  }
  const unknown = new Set<string>();
  for (const [key, entry] of undated) if (!candidates.get(key)?.has(entry)) unknown.add(key);
  const checker = verifier(p);
  const parents: Parents = new Map();
  const selected = p.requirements.map(req => {
    const key = JSON.stringify([req.operation_id, req.record_kind]);
    const entries = candidates.get(key);
    const entry = entries?.size === 1 && !unknown.has(key) ? entries.values().next().value : undefined;
    const candidate = checkRecord(checker, input, receipts, p, req, entry);
    if (entry && req.record_kind === "admission") parents.set(req.operation_id, candidate);
    const record = req.obligation === "waived_by_receiver" ? checkRecord(checker, input, receipts, p, req) : candidate;
    return { req, record, state: coverage(p, req, entries?.size ?? 0, unknown.has(key), entry) };
  });
  const lineage = lineageIndex(p, visible, parents);
  const rows: Row[] = selected.map(({ req, record, state }) => {
    const [receipt_linkage, linkage_reason] = link(req, record, lineage);
    const row = { ...state, requirement_id: req.requirement_id, event_id: record.event?.event_id ?? null,
      signature: record.signature, issuer_authority: record.issuer_authority, receipt_linkage, linkage_reason };
    return { ...row, primary_reason: primary(row) };
  });
  const old = previous?.selection_snapshot;
  return {
    schema_version: assessment, receiver_id: input.receiver_id,
    // Return ordinary JSON objects after the strict parser has checked all member names.
    selection_snapshot: JSON.parse(JSON.stringify(p)), selection_sha256: hash(p),
    delivery_prefix_sha256: hash(prefix), inventory_sha256: hash(visible),
    archive_integrity: { ok: !fault, reason: fault ?? "VERIFIED" },
    history_summary: {
      preserved_report_count: count, previous_disposition: previous?.review_disposition ?? null,
      evaluator_changed_from_previous: !!old && old.evaluator_profile !== p.evaluator_profile,
      policy_changed_from_previous: !!old && !same(old.authority_policy, p.authority_policy),
    },
    requirements: rows, review_disposition: fault ? "historical_integrity_failed" : disposition(rows),
  };
}

/** Replay every retained report against its own selection, log prefix and cutoff. */
export function assessRecipientWorkflow(bundle: unknown): RecipientWorkflowAssessment {
  let archive: ReturnType<typeof validate>;
  try { archive = validate(bundle); }
  catch { throw new TypeError("SCHEMA_INVALID"); }
  let previous: Report | null = null, count = 0, fault: string | null = null;
  for (const saved of archive.input.prior_saved_reports) {
    const plan = saved.selection_snapshot;
    fault = revisionFault(plan, previous, count);
    if (fault) break;
    if (!same(saved, evaluate(archive, plan, previous, count, null))) {
      fault = "HISTORICAL_REPORT_TAMPERED";
      break;
    }
    previous = saved;
    count++;
  }
  const plan = archive.input.current_revision;
  return evaluate(archive, plan, previous, count, fault ?? revisionFault(plan, previous, count));
}

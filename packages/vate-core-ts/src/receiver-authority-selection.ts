import { isUint8Array } from "node:util/types";
import { exact, hex, isObject, same, timestamp, type ObjectValue } from "./binding-support.js";
import { sha256Hex } from "./digest.js";
import { canonicalizeJcsJson } from "./jcs.js";
import {
  JCS_ES256_PROFILE, JcsEs256Verifier, type JcsEs256SignatureResult, type JcsEs256VerificationKey,
} from "./jcs-es256.js";
import { stableJsonBytes } from "./json.js";
import { copyBindingJson, parseRequestBindingJson } from "./request-binding-json.js";
import type { JsonValue } from "./types.js";

const contract = "vate-receiver-authority-selection-v1";
const assessment = "vate-receiver-authority-selection-assessment-v1";
const v1 = "vate-receiver-eval-v1", v2 = "vate-receiver-eval-v2";
type Kind = "admission" | "post_execution";
type Context = { transaction_id: string; runtime: string; action_binding_digest: string };
interface Requirement {
  requirement_id: string;
  operation_id: string;
  record_kind: Kind;
  expected_context: Context & { action: string; expected_effective_request_hash: string };
  obligation: "required" | "waived_by_receiver" | "undetermined";
  due_at?: string;
  waiver_digest?: string;
}
interface Grant extends Context {
  grant_id: string;
  issuer_id: string;
  role: string;
  record_kind: Kind;
  key_sha256: string;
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
  authority_policy: { policy_id: string; verification_keys: JcsEs256VerificationKey[]; grants: Grant[] };
}
interface Delivery {
  event_id: string;
  entry_id: string;
  received_at: string | null;
  record_slot: Kind;
  payload_sha256: string;
  proof_jws: string | null;
  sender_hint?: { claimed_issuer_id?: string; claimed_spki_der_base64?: string; candidate_requirement_id?: string };
}
export interface ReceiverAuthoritySelectionInput {
  schema_version: typeof contract;
  receiver_id: string;
  objects: Record<string, string>;
  deliveries: Delivery[];
  prior_saved_reports: ReceiverAuthoritySelectionAssessment[];
  current_revision: Selection;
}
type Disposition = "historical_archive_integrity_failed" | "linkage_or_constraint_mismatch"
  | "signature_or_authority_unsatisfied" | "missing_or_ambiguous_records" | "awaiting_records"
  | "all_selected_checks_satisfied";
interface Coverage {
  record_coverage: "present" | "pending" | "missing" | "unresolved" | "waived_by_receiver";
  timeliness: "on_time" | "late" | "pending" | "missing" | "not_applicable" | "not_assessed";
  coverage_reason: string;
}
interface Row extends Coverage {
  requirement_id: string;
  event_id: string | null;
  signature: JcsEs256SignatureResult;
  issuer_authority: { status: "not_assessed" | "authorized_under_policy" | "denied"; reason: string };
  receipt_linkage: "matched" | "mismatch" | "not_assessed";
  linkage_reason: string;
}
export interface ReceiverAuthoritySelectionAssessment {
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

type Report = ReceiverAuthoritySelectionAssessment;
type Archive = ReceiverAuthoritySelectionInput;
const encode = (s: string) => new Uint8Array(new TextEncoder().encode(s));
const hash = (value: unknown) => sha256Hex(stableJsonBytes(value as JsonValue));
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
  return new JcsEs256Verifier({ expectedProfile: JCS_ES256_PROFILE, verificationKeys: plan.authority_policy.verification_keys });
}

function checkPlan(p: unknown, deliveryCount: number): asserts p is Selection {
  exact(p, ["revision", "review_set_id", "namespace", "evaluator_profile", "assessment_cutoff", "evaluation_time",
    "included_delivery_count", "inventory_state", "previous_report_sha256", "requirements", "authority_policy"],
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
    exact(c, ["transaction_id", "runtime", "action", "expected_effective_request_hash", "action_binding_digest"]);
    ids(c, "transaction_id", "runtime", "action");
    need(hex(c.expected_effective_request_hash) && hex(c.action_binding_digest));
    names.add(r.requirement_id);
    pairs.add(JSON.stringify([r.operation_id, r.record_kind]));
    subjects.add(subject(r.record_kind, c));
    need(["required", "waived_by_receiver", "undetermined"].includes(r.obligation));
    if ("due_at" in r || r.obligation === "required") instant(r.due_at);
    need(r.obligation === "waived_by_receiver" ? hex(r.waiver_digest) : !("waiver_digest" in r));
  }
  need([names, pairs, subjects].every(set => set.size === reqs.length));
  const policy = p.authority_policy;
  exact(policy, ["policy_id", "verification_keys", "grants"]);
  ids(policy, "policy_id");
  verifier(p as Selection);
  const keys = new Set(policy.verification_keys.map((k: JcsEs256VerificationKey) => k.key_sha256));
  need(Array.isArray(policy.grants) && policy.grants.length <= 64);
  const grants = new Set<string>();
  for (const g of policy.grants) {
    exact(g, ["grant_id", "issuer_id", "role", "record_kind", "key_sha256", "transaction_id", "runtime",
      "action_binding_digest", "valid_from", "valid_until"]);
    ids(g, "grant_id", "issuer_id", "role", "transaction_id", "runtime");
    need(kind(g.record_kind) && keys.has(g.key_sha256) && hex(g.action_binding_digest));
    need(instant(g.valid_from) < instant(g.valid_until) && !grants.has(g.grant_id));
    grants.add(g.grant_id);
  }
}

function checkReceipt(r: unknown): asserts r is ObjectValue {
  need(isObject(r) && kind(r.receipt_type));
  const common = ["receipt_type", "receipt_id", "transaction_id", "runtime", "action", "action_binding_digest",
    "issuer_id", "role", "issued_at"];
  ids(r, "receipt_id", "transaction_id", "runtime", "action", "issuer_id", "role");
  need(hex(r.action_binding_digest));
  instant(r.issued_at);
  if (r.receipt_type === "admission") {
    exact(r, [...common, "expires_at", "request", "decision"], ["attenuation"]);
    instant(r.expires_at);
    exact(r.request, ["input_hash"]);
    need(hex(r.request.input_hash));
    exact(r.decision, ["outcome"], ["require_new_permit"]);
    need(["allow", "deny", "attenuate"].includes(r.decision.outcome));
    if ("require_new_permit" in r.decision) need(typeof r.decision.require_new_permit === "boolean");
    need(("attenuation" in r) === (r.decision.outcome === "attenuate"));
    if ("attenuation" in r) {
      const a = r.attenuation;
      exact(a, ["effective_request_hash", "effective_constraints", "require_new_permit"]);
      need(hex(a.effective_request_hash) && typeof a.require_new_permit === "boolean");
      const limits = a.effective_constraints;
      exact(limits, [], ["max_amount", "allowed_tools"]);
      if ("max_amount" in limits) {
        exact(limits.max_amount, ["currency", "value"]);
        const { currency, value } = limits.max_amount;
        need(typeof currency === "string" && /^[A-Z]{3}(?![\s\S])/.test(currency) && Number.isSafeInteger(value) && value >= 0);
      }
      if ("allowed_tools" in limits) {
        need(Array.isArray(limits.allowed_tools));
        for (const tool of limits.allowed_tools) ids({ tool }, "tool");
      }
    }
  } else {
    exact(r, [...common, "admission_receipt_id", "admission_digest", "effective_request_hash", "executed_at"], ["side_effects"]);
    ids(r, "admission_receipt_id");
    need(hex(r.admission_digest) && hex(r.effective_request_hash));
    instant(r.executed_at);
    if ("side_effects" in r) {
      const e = r.side_effects;
      exact(e, [], ["currency", "reported_amount", "tool_used"]);
      if ("reported_amount" in e) need(Number.isSafeInteger(e.reported_amount) && e.reported_amount >= 0);
      for (const k of ["currency", "tool_used"]) if (k in e) ids(e, k);
    }
  }
}

function checkUnicode(value: JsonValue): void {
  // Unicode mode consumes a valid surrogate pair as a single code point.
  if (typeof value === "string") need(!/[\ud800-\udfff]/u.test(value));
  else if (Array.isArray(value)) value.forEach(checkUnicode);
  else if (value !== null && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      checkUnicode(key);
      checkUnicode(item);
    }
  }
}

function validate(bundle: unknown) {
  const wire = isUint8Array(bundle);
  const copy = wire ? parseRequestBindingJson(bundle) : copyBindingJson(bundle);
  if (!wire) checkUnicode(copy);
  const input: unknown = copy;
  exact(input, ["schema_version", "receiver_id", "objects", "deliveries", "prior_saved_reports", "current_revision"]);
  need(input.schema_version === contract);
  ids(input, "receiver_id");
  need(Array.isArray(input.deliveries) && input.deliveries.length <= 256);
  checkPlan(input.current_revision, input.deliveries.length);
  need(Array.isArray(input.prior_saved_reports) && input.prior_saved_reports.length <= 63);
  for (const saved of input.prior_saved_reports) {
    need(isObject(saved));
    checkPlan(saved.selection_snapshot, input.deliveries.length);
  }
  const receipts = new Map<string, ObjectValue>();
  need(isObject(input.objects));
  for (const [key, text] of Object.entries(input.objects)) {
    need(hex(key) && typeof text === "string");
    const source = encode(text);
    need(sha256Hex(source) === key);
    // Check integer token spelling before JCS can round a JSON number.
    const receipt = parseRequestBindingJson(source);
    canonicalizeJcsJson(source);
    checkReceipt(receipt);
    receipts.set(key, receipt);
  }
  const events = new Set<string>(), slots = new Map<string, string>();
  for (const d of input.deliveries) {
    exact(d, ["event_id", "entry_id", "received_at", "record_slot", "payload_sha256", "proof_jws"], ["sender_hint"]);
    ids(d, "event_id", "entry_id");
    need(!events.has(d.event_id) && kind(d.record_slot) && receipts.has(d.payload_sha256));
    events.add(d.event_id);
    if (d.received_at !== null) instant(d.received_at);
    need(d.proof_jws === null || typeof d.proof_jws === "string");
    const slot = JSON.stringify([d.entry_id, receipts.get(d.payload_sha256)!.receipt_type]);
    const identity = JSON.stringify([d.payload_sha256, d.proof_jws]);
    need(!slots.has(slot) || slots.get(slot) === identity);
    slots.set(slot, identity);
    if ("sender_hint" in d) {
      exact(d.sender_hint, [], ["claimed_issuer_id", "claimed_spki_der_base64", "candidate_requirement_id"]);
      need(Object.values(d.sender_hint).every(v => typeof v === "string"));
    }
  }
  return { input: input as Archive, receipts };
}

function authority(plan: Selection, sig: JcsEs256SignatureResult, r?: ObjectValue): Row["issuer_authority"] {
  if (!r || sig.status !== "verified") return { status: "not_assessed", reason: "SIGNATURE_NOT_VERIFIED" };
  const denied = (reason: string) => ({ status: "denied" as const, reason });
  const issue = instant(r.issued_at), now = instant(plan.evaluation_time);
  if (issue > now) return denied("ISSUED_AFTER_EVALUATION_TIME");
  const keys = plan.authority_policy.grants.filter(g => g.key_sha256 === sig.key_sha256 && g.issuer_id === r.issuer_id);
  if (!keys.length) return denied("KEY_NOT_GRANTED_TO_ISSUER");
  const roles = keys.filter(g => g.role === r.role && g.record_kind === r.receipt_type);
  if (!roles.length) return denied("ROLE_OR_RECORD_KIND_NOT_GRANTED");
  const scope = roles.filter(g => g.transaction_id === r.transaction_id && g.runtime === r.runtime
    && g.action_binding_digest === r.action_binding_digest);
  if (!scope.length) return denied("SCOPE_NOT_GRANTED");
  if (!scope.some(g => instant(g.valid_from) <= issue && now < instant(g.valid_until)))
    return denied("GRANT_EXPIRED_OR_NOT_YET_VALID");
  return { status: "authorized_under_policy", reason: "GRANT_MATCHED" };
}

function checkRecord(checker: JcsEs256Verifier, input: Archive, receipts: Map<string, ObjectValue>,
                     plan: Selection, kind: Kind, event?: Delivery) {
  const receipt = event && receipts.get(event.payload_sha256);
  const signature = checker.verify({
    source: event ? encode(input.objects[event.payload_sha256]!) : null,
    proof: event?.proof_jws == null ? null : encode(event.proof_jws),
    expectedType: "urn:vate:local:jcs-es256:" + kind + ":v1",
  });
  if (signature.status === "error") throw new Error(signature.reason);
  return { event, receipt, signature, issuer_authority: authority(plan, signature, receipt) };
}

type CheckedRecord = ReturnType<typeof checkRecord>;

function link(req: Requirement, plan: Selection, record: CheckedRecord, parent?: CheckedRecord):
    [Row["receipt_linkage"], string] {
  const { receipt, event } = record;
  if (!receipt) return ["not_assessed", "NO_SELECTED_RECORD"];
  const post = req.record_kind === "post_execution";
  const admission = post ? parent?.receipt : receipt;
  if (!admission) return ["not_assessed", "MISSING_ADMISSION_FOR_LINKAGE"];
  if (post && (parent?.signature.status !== "verified" || parent.issuer_authority.status !== "authorized_under_policy"))
    return ["not_assessed", "UNVERIFIED_ADMISSION_FOR_LINKAGE"];
  if (post && receipt.admission_receipt_id !== admission.receipt_id) return ["mismatch", "POST_EXEC_ADMISSION_ID_MISMATCH"];
  if (post && receipt.admission_digest !== hash(admission)) return ["mismatch", "POST_EXEC_ADMISSION_DIGEST_MISMATCH"];
  const received = event?.received_at, parentReceived = parent?.event?.received_at;
  if (instant(admission.issued_at) > instant(admission.expires_at)
      || (post && instant(receipt.executed_at) > instant(receipt.issued_at))
      || (received != null && instant(receipt.issued_at) > instant(received))
      || (post && parentReceived != null && instant(admission.issued_at) > instant(parentReceived)))
    return ["mismatch", "INVALID_RECEIPT_WINDOW"];
  const { decision, attenuation } = admission;
  if (decision.outcome === "deny" || decision.require_new_permit || attenuation?.require_new_permit)
    return ["mismatch", "ADMISSION_NOT_EXECUTABLE"];
  const ctx = req.expected_context;
  for (const k of ["transaction_id", "runtime", "action", "action_binding_digest"] as const) {
    if (receipt[k] !== admission[k] || admission[k] !== ctx[k]) return ["mismatch", k.toUpperCase() + "_MISMATCH"];
  }
  const effective = attenuation?.effective_request_hash ?? admission.request.input_hash;
  if (effective !== ctx.expected_effective_request_hash) return ["mismatch", "ADMISSION_EFFECTIVE_REQUEST_HASH_MISMATCH"];
  if (post) {
    if (receipt.effective_request_hash !== effective) return ["mismatch", "POST_EXEC_EFFECTIVE_REQUEST_HASH_MISMATCH"];
    const time = instant(receipt.executed_at);
    if (time < instant(admission.issued_at) || time > instant(admission.expires_at))
      return ["mismatch", "POST_EXEC_OUTSIDE_ADMISSION_WINDOW"];
    if (plan.evaluator_profile === v2 && attenuation) {
      const { max_amount: cap, allowed_tools: tools } = attenuation.effective_constraints;
      const effects = receipt.side_effects;
      if ((cap && (effects?.currency !== cap.currency || !(effects.reported_amount <= cap.value)))
          || (tools && !tools.includes(effects?.tool_used))) return ["mismatch", "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED"];
    }
  }
  return ["matched", "LINKAGE_MATCHED"];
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
  if (rows.some(r => r.receipt_linkage === "mismatch")) return "linkage_or_constraint_mismatch";
  if (rows.some(r => r.linkage_reason === "UNVERIFIED_ADMISSION_FOR_LINKAGE"
      || (r.event_id !== null && r.issuer_authority.status !== "authorized_under_policy")))
    return "signature_or_authority_unsatisfied";
  if (rows.some(r => r.record_coverage === "missing" || r.record_coverage === "unresolved" || r.timeliness === "late"
      || (r.record_coverage === "present" && r.receipt_linkage !== "matched"))) return "missing_or_ambiguous_records";
  return rows.some(r => r.record_coverage === "pending") ? "awaiting_records" : "all_selected_checks_satisfied";
}

function revisionFault(p: Selection, previous: Report | null, count: number) {
  const old = previous?.selection_snapshot;
  if (p.revision !== count + 1 || p.previous_report_sha256 !== (previous ? hash(previous) : null)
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
  const prefix = input.deliveries.slice(0, p.included_delivery_count).map(({ sender_hint, ...evidence }) => evidence);
  for (const event of prefix) {
    if (event.received_at !== null && instant(event.received_at) > cutoff) continue;
    visible.push(event);
    const r = receipts.get(event.payload_sha256)!;
    const key = subject(r.receipt_type, r);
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
  const parents = new Map<string, CheckedRecord>();
  const selected = p.requirements.map(req => {
    const key = subject(req.record_kind, req.expected_context);
    const entries = candidates.get(key);
    const entry = entries?.size === 1 ? entries.values().next().value : undefined;
    const waived = req.obligation === "waived_by_receiver";
    const candidate = entry && (req.record_kind === "admission" || !waived)
      ? checkRecord(checker, input, receipts, p, req.record_kind, entry) : undefined;
    if (candidate && req.record_kind === "admission") parents.set(req.operation_id, candidate);
    const record = waived || !candidate ? checkRecord(checker, input, receipts, p, req.record_kind) : candidate;
    return { req, record, state: coverage(p, req, entries?.size ?? 0, unknown.has(key), entry) };
  });
  const rows: Row[] = selected.map(({ req, record, state }) => {
    const [receipt_linkage, linkage_reason] = link(req, p, record, parents.get(req.operation_id));
    return { ...state, requirement_id: req.requirement_id, event_id: record.event?.event_id ?? null,
      signature: record.signature, issuer_authority: record.issuer_authority, receipt_linkage, linkage_reason };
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
    requirements: rows, review_disposition: fault ? "historical_archive_integrity_failed" : disposition(rows),
  };
}

/** Replay every retained report against its own selection, log prefix and cutoff. */
export function assessReceiverAuthoritySelection(bundle: unknown): ReceiverAuthoritySelectionAssessment {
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

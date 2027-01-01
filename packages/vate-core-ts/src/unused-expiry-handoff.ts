import { isUint8Array } from "node:util/types";
import { exact, hex, isObject, timestamp, type ObjectValue } from "./binding-support.js";
import { copyBindingJson, parseRequestBindingJson, RequestBindingError } from "./request-binding-json.js";

const recover = "recover_same_attempt";
const retry = "retry_fresh_permit_same_operator";
const transfer = "transfer_to_operator_b";
const proceed = {
  [recover]: "proceed_recover", [retry]: "proceed_retry", [transfer]: "proceed_transfer",
} as const;
type Kind = keyof typeof proceed;
type KeyStatus = "active" | "suspended" | "revoked";
type Outcome = "allow" | "attenuate" | "deny";
type Slot = "unclaimed" | "claimed_in_progress" | "completed_executed" | "outcome_unknown";

interface Authority {
  attempt_id: string;
  permit_id: string;
  operator_id: string;
  intent_digest: string;
  permit_expires_at: string;
  admission_expires_at: string;
  admission_outcome: Outcome | "unknown";
  should_execute: boolean;
  require_new_permit: boolean;
  runtime_key_status: KeyStatus;
}
interface Ticket {
  ticket_id: string;
  worker_generation: number;
  route_id: string;
}
export interface HandoffAttempt extends Authority {
  admission_status: "issued" | "pending_reply_lost";
  ticket_expires_at?: string;
  slot_snapshot: {
    slot_state: Slot;
    claimed_at?: string;
    persisted_clock_high: string;
    clock_write_committed: boolean;
    clock_monotonic_ok: boolean;
    peeked_at?: string;
  };
  routes: {
    route_id: string;
    governed_by_slot_clock: boolean;
    route_sealed: boolean;
    intake_closed: boolean;
    excluded_generations: number[];
    late_admission_blocked: boolean;
  }[];
  queue_entries: (Ticket & { accepted: boolean })[];
  issued_tickets?: Ticket[];
  known_issued_ticket_ids: string[];
  accounted_ticket_ids: string[];
}
export interface HandoffTarget extends Authority {
  admission_outcome: Outcome;
  offer_expires_at?: string;
  target_clock_monotonic_ok: boolean;
  target_persisted_clock_high?: string;
}
interface Recovery {
  kind: typeof recover;
  evaluated_at: string;
  target_attempt_id: string;
  target_operator_id: string;
  dispatch_route_id: string;
  worker_generation: number;
}
interface Successor {
  kind: typeof retry | typeof transfer;
  evaluated_at: string;
  target: HandoffTarget;
}
export interface UnusedExpiryHandoffInput {
  schema_version: "vate-unused-expiry-handoff-v1";
  job: { job_id: string; expected_intent_digest: string; unmanaged_external_route_possible: boolean };
  prior_attempts: HandoffAttempt[];
  transition: Recovery | Successor;
}
export type HandoffAuthorityState =
  | "clock_rollback_fault" | "snapshot_inconsistent" | "slot_claimed_in_progress" | "completed_executed"
  | "slot_outcome_unknown" | "non_executable_admission" | "fenced_unaccepted" | "application_pending_reply_lost"
  | "expired_unused_fenced" | "clock_unconfirmed" | "active_at_inclusive_boundary" | "unfenced_route_open"
  | "queued_still_executable" | "active_unclaimed";
export interface HandoffAttemptAssessment {
  attempt_id: string;
  effective_expires_at: string;
  authority_state: HandoffAuthorityState;
  cleared_for_successor: boolean;
  reason_codes: string[];
}
export interface UnusedExpiryHandoffAssessment {
  schema_version: "vate-unused-expiry-handoff-assessment-v1";
  job_id: string;
  transition_kind: Kind;
  attempt_assessments: HandoffAttemptAssessment[];
  decision: "block" | (typeof proceed)[Kind];
  should_dispatch: boolean;
  reason_codes: string[];
  recommended_next_step: "review_existing_execution" | "hold" | "dispatch";
  scope_note: "governed_slot_and_registered_attempts_only";
}

function requireValid(value: unknown): asserts value {
  if (!value) throw new TypeError("SCHEMA_INVALID");
}
function instant(value: unknown): bigint {
  const t = timestamp(value);
  requireValid(t !== null);
  return t;
}
function deadline(a: Authority & { ticket_expires_at?: string; offer_expires_at?: string }): string {
  const times = [a.permit_expires_at, a.admission_expires_at];
  if (a.ticket_expires_at !== undefined) times.push(a.ticket_expires_at);
  if (a.offer_expires_at !== undefined) times.push(a.offer_expires_at);
  return times.reduce((first, time) => instant(time) < instant(first) ? time : first);
}
function id(value: unknown): string {
  requireValid(typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9._:/-]*(?![\s\S])/.test(value));
  return value;
}
function generation(value: unknown): number {
  requireValid(typeof value === "number" && Number.isSafeInteger(value) && value >= 0);
  return value;
}
function unique(items: unknown, key: (item: unknown) => string | number): void {
  requireValid(Array.isArray(items) && new Set(items.map(key)).size === items.length);
}
function flags(obj: ObjectValue, ...keys: string[]): void {
  requireValid(keys.every(k => typeof obj[k] === "boolean"));
}

const authority = ["attempt_id", "operator_id", "permit_id", "intent_digest", "runtime_key_status",
  "permit_expires_at", "admission_expires_at", "admission_outcome", "should_execute", "require_new_permit"];

function validateAuthority(a: ObjectValue, prior: boolean): void {
  id(a.attempt_id);
  id(a.operator_id);
  id(a.permit_id);
  requireValid(hex(a.intent_digest) && ["active", "revoked", "suspended"].includes(a.runtime_key_status));
  requireValid(["allow", "attenuate", "deny"].includes(a.admission_outcome) || (prior && a.admission_outcome === "unknown"));
  flags(a, "should_execute", "require_new_permit");
  instant(a.permit_expires_at);
  instant(a.admission_expires_at);
  for (const k of ["offer_expires_at", "ticket_expires_at", "target_persisted_clock_high"])
    if (Object.hasOwn(a, k)) instant(a[k]);
}

function validateAttempt(a: unknown): string {
  exact(a, [...authority, "admission_status", "slot_snapshot", "routes", "queue_entries",
    "known_issued_ticket_ids", "accounted_ticket_ids"], ["ticket_expires_at", "issued_tickets"]);
  validateAuthority(a, true);
  requireValid(["issued", "pending_reply_lost"].includes(a.admission_status));
  const slot = a.slot_snapshot;
  exact(slot, ["slot_state", "clock_write_committed", "clock_monotonic_ok", "persisted_clock_high"], ["claimed_at", "peeked_at"]);
  flags(slot, "clock_write_committed", "clock_monotonic_ok");
  requireValid(["unclaimed", "claimed_in_progress", "completed_executed", "outcome_unknown"].includes(slot.slot_state));
  instant(slot.persisted_clock_high);
  for (const k of ["claimed_at", "peeked_at"]) if (Object.hasOwn(slot, k)) instant(slot[k]);
  unique(a.routes, route => {
    const fields = ["governed_by_slot_clock", "route_sealed", "intake_closed", "late_admission_blocked"];
    exact(route, ["route_id", "excluded_generations", ...fields]);
    flags(route, ...fields);
    unique(route.excluded_generations, generation);
    return id(route.route_id);
  });
  unique(a.known_issued_ticket_ids, id);
  unique(a.accounted_ticket_ids, id);
  const tickets = new Set<string>();
  for (const name of ["queue_entries", "issued_tickets"]) {
    if (!Object.hasOwn(a, name)) continue;
    const entries = a[name];
    requireValid(Array.isArray(entries));
    for (const q of entries) {
      const extra = name === "queue_entries" ? ["accepted"] : [];
      exact(q, ["ticket_id", "worker_generation", "route_id", ...extra]);
      flags(q, ...extra);
      id(q.route_id);
      generation(q.worker_generation);
      requireValid(!tickets.has(id(q.ticket_id)));
      tickets.add(q.ticket_id);
    }
  }
  return a.attempt_id;
}

function validate(input: unknown): asserts input is UnusedExpiryHandoffInput {
  exact(input, ["schema_version", "job", "prior_attempts", "transition"]);
  requireValid(input.schema_version === "vate-unused-expiry-handoff-v1");
  const { job, prior_attempts: prior, transition: t } = input;
  exact(job, ["job_id", "expected_intent_digest", "unmanaged_external_route_possible"]);
  id(job.job_id);
  requireValid(hex(job.expected_intent_digest));
  flags(job, "unmanaged_external_route_possible");
  unique(prior, validateAttempt);
  requireValid(prior.length && isObject(t) && [recover, retry, transfer].includes(t.kind));
  if (t.kind === recover) {
    exact(t, ["kind", "evaluated_at", "target_attempt_id", "target_operator_id", "dispatch_route_id", "worker_generation"]);
    id(t.target_attempt_id);
    id(t.target_operator_id);
    id(t.dispatch_route_id);
    generation(t.worker_generation);
    requireValid(prior.some((a: HandoffAttempt) => a.attempt_id === t.target_attempt_id));
  } else {
    exact(t, ["kind", "evaluated_at", "target"]);
    exact(t.target, [...authority, "target_clock_monotonic_ok"], ["offer_expires_at", "target_persisted_clock_high"]);
    validateAuthority(t.target, false);
    flags(t.target, "target_clock_monotonic_ok");
  }
  instant(t.evaluated_at);
}

function executable(a: Authority): boolean {
  return (a.admission_outcome === "allow" || a.admission_outcome === "attenuate") && a.should_execute && !a.require_new_permit;
}

function consistent(a: HandoffAttempt, tickets: Ticket[], high: bigint, end: bigint): boolean {
  const slot = a.slot_snapshot, claimed = slot.slot_state !== "unclaimed";
  const pending = a.admission_status === "pending_reply_lost";
  if (pending !== (a.admission_outcome === "unknown") || (claimed && !executable(a))) return false;
  if (claimed !== (slot.claimed_at !== undefined)) return false;
  if (slot.peeked_at !== undefined && (slot.clock_write_committed || instant(slot.peeked_at) < high)) return false;
  if (slot.claimed_at !== undefined) {
    const when = instant(slot.claimed_at);
    if (when > end || when > high) return false;
  }
  if (a.queue_entries.filter(q => q.accepted).length > (claimed ? 1 : 0)) return false;
  const routes = new Set(a.routes.map(r => r.route_id)), known = new Set(a.known_issued_ticket_ids);
  return (routes.size > 0 || (!pending && !executable(a))) && a.accounted_ticket_ids.every(k => known.has(k))
    && tickets.every(q => known.has(q.ticket_id) && routes.has(q.route_id));
}

function classify(a: HandoffAttempt, tickets: Ticket[], now: bigint, end: bigint): [HandoffAuthorityState, string?] {
  const s = a.slot_snapshot, high = instant(s.persisted_clock_high);
  if (!s.clock_monotonic_ok) return ["clock_rollback_fault", "CLOCK_ROLLBACK_DETECTED"];
  if (!consistent(a, tickets, high, end)) return ["snapshot_inconsistent", "SNAPSHOT_INCONSISTENT"];
  switch (s.slot_state) {
    case "claimed_in_progress": return ["slot_claimed_in_progress", "PRIOR_SLOT_CLAIMED_IN_PROGRESS"];
    case "completed_executed": return ["completed_executed", "PRIOR_ATTEMPT_EXECUTED"];
    case "outcome_unknown": return ["slot_outcome_unknown", "PRIOR_SLOT_OUTCOME_UNKNOWN"];
  }
  if (a.admission_status === "pending_reply_lost") {
    if (a.routes.every(r => r.route_sealed && r.late_admission_blocked)) return ["fenced_unaccepted"];
    return ["application_pending_reply_lost", "PRIOR_ADMISSION_REPLY_UNRESOLVED"];
  }
  if (!executable(a)) return ["non_executable_admission"];

  const excluded = new Map(a.routes.map(r => [r.route_id, new Set(r.excluded_generations)]));
  const waiting = new Set(tickets.filter(q => !excluded.get(q.route_id)!.has(q.worker_generation)).map(q => q.route_id));
  const remaining = a.routes.filter(r => !r.route_sealed && (!r.intake_closed || waiting.has(r.route_id)));
  if (!remaining.length) return ["fenced_unaccepted"];
  if (s.clock_write_committed && high > end) {
    if (remaining.every(r => r.governed_by_slot_clock)) return ["expired_unused_fenced"];
    return ["unfenced_route_open", "UNFENCED_ROUTE_REMAINS_OPEN"];
  }
  if (!s.clock_write_committed && (now > end || high > end || (s.peeked_at !== undefined && instant(s.peeked_at) > end)))
    return ["clock_unconfirmed", "CLOCK_OBSERVATION_NOT_FENCED"];
  if (high === end) return ["active_at_inclusive_boundary", "PRIOR_ATTEMPT_AT_INCLUSIVE_BOUNDARY"];
  if (a.queue_entries.length) return ["queued_still_executable", "QUEUED_ATTEMPT_STILL_EXECUTABLE"];
  return ["active_unclaimed", "PRIOR_ATTEMPT_STILL_EXECUTABLE"];
}

function assessAttempt(a: HandoffAttempt, now: bigint): HandoffAttemptAssessment {
  const expiry = deadline(a), tickets = [...a.queue_entries, ...(a.issued_tickets ?? [])];
  const [initial, reason] = classify(a, tickets, now, instant(expiry));
  let state = initial;
  const bound = new Set(tickets.map(q => q.ticket_id)), accounted = new Set(a.accounted_ticket_ids);
  const missing = a.known_issued_ticket_ids.some(k => !accounted.has(k) || !bound.has(k));
  const reasons = reason ? [reason] : [];
  const sealed = a.routes.length > 0 && a.routes.every(r => r.route_sealed);
  if (missing && !sealed) {
    const slot = a.slot_snapshot;
    if ((state === "expired_unused_fenced" || state === "fenced_unaccepted") && executable(a)
      && slot.clock_write_committed && instant(slot.persisted_clock_high) > instant(expiry)
      && a.routes.every(r => r.route_sealed || r.governed_by_slot_clock)) {
      state = "expired_unused_fenced";
    } else reasons.push("UNACCOUNTED_ISSUED_TICKET");
  }
  return {
    attempt_id: a.attempt_id, effective_expires_at: expiry, authority_state: state,
    cleared_for_successor: !reasons.length, reason_codes: reasons,
  };
}

function operatorClock(prior: HandoffAttempt[], operator: string, evaluatedAt: string) {
  let committed: bigint | undefined;
  let observed = instant(evaluatedAt);
  for (const attempt of prior) {
    if (attempt.operator_id !== operator) continue;
    const slot = attempt.slot_snapshot, high = instant(slot.persisted_clock_high);
    if (committed === undefined || high > committed) committed = high;
    if (high > observed) observed = high;
    if (slot.peeked_at !== undefined) {
      const peek = instant(slot.peeked_at);
      if (peek > observed) observed = peek;
    }
  }
  return { committed, observed };
}

function recovery(input: UnusedExpiryHandoffInput, t: Recovery, readings: HandoffAttemptAssessment[]): string | null {
  const prior = input.prior_attempts;
  const target = prior.find(a => a.attempt_id === t.target_attempt_id)!;
  if (target.operator_id !== t.target_operator_id) return "RECOVERY_OPERATOR_MISMATCH";
  if (prior.some(a => a !== target && a.slot_snapshot.slot_state !== "unclaimed"))
    return "OTHER_ATTEMPT_ALREADY_CLAIMED_OR_EXECUTED";
  if (readings.some(r => r.attempt_id !== target.attempt_id && !r.cleared_for_successor))
    return "CONFLICTING_EXECUTABLE_ATTEMPT";
  if (target.slot_snapshot.slot_state !== "unclaimed") return "ALREADY_ACCEPTED_REVIEW_REQUIRED";
  if (input.job.unmanaged_external_route_possible) return "UNMANAGED_EXTERNAL_ROUTE_OPEN";
  if (target.admission_status !== "issued" || !executable(target)) return "RECOVERY_AUTHORITY_NOT_EXECUTABLE";
  if (target.intent_digest !== input.job.expected_intent_digest) return "RECOVERY_INTENT_MISMATCH";
  if (!target.routes.some(r => r.route_id === t.dispatch_route_id && !r.route_sealed && !r.intake_closed
    && !r.excluded_generations.includes(t.worker_generation))) return "INTAKE_CLOSED_BLOCKS_RECOVERY";
  const { observed } = operatorClock(prior, target.operator_id, t.evaluated_at);
  if (observed > instant(deadline(target))) return "RECOVERY_ATTEMPT_EXPIRED";
  return target.runtime_key_status === "active" ? null : "TARGET_KEY_NOT_ACTIVE";
}

function successor(input: UnusedExpiryHandoffInput, t: Successor, readings: HandoffAttemptAssessment[]): string | null {
  const prior = input.prior_attempts, dest = t.target;
  const reused = prior.some(a => a.attempt_id === dest.attempt_id || a.permit_id === dest.permit_id);
  if (t.kind === retry) {
    if (!prior.every(a => a.operator_id === dest.operator_id)) return "OPERATOR_MISMATCH_FOR_SAME_OPERATOR_RETRY";
    if (reused) return "RETRY_MUST_USE_FRESH_PERMIT";
  } else if (reused || prior.some(a => a.operator_id === dest.operator_id))
    return "TRANSFER_MUST_USE_DISTINCT_OPERATOR_AND_PERMIT";
  if (input.job.unmanaged_external_route_possible) return "UNMANAGED_EXTERNAL_ROUTE_OPEN";
  const blocked = readings.find(r => !r.cleared_for_successor);
  if (blocked) return blocked.reason_codes[0]!;
  if (!executable(dest)) return "TARGET_AUTHORITY_NOT_EXECUTABLE";
  if (dest.runtime_key_status !== "active")
    return dest.runtime_key_status === "revoked" ? "TARGET_KEY_REVOKED" : "TARGET_KEY_NOT_ACTIVE";
  if (dest.intent_digest !== input.job.expected_intent_digest) return "TARGET_INTENT_MISMATCH";
  if (!dest.target_clock_monotonic_ok) return "TARGET_CLOCK_ROLLBACK_DETECTED";
  const { committed, observed } = operatorClock(prior, dest.operator_id, t.evaluated_at);
  const high = dest.target_persisted_clock_high === undefined ? undefined : instant(dest.target_persisted_clock_high);
  if (high !== undefined && committed !== undefined && high < committed) return "TARGET_CLOCK_ROLLBACK_DETECTED";
  const end = instant(deadline(dest));
  if (observed > end || (high !== undefined && high > end)) return "TARGET_AUTHORITY_EXPIRED";
  return null;
}

/** Read one decoded scenario or strict UTF-8 JSON. Invalid inputs throw before assessment. */
export function assessUnusedExpiryHandoff(bundle: unknown): UnusedExpiryHandoffAssessment {
  let input: unknown;
  try {
    input = isUint8Array(bundle) ? parseRequestBindingJson(bundle) : copyBindingJson(bundle);
    validate(input);
  } catch (error) {
    if (error instanceof RequestBindingError) throw new TypeError("SCHEMA_INVALID");
    throw error;
  }
  const t = input.transition, now = instant(t.evaluated_at);
  const readings = input.prior_attempts.map(a => assessAttempt(a, now));
  const codes = readings.flatMap(r => r.reason_codes);
  const fault = codes.find(c => c === "CLOCK_ROLLBACK_DETECTED" || c === "SNAPSHOT_INCONSISTENT")
    ?? codes.find(c => c === "UNACCOUNTED_ISSUED_TICKET");
  const reason = fault ?? (t.kind === recover ? recovery(input, t, readings) : successor(input, t, readings));
  return {
    schema_version: "vate-unused-expiry-handoff-assessment-v1", job_id: input.job.job_id,
    transition_kind: t.kind, attempt_assessments: readings, decision: reason ? "block" : proceed[t.kind],
    should_dispatch: !reason, reason_codes: reason ? [reason] : [],
    recommended_next_step: reason === "ALREADY_ACCEPTED_REVIEW_REQUIRED" ? "review_existing_execution" : reason ? "hold" : "dispatch",
    scope_note: "governed_slot_and_registered_attempts_only",
  };
}

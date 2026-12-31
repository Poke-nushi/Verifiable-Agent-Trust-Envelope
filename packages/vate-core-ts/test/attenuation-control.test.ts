import { execFileSync } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import { describe, expect, test, vi } from "vitest";
import {
  assessAttenuationControl, assessHoldLineage, canonicalizeJcsJson, JCS_ES256_PROFILE,
  JcsEs256Verifier, requestBindingReference, sha256Hex, stableJsonBytes,
  type HoldLineageOptions, type JsonValue, type RequestBindingReference,
} from "../src/index.js";
import { REQUEST_BINDING_EVIDENCE_HINTS } from "../src/binding-support.js";
import { bindingMemberNames, copyBindingJson, parseRequestBindingJson } from "../src/request-binding-json.js";

const root = fileURLToPath(new URL("../../..", import.meta.url));
const directory = join(root, "reference/attenuation-control");
const contract = "vate-attenuation-lineage-comparison-v1";
const python = (name: string, ...args: string[]) => execFileSync("python3",
  ["-I", "-B", "-S", join(directory, name), ...args], { cwd: root, encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
interface Vector {
  name: string;
  admission_receipt_bytes: string;
  artifacts: Record<string, string>;
  expected_admission_request_ref: RequestBindingReference | null;
  caller_policy?: HoldLineageOptions["callerPolicy"];
  purpose_requirements?: HoldLineageOptions["purposeRequirements"];
  post_execution_receipt?: string;
  permit_bytes?: string;
  authorized_permit_ref?: RequestBindingReference;
  prior_admission_receipt_bytes?: string;
  prior_artifacts?: Record<string, string>;
  prior_expected_admission_request_ref?: RequestBindingReference;
  prior_attempt_state?: HoldLineageOptions["priorAttemptState"];
}
type Sample = Vector & { expected: unknown };
const vectors: { assessments: Sample[]; comparisons: (Sample & { ledgers: JsonValue[] })[]; lineages: Sample[]; semantic: Sample[] }
  = JSON.parse(python("parity_vectors.py"));
const bytes = (value: string) => Uint8Array.from(Buffer.from(value, "base64"));
const artifacts = (table: Record<string, string>) => new Map(Object.entries(table).map(([k, v]) => [k, bytes(v)]));
function input(v: Vector) {
  const options: HoldLineageOptions = {
    expectedAdmissionRequestRef: v.expected_admission_request_ref, callerPolicy: v.caller_policy ?? null,
    purposeRequirements: v.purpose_requirements ?? null,
    postExecutionReceipt: v.post_execution_receipt == null ? null : bytes(v.post_execution_receipt),
    permitBytes: v.permit_bytes == null ? null : bytes(v.permit_bytes),
    authorizedPermitRef: v.authorized_permit_ref ?? null,
    priorAdmissionReceiptBytes: v.prior_admission_receipt_bytes == null ? null : bytes(v.prior_admission_receipt_bytes),
    priorArtifacts: v.prior_artifacts ? artifacts(v.prior_artifacts) : null,
    priorExpectedAdmissionRequestRef: v.prior_expected_admission_request_ref ?? null,
    priorAttemptState: v.prior_attempt_state ?? null,
  };
  return [bytes(v.admission_receipt_bytes), artifacts(v.artifacts), options] as const;
}

function readScenario(v: Vector) {
  const args = input(v);
  if (["permit_bytes", "authorized_permit_ref", "prior_admission_receipt_bytes", "prior_artifacts",
       "prior_expected_admission_request_ref", "prior_attempt_state"].some(key => Object.hasOwn(v, key)))
    return assessHoldLineage(...args);
  return { contract, assessment: assessAttenuationControl(...args), lineage_layer: null };
}

describe("live attenuation parity", () => {
  test("the evidence table exactly matches the registry", () => {
    const registry = JSON.parse(readFileSync(join(root, "registries/evidence-vocabulary.v0.3.json"), "utf8"));
    expect(REQUEST_BINDING_EVIDENCE_HINTS).toEqual(Object.fromEntries(registry.evidence_types.map(
      (item: { id: string; allowed_protocol_hints: string[] }) => [item.id, item.allowed_protocol_hints])));
    expect(vectors.assessments.filter(v => v.name.startsWith("fixed/"))).toHaveLength(10);
  });
  test.each(vectors.assessments)("$name", vector => {
    const args = input(vector);
    const actual = assessAttenuationControl(...args);
    expect(actual).toEqual(vector.expected);
    expect(args).toEqual(input(vector));
  });
  test.each(vectors.lineages)("permit lineage / $name", vector => {
    const args = input(vector);
    const actual = assessHoldLineage(...args);
    expect(actual).toEqual(vector.expected);
    expect(args).toEqual(input(vector));
  });
  test.each(vectors.semantic)("semantic / $name", vector => {
    expect(readScenario(vector)).toEqual(vector.expected);
  });
  test("replay copies retain null prototypes, numeric wire order and independent arrays", () => {
    const raw = new TextEncoder().encode('{"10":{"__proto__":[1]},"2":false}');
    const original = parseRequestBindingJson(raw);
    const clone = copyBindingJson(original) as Record<string, any>;
    expect(bindingMemberNames(clone)).toEqual(["10", "2"]);
    expect(Object.getPrototypeOf(clone)).toBeNull();
    expect(Object.getPrototypeOf(clone["10"])).toBeNull();
    clone["10"].__proto__.pop();
    expect(original).toEqual(JSON.parse(new TextDecoder().decode(raw)));
  });
  test("each admission reads a URI once even when the request is reused as an operation", () => {
    const [raw, table, options] = input(vectors.comparisons.find(v => v.name === "C04")!);
    const receipt = JSON.parse(new TextDecoder().decode(raw));
    const control = receipt.attenuation_control;
    control.effective_ref = control.admission_request_ref;
    const get = vi.spyOn(table, "get");
    const result = assessAttenuationControl(stableJsonBytes(receipt), table, options);
    expect(result.admission_layer.reason_codes).toEqual(["SCHEMA_INVALID"]);
    expect(get.mock.calls).toEqual([[control.admission_request_ref.uri], [control.original_ref.uri]]);
    get.mockClear();
    expect(assessAttenuationControl(raw, table, options).admission_layer.pass).toBe(true);
    expect(get.mock.calls).toEqual([[control.admission_request_ref.uri], [control.original_ref.uri]]);
    control.effective_ref = { ...control.original_ref, digest: control.admission_request_ref.digest };
    expect(assessAttenuationControl(stableJsonBytes(receipt), table, options).admission_layer.reason_codes)
      .toEqual(["SCHEMA_INVALID"]);
  });
  test("cross-realm bytes and local JSON options yield the same complete reading", () => {
    const vector = vectors.comparisons.find(v => v.name === "C04")!;
    const [raw, table, options] = input(vector);
    const foreign = runInNewContext(`({
      bytes: value => new Uint8Array(value),
      options: JSON.parse(source)
    })`, { source: JSON.stringify({ callerPolicy: options.callerPolicy, purposeRequirements: options.purposeRequirements }) });
    const convert = (map: ReadonlyMap<string, Uint8Array>) =>
      new Map([...map].map(([uri, value]) => [uri, foreign.bytes(value)] as const));
    const request = foreign.bytes(table.get(options.expectedAdmissionRequestRef!.uri));
    const priorRequest = foreign.bytes(options.priorArtifacts!.get(options.priorExpectedAdmissionRequestRef!.uri));
    expect(parseRequestBindingJson(foreign.bytes(raw))).toEqual(parseRequestBindingJson(raw));
    expect(assessHoldLineage(foreign.bytes(raw), convert(table), {
      ...options, ...foreign.options, permitBytes: foreign.bytes(options.permitBytes),
      expectedAdmissionRequestRef: requestBindingReference(request),
      priorExpectedAdmissionRequestRef: requestBindingReference(priorRequest),
      priorAdmissionReceiptBytes: foreign.bytes(options.priorAdmissionReceiptBytes),
      priorArtifacts: convert(options.priorArtifacts!), postExecutionReceipt: foreign.bytes(options.postExecutionReceipt),
    })).toEqual(vector.expected);
    for (const invalid of runInNewContext("[new Int8Array(1), new Uint8ClampedArray(1), new DataView(new ArrayBuffer(1))]")) {
      expect(assessAttenuationControl(invalid, table, options).admission_layer.reason_codes).toEqual(["SCHEMA_INVALID"]);
    }
    expect(() => copyBindingJson(runInNewContext("new (class Policy {})"))).toThrow("UNSUPPORTED_JSON_VALUE");
  });
  test("detached inputs fail within the layer that consumes them", () => {
    const [receipt, table, options] = input(vectors.comparisons.find(v => v.name === "C04")!);
    const detached = new Uint8Array(1);
    structuredClone(detached.buffer, { transfer: [detached.buffer] });
    expect(assessAttenuationControl(detached, table, options).admission_layer.reason_codes).toEqual(["SCHEMA_INVALID"]);
    const broken = new Map(table).set(options.expectedAdmissionRequestRef!.uri, detached);
    expect(assessAttenuationControl(receipt, broken, options).admission_layer.reason_codes).toEqual(["SCHEMA_INVALID"]);
    const post = assessAttenuationControl(receipt, table, { ...options, postExecutionReceipt: detached });
    expect(post.execution_effect_layer.reason_codes).toEqual(["SCHEMA_INVALID"]);
    const permit = assessHoldLineage(receipt, table, { ...options, permitBytes: detached });
    expect(permit.lineage_layer.reason_codes).toEqual(["PERMIT_SCHEMA_INVALID"]);
    const prior = assessHoldLineage(receipt, table, { ...options, priorAdmissionReceiptBytes: detached });
    expect(prior.lineage_layer.reason_codes).toEqual(["HOLD_REFERENCE_MISMATCH"]);
    const priorTable = new Map(options.priorArtifacts!).set(options.priorExpectedAdmissionRequestRef!.uri, detached);
    const invalid = assessHoldLineage(receipt, table, { ...options, priorArtifacts: priorTable });
    expect(invalid.lineage_layer.reason_codes).toEqual(["NOT_A_HOLD"]);
  });
  test.each(vectors.comparisons)("comparison / $name", vector => {
    const actual = readScenario(vector);
    expect(actual).toEqual(vector.expected);
  });
  test("the offline comparator accepts all fourteen TypeScript results", () => {
    expect(vectors.comparisons).toHaveLength(14);
    const source: { contract: string; cases: Record<string, Omit<Vector, "name">> }
      = JSON.parse(python("lineage_comparison.py", "--inputs"));
    expect(source.contract).toBe(contract);
    const cases = Object.fromEntries(Object.entries(source.cases).map(([name, v]) =>
      [name, readScenario({ name, ...v })]));
    const tmp = mkdtempSync(join(tmpdir(), "vate-attenuation-"));
    try {
      const file = join(tmp, "reader.json");
      writeFileSync(file, JSON.stringify({ contract, cases }));
      python("lineage_comparison.py", "--compare", file);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

function signer() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const der = publicKey.export({ format: "der", type: "spki" });
  const key = { key_sha256: sha256Hex(der), spki_der_base64: der.toString("base64") };
  function proof(source: Uint8Array, typ: string) {
    const header = Buffer.from(JSON.stringify({ alg: "ES256", kid: key.key_sha256, typ })).toString("base64url");
    const input = header + "." + Buffer.from(canonicalizeJcsJson(source)).toString("base64url");
    const signature = sign("sha256", Buffer.from(input), { key: privateKey, dsaEncoding: "ieee-p1363" });
    return Buffer.from(header + ".." + signature.toString("base64url"));
  }
  return { key, proof };
}

test("permit selection requires the principal's detached JCS signature and unchanged content", () => {
  const principal = signer(), actor = signer();
  const verifier = new JcsEs256Verifier({ expectedProfile: JCS_ES256_PROFILE, verificationKeys: [principal.key, actor.key] });
  const typ = "vate-attenuation-permit-v1";
  const [receipt, artifacts, options] = input(vectors.comparisons.find(v => v.name === "C04")!);
  const raw = options.permitBytes!;
  function check(source: Uint8Array, proof: Uint8Array) {
    const verification = verifier.verify({ source, proof, expectedType: typ });
    const selected = verification.status === "verified" && verification.key_sha256 === principal.key.key_sha256;
    const result = assessHoldLineage(receipt, artifacts, { ...options, permitBytes: source,
      authorizedPermitRef: selected ? requestBindingReference(source) : null });
    return [verification.reason, result.lineage_layer.lineage_status];
  }
  const proof = principal.proof(raw, typ);
  expect(check(raw, proof)).toEqual(["SIGNATURE_VERIFIED", "hold_resolved"]);
  // Even a cryptographically valid actor signature cannot select the permit.
  expect(check(raw, actor.proof(raw, typ))).toEqual(["SIGNATURE_VERIFIED", "approval_unconfirmed"]);
  const changed = JSON.parse(new TextDecoder().decode(raw));
  changed.permit_id = "other";
  expect(check(stableJsonBytes(changed), proof)).toEqual(["SIGNATURE_MISMATCH", "approval_unconfirmed"]);
});

test("both ledger projections can be signed and verified under the same local ledger key", () => {
  const ledger = signer();
  const verifier = new JcsEs256Verifier({ expectedProfile: JCS_ES256_PROFILE, verificationKeys: [ledger.key] });
  for (const { ledgers } of vectors.comparisons) {
    expect(ledgers).toHaveLength(2);
    for (const row of ledgers) {
      const source = stableJsonBytes(row);
      const expectedType = "ledger-row";
      expect(verifier.verify({ source, proof: ledger.proof(source, expectedType), expectedType }).status).toBe("verified");
    }
  }
});

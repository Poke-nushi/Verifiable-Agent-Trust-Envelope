import { execFileSync } from "node:child_process";
import { createPublicKey, verify } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "vitest";
import { decodeMlResponse } from "../src/jcs-agile-proof.js";
import {
  assessRecipientWorkflow as assess, canonicalizeJcsJson, JCS_AGILE_PROFILE, JCS_AGILE_PROOF_LIMIT,
  JCS_INPUT_LIMITS, JcsAgileVerifier,
  recipientWorkflowReportSha256, sha256Hex, stableJsonBytes, verifyMlDsa65, type JsonValue, type RecipientWorkflowAssessment,
} from "../src/index.js";

const root = fileURLToPath(new URL("../../../reference/recipient-assessment/", import.meta.url));
const read = (name: string) => JSON.parse(readFileSync(join(root, name), "utf8"));
const python = (script: string, ...args: string[]) => JSON.parse(execFileSync("python3",
  ["-I", "-B", "-S", join(root, script), ...args],
  { encoding: "utf8", maxBuffer: 8 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] }));
const vectors = python("workflow_parity_vectors.py");
const cases = read("comparisons/workflow-scenarios.json").cases;
const expected = read("comparisons/expected-workflow-comparison.json").cases;
const raw = (v: unknown) => Buffer.from(JSON.stringify(v));
const bytes = (v: RecipientWorkflowAssessment) => Buffer.from(stableJsonBytes(v as unknown as JsonValue));
const kat = read("../post-admission-revocation-sample/fixtures/ml-dsa-65/known-answer.json");
const der = Buffer.from(kat.public_key_pem.split("\n").slice(1, -2).join(""), "base64");
const nativeMl = Number(process.versions.openssl.split(".")[0]) > 3 ||
  (process.versions.openssl.startsWith("3.") && Number(process.versions.openssl.split(".")[1]) >= 5);

test("FIPS 204 known answer, norm, hint order and weight", () => {
  const pk = der.subarray(22), sig = Buffer.from(kat.signature, "base64");
  const msg = Buffer.from(kat.message, "base64");
  expect(verifyMlDsa65(pk, msg, sig)).toBe(true);
  expect(verifyMlDsa65(pk, Buffer.from(kat.altered_message, "base64"), sig)).toBe(false);
  const nativeKey = nativeMl ? createPublicKey(kat.public_key_pem) : null;
  if (nativeKey) {
    expect(verify(null, msg, nativeKey, sig)).toBe(true);
    expect(verify(null, Buffer.from(kat.altered_message, "base64"), nativeKey, sig)).toBe(false);
  }
  for (const [index, values] of [[0, [sig[0]! ^ 1]], [48, [196, 0, 0]], [3248, [4, 3]], [3303, [56]],
    [3303, [0, 0, 0, 0, 0, 0]]] as const) {
    const bad = Buffer.from(sig);
    bad.set(values, index);
    expect(verifyMlDsa65(pk, msg, bad)).toBe(false);
    if (nativeKey) expect(verify(null, msg, nativeKey, bad)).toBe(false);
  }
});

test("response decoding rejects invalid norms and hints before comparing the challenge", () => {
  const sig = Buffer.from(kat.signature, "base64");
  for (const z of [524091, -524091, 524092, -524092]) {
    const raw = Buffer.from(sig);
    raw.writeUIntLE((1 << 19) - z + ((sig[50]! & 0xf0) << 16), 48, 3);
    const decoded = decodeMlResponse(raw);
    if (Math.abs(z) === 524091) expect(decoded?.z[0]?.[0]).toBe(z);
    else expect(decoded).toBeNull();
  }
  const hints = (indices: number[], counts: number[]) => {
    const raw = Buffer.from(sig);
    raw.fill(0, 3248);
    raw.set(indices, 3248);
    raw.set(counts, 3303);
    return decodeMlResponse(raw);
  };
  const full = Array.from({ length: 55 }, (_, index) => index);
  expect(hints([3, 4], [2, 2, 2, 2, 2, 2])).not.toBeNull();
  expect(hints(full, [55, 55, 55, 55, 55, 55])).not.toBeNull();
  expect(hints([4, 3], [2, 2, 2, 2, 2, 2])).toBeNull();
  expect(hints([4, 4], [2, 2, 2, 2, 2, 2])).toBeNull();
  expect(hints([1], [1, 0, 1, 1, 1, 1])).toBeNull();
  expect(hints([...Array(54).fill(0), 1], [0, 0, 0, 0, 0, 0])).toBeNull();
  expect(hints(full, [55, 55, 55, 55, 55, 56])).toBeNull();
});

test("a detached source or proof returns INVALID_BYTES without partial digests", () => {
  const checker = new JcsAgileVerifier({ expectedProfile: JCS_AGILE_PROFILE, verificationKeys: vectors.keys });
  for (const field of ["source", "proof"] as const) {
    const options = { source: new Uint8Array(1), proof: new Uint8Array(1), expectedType: "test" };
    const buffer = options[field].buffer;
    structuredClone(buffer, { transfer: [buffer] });
    expect(checker.verify(options)).toMatchObject({ status: "invalid", reason: "INVALID_BYTES",
      source_sha256: null, proof_sha256: null });
  }
});

test("an oversized source or proof that understates byteLength fails before hashing", () => {
  class UnderreportedBytes extends Uint8Array {
    override get byteLength() { return 1; }
  }
  const checker = new JcsAgileVerifier({ expectedProfile: JCS_AGILE_PROFILE, verificationKeys: vectors.keys });
  for (const input of [
    { source: new UnderreportedBytes(JCS_INPUT_LIMITS.maxBytes + 1), proof: null },
    { source: new Uint8Array(1), proof: new UnderreportedBytes(JCS_AGILE_PROOF_LIMIT + 1) },
  ]) {
    expect.soft(checker.verify({ ...input, expectedType: "test" })).toStrictEqual({
      profile: JCS_AGILE_PROFILE, status: "invalid", reason: "INPUT_TOO_LARGE",
      claimed_alg: null, key_sha256: null, source_sha256: null, proof_sha256: null,
      canonical_sha256: null, signing_input_sha256: null,
    });
  }
});

function checkProofs(input: any) {
  const checker = new JcsAgileVerifier({ expectedProfile: JCS_AGILE_PROFILE,
    verificationKeys: input.current_revision.authority_policy.verification_keys });
  for (const event of input.deliveries) {
    const sig = checker.verify({ source: Buffer.from(input.objects[event.payload_sha256]),
      proof: Buffer.from(input.objects[event.proof_sha256]), expectedType: "urn:vate:jcs-detached-v2:" + event.record_kind });
    expect(sig.status).toBe("verified");
  }
}

test("all committed proofs verify against the native provider where available", () => {
  const inputs = [...Object.values(cases), ...readdirSync(join(root, "examples")).map(file => read("examples/" + file).input)];
  const seen = new Set<string>();
  for (const input of inputs as any[]) {
    const keys = input.current_revision.authority_policy.verification_keys;
    const checker = new JcsAgileVerifier({ expectedProfile: JCS_AGILE_PROFILE, verificationKeys: keys });
    for (const event of input.deliveries) {
      if (event.proof_sha256 === null) continue;
      seen.add(event.proof_sha256);
      const source = Buffer.from(input.objects[event.payload_sha256]), proof = Buffer.from(input.objects[event.proof_sha256]);
      const [head, signature] = proof.toString().split("..") as [string, string];
      const header = JSON.parse(Buffer.from(head, "base64url").toString());
      const entry = keys.find((k: any) => k.key_sha256 === header.kid);
      const pk = Buffer.from(entry.spki_der_base64, "base64");
      const data = Buffer.from(head + "." + Buffer.from(canonicalizeJcsJson(source)).toString("base64url"));
      const sig = Buffer.from(signature, "base64url");
      const result = checker.verify({ source, proof, expectedType: "urn:vate:jcs-detached-v2:" + event.record_kind });
      expect(result.status).toBe("verified");
      expect(result.signing_input_sha256).toBe(sha256Hex(data));
      if (header.alg === "ML-DSA-65") {
        expect(proof.length).toBeGreaterThan(4096);
        if (nativeMl) expect(verify(null, data, createPublicKey({ key: pk, format: "der", type: "spki" }), sig)).toBe(true);
      } else {
        expect(verify("sha256", data, { key: createPublicKey({ key: pk, format: "der", type: "spki" }),
          dsaEncoding: "ieee-p1363" }, sig)).toBe(true);
      }
    }
  }
  expect(seen.size).toBeGreaterThanOrEqual(17);
});

test.each(vectors.crypto)("proof precedence / $name", (v: any) => {
  const checker = new JcsAgileVerifier({ expectedProfile: JCS_AGILE_PROFILE, verificationKeys: vectors.keys,
    enabledAlgorithms: v.enabled });
  const decode = (s: string | null) => s === null ? null : Buffer.from(s, "base64");
  expect(checker.verify({ source: decode(v.source), proof: decode(v.proof), expectedType: v.typ })).toStrictEqual(v.expected);
});

function check(input: unknown, expected: RecipientWorkflowAssessment) {
  const original = raw(input);
  const result = assess(input);
  expect(result).toStrictEqual(expected);
  expect(bytes(assess(original)).equals(bytes(expected))).toBe(true);
  expect(raw(input).equals(original)).toBe(true);
}

test.each(Object.keys(cases))("fixed / %s", id => check(cases[id], expected[id].VATE));
test.each(readdirSync(join(root, "examples")))("example / %s", name => {
  const sample = read("examples/" + name);
  check(sample.input, sample.assessment);
});
test.each(vectors.valid)("live parity / $name", (v: any) => {
  check(v.input, v.expected);
  if (v.signed) {
    checkProofs(v.input);
    const rows = assess(v.input).requirements;
    expect(rows.find(r => r.requirement_id === v.target)?.primary_reason).toBe(v.reason);
    for (const row of rows) if (row.event_id !== null) expect(row.issuer_authority.status).toBe("authorized_under_policy");
  }
});
test.each(vectors.invalid)("invalid / $name", (v: any) => {
  if (v.signed) checkProofs(v.input);
  for (const input of [raw(v.input), v.input]) expect(() => assess(input)).toThrow("SCHEMA_INVALID");
});
test("rejects decoded surrogates, duplicate wire names and oversized bytes", () => {
  for (const bad of ["\ud800", "\udfff"]) {
    const c = structuredClone(cases.W15);
    c.prior_saved_reports[0][bad] = "x";
    for (const input of [c, raw(c)]) expect(() => assess(input)).toThrow("SCHEMA_INVALID");
  }
  expect(() => assess(Buffer.from('{"x":0,"x":1}'))).toThrow("SCHEMA_INVALID");
  expect(() => assess(Buffer.alloc(2097153))).toThrow("SCHEMA_INVALID");
});

test.each(["disposition", "reasons", "full"])("TypeScript results through external CLI / %s", level => {
  const folder = mkdtempSync(join(tmpdir(), "vate-reader-"));
  try {
    const path = join(folder, "reader.json");
    const results = Object.fromEntries(Object.entries(cases).map(([name, input]) => {
      const report = assess(input);
      return [name, { review_disposition: report.review_disposition,
        ...(level === "disposition" ? {} : { requirement_reasons: Object.fromEntries(
          report.requirements.map(row => [row.requirement_id, row.primary_reason])) }),
        ...(level === "full" ? { report_sha256: recipientWorkflowReportSha256(report) } : {}) }];
    }));
    writeFileSync(path, raw({ schema_version: "vate-recipient-workflow-external-v2", cases: results }));
    const cli = (...args: string[]) => python("workflow_comparison.py", "--compare", path, ...args);
    expect(cli("--level", level)).toStrictEqual({ level, match_count: 16, differences: {} });
    if (level === "full") expect(cli().match_count).toBe(16);
    else expect(() => cli()).toThrow();
  } finally {
    rmSync(folder, { recursive: true });
  }
});

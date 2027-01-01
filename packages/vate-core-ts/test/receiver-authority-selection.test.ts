import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import { describe, expect, test } from "vitest";
import {
  assessReceiverAuthoritySelection as assess, JCS_ES256_PROFILE, JcsEs256Verifier,
  sha256Hex, stableJsonBytes, type JsonValue, type ReceiverAuthoritySelectionInput as Input,
  type ReceiverAuthoritySelectionAssessment as Report, type JcsEs256VerificationKey, type JcsEs256SignatureResult,
} from "../src/index.js";

const directory = fileURLToPath(new URL("../../../reference/receiver-authority-selection/", import.meta.url));
const read = (name: string) => JSON.parse(readFileSync(join(directory, name), "utf8"));
const raw = (value: unknown) => Buffer.from(JSON.stringify(value));
const canonical = (report: Report) => stableJsonBytes(report as unknown as JsonValue);
const python = (script: string, ...args: string[]) => JSON.parse(execFileSync("python3",
  ["-I", "-B", "-S", join(directory, script), ...args], { encoding: "utf8", maxBuffer: 8 * 1024 * 1024 }));
const cases = read("comparisons/scenarios.json").cases;
const rows = read("comparisons/expected-comparison.json").cases;
const examples = readdirSync(join(directory, "examples")).filter(n => n.endsWith(".json")).sort();
const vectors: {
  valid: { name: string; input: Input; expected: Report }[];
  invalid: { name: string; input: Input }[];
  key: JcsEs256VerificationKey;
  crypto: { name: string; source: string | null; proof: string | null; expected: JcsEs256SignatureResult }[];
} = python("parity_vectors.py");

function check(input: Input, expected: Report) {
  const original = raw(input);
  const actual = assess(input);
  expect(actual).toStrictEqual(expected);
  expect(assess(original)).toStrictEqual(expected);
  expect(Buffer.from(canonical(actual)).equals(canonical(expected))).toBe(true);
  expect(original.equals(raw(input))).toBe(true);
  expect(actual.selection_snapshot).not.toBe(input.current_revision);
}

describe("receiver-selected authority and inventory", () => {
  test("covers the fixed cases and live Python checks", () => {
    expect(examples).toHaveLength(6);
    expect(Object.keys(cases)).toEqual(Array.from({ length: 16 }, (_, i) => "R" + String(i + 1).padStart(2, "0")));
    expect(vectors.valid.length).toBeGreaterThanOrEqual(106);
    expect(vectors.invalid.length).toBeGreaterThanOrEqual(58);
    expect(vectors.crypto.length).toBeGreaterThanOrEqual(27);
  });
  test.each(examples)("standalone / %s", name => {
    const sample = read("examples/" + name);
    check(sample.input, sample.assessment);
  });
  test.each(Object.keys(cases))("fixed / %s", id => check(cases[id], rows[id].VATE));
  test.each(vectors.valid)("live / $name", v => check(v.input, v.expected));
  test.each(vectors.invalid)("reject / $name", v => {
    const original = raw(v.input);
    expect(() => assess(v.input)).toThrow("SCHEMA_INVALID");
    expect(() => assess(original)).toThrow("SCHEMA_INVALID");
    expect(raw(v.input).equals(original)).toBe(true);
  });
  test("rejects lone surrogates in decoded names and values and escaped wire strings", () => {
    for (const surrogate of ["\ud800", "\udfff"]) {
      const hint = structuredClone(cases.R01), proof = structuredClone(cases.R01), saved = structuredClone(cases.R11);
      hint.deliveries[0].sender_hint = { claimed_issuer_id: "issuer" + surrogate };
      proof.deliveries[1].proof_jws = surrogate;
      saved.prior_saved_reports[0][surrogate] = null;
      for (const input of [hint, proof, saved]) {
        for (const value of [input, new Uint8Array(raw(input))]) {
          expect(() => assess(value)).toThrow(new TypeError("SCHEMA_INVALID"));
        }
      }
    }
  });
  test("an equal UTC instant retains the first delivery and timestamp spelling", () => {
    const input = structuredClone(cases.R01);
    input.deliveries.push({ ...input.deliveries[1], event_id: "also-ten", received_at: "2027-01-01T19:00:00+09:00" });
    input.current_revision.included_delivery_count++;
    for (const value of [input, new Uint8Array(raw(input))]) {
      const id = assess(value).requirements[1]!.event_id;
      expect(id).toBe("event-A-post_execution");
      expect(input.deliveries.find((event: Input["deliveries"][number]) => event.event_id === id).received_at)
        .toBe("2027-01-01T10:00:00Z");
    }
  });
  test.each(vectors.crypto)("detached proof / $name", v => {
    const verifier = new JcsEs256Verifier({ expectedProfile: JCS_ES256_PROFILE, verificationKeys: [vectors.key] });
    const decode = (hex: string | null) => hex === null ? null : new Uint8Array(Buffer.from(hex, "hex"));
    expect(verifier.verify({ source: decode(v.source), proof: decode(v.proof),
      expectedType: "urn:vate:local:jcs-es256:admission:v1" })).toStrictEqual(v.expected);
  });
  test("strict bytes, foreign objects and repeated keys", () => {
    const text = JSON.stringify(cases.R01);
    const foreign = runInNewContext("({ input: JSON.parse(text), raw: new Uint8Array(bytes) })",
      { text, bytes: raw(cases.R01) });
    expect(assess(foreign.input)).toEqual(rows.R01.VATE);
    expect(assess(foreign.raw)).toEqual(rows.R01.VATE);
    for (const wire of [Buffer.from([255]), Buffer.from('{"receiver_id":"x",' + text.slice(1)),
      Buffer.from(text.replace('"revision":1', '"revision":1.0')), Buffer.from("\ufeff" + text),
      Buffer.concat([Buffer.from(text), Buffer.alloc(2 ** 21, " ")])]) {
      expect(() => assess(wire)).toThrow("SCHEMA_INVALID");
    }
  });
  test("TypeScript external results pass the Python CLI", () => {
    const dir = mkdtempSync(join(tmpdir(), "receiver-"));
    try {
      const file = join(dir, "reader.json");
      const results = Object.fromEntries(Object.entries(cases).map(([id, input]) => {
        const report = assess(input);
        return [id, { review_disposition: report.review_disposition, report_sha256: sha256Hex(canonical(report)) }];
      }));
      writeFileSync(file, JSON.stringify({ schema_version: "vate-receiver-authority-selection-external-v1", cases: results }));
      expect(python("selection_comparison.py", "--compare", file)).toEqual({ match_count: 16, differences: {} });
    } finally {
      rmSync(dir, { recursive: true });
    }
  });
});

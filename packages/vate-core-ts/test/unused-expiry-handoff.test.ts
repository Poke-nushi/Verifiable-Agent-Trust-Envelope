import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import { describe, expect, test } from "vitest";
import {
  assessUnusedExpiryHandoff as assess, stableJsonString,
  type JsonValue, type UnusedExpiryHandoffAssessment, type UnusedExpiryHandoffInput,
} from "../src/index.js";

const directory = fileURLToPath(new URL("../../../reference/unused-expiry-handoff/", import.meta.url));
const read = (path: string) => JSON.parse(readFileSync(join(directory, path), "utf8"));
const raw = (input: unknown) => Buffer.from(JSON.stringify(input));
interface Vector { name: string; input: UnusedExpiryHandoffInput; expected: UnusedExpiryHandoffAssessment }
const vectors: {
  valid: Vector[];
  matrix: Omit<Vector, "name">[];
  invalid: Omit<Vector, "expected">[];
  wire: { name: string; raw: string }[];
} =
  JSON.parse(execFileSync("python3", ["-I", "-B", "-S", join(directory, "parity_vectors.py")],
    { encoding: "utf8", maxBuffer: 8 * 1024 * 1024 }));
const examples = readdirSync(join(directory, "examples")).sort();
const cases = read("comparisons/scenarios.json").cases;
const report = read("comparisons/expected-comparison.json");

function check(input: UnusedExpiryHandoffInput, expected: UnusedExpiryHandoffAssessment) {
  const bytes = raw(input);
  const actual = assess(input);
  expect(actual).toStrictEqual(expected);
  expect(assess(bytes)).toStrictEqual(expected);
  expect(stableJsonString(actual as unknown as JsonValue)).toBe(stableJsonString(expected as unknown as JsonValue));
  expect(raw(input)).toEqual(bytes);
}

describe("unused authority and handoff", () => {
  test("covers the complete fixed set and live vectors", () => {
    expect(examples).toHaveLength(6);
    expect(Object.keys(cases)).toEqual(Array.from({ length: 16 }, (_, i) => "U" + String(i + 1).padStart(2, "0")));
    expect(Object.keys(cases)).toEqual(Object.keys(report.cases));
    expect(vectors.valid.length).toBeGreaterThanOrEqual(107);
    expect(vectors.invalid.length).toBeGreaterThanOrEqual(49);
    expect(vectors.wire.length).toBeGreaterThanOrEqual(10);
  });
  test("covers every transition and attempt reason in the assessment schema", () => {
    const schema = read("schemas/assessment.schema.json");
    const assessments = [
      ...Object.keys(cases).map(key => assess(cases[key])),
      ...vectors.valid.map(v => assess(v.input)),
    ];
    const attempts = assessments.flatMap(a => a.attempt_assessments);
    expect(new Set(assessments.flatMap(a => a.reason_codes))).toEqual(new Set(schema.properties.reason_codes.items.enum));
    expect(new Set(attempts.flatMap(a => a.reason_codes))).toEqual(
      new Set(schema.$defs.attemptAssessment.properties.reason_codes.items.enum));
  });
  test.each(examples)("SQLite / %s", name => {
    const sample = read("examples/" + name);
    check(sample.input, sample.assessment);
  });
  test.each(Object.keys(cases))("comparison / %s", name => {
    check(cases[name], report.cases[name].VATE);
  });
  test.each(vectors.valid)("assessment / $name", v => check(v.input, v.expected));
  test("768 combinations of ticket coverage, route fences and clock observations", () => {
    expect(vectors.matrix).toHaveLength(768);
    for (const { input, expected } of vectors.matrix) {
      expect(assess(input)).toStrictEqual(expected);
      expect(assess(raw(input))).toStrictEqual(expected);
    }
  });
  test.each(vectors.invalid)("invalid / $name", v => {
    const bytes = raw(v.input);
    expect(() => assess(v.input)).toThrow("SCHEMA_INVALID");
    expect(() => assess(bytes)).toThrow("SCHEMA_INVALID");
    expect(raw(v.input)).toEqual(bytes);
  });
  test.each(vectors.wire)("wire / $name", v => {
    expect(() => assess(Buffer.from(v.raw))).toThrow("SCHEMA_INVALID");
  });
  test("valid UTF-8 and objects from another realm", () => {
    const foreign = runInNewContext("({ input: JSON.parse(text), raw: new Uint8Array(bytes) })",
      { text: JSON.stringify(cases.U01), bytes: raw(cases.U01) });
    expect(assess(foreign.input)).toEqual(report.cases.U01.VATE);
    expect(assess(foreign.raw)).toEqual(report.cases.U01.VATE);
  });
  test("reject malformed byte sequences and oversized inputs", () => {
    expect(() => assess(Buffer.from([0xff]))).toThrow("SCHEMA_INVALID");
    expect(() => assess(Buffer.concat([raw(cases.U01), Buffer.alloc(2 ** 21, " ")]))).toThrow("SCHEMA_INVALID");
  });
  test.each([NaN, Infinity, -Infinity, 1.5, undefined])("local generation / %s", value => {
    const input = structuredClone(cases.U08);
    input.transition.worker_generation = value;
    expect(() => assess(input)).toThrow("SCHEMA_INVALID");
  });
});

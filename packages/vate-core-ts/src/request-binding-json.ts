import { isUint8Array } from "node:util/types";
import { stableJsonBytes } from "./json.js";
import type { JsonValue } from "./types.js";

export const REQUEST_BINDING_LIMITS = Object.freeze({ maxBytes: 2 * 1024 * 1024, maxDepth: 64 });

export class RequestBindingError extends Error {
  constructor(readonly cause: string) {
    super(cause);
    this.name = "RequestBindingError";
  }
}

export function bindingNeed(condition: unknown, cause: string): asserts condition {
  if (!condition) throw new RequestBindingError(cause);
}

function domain(value: JsonValue, depth = 0): void {
  bindingNeed(depth <= REQUEST_BINDING_LIMITS.maxDepth, "JSON_DEPTH_EXCEEDED");
  if (typeof value === "string") {
    for (const character of value) {
      const point = character.codePointAt(0)!;
      bindingNeed(point < 0xd800 || point > 0xdfff, "INVALID_UNICODE");
    }
  } else if (typeof value === "number") {
    // A parsed integer can overflow to infinity before this check.
    bindingNeed(Number.isFinite(value), "UNSAFE_JSON_INTEGER");
    // A fractional local policy value is outside the fixture JSON domain.
    // On the wire, the token parser reports UNSUPPORTED_JSON_NUMBER first.
    bindingNeed(Number.isInteger(value), "UNSUPPORTED_JSON_VALUE");
    bindingNeed(Number.isSafeInteger(value), "UNSAFE_JSON_INTEGER");
  } else if (Array.isArray(value)) {
    for (const item of value) domain(item, depth + 1);
  } else if (value !== null && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      domain(key, depth + 1);
      domain(item, depth + 1);
    }
  }
}

// Object.keys orders array-index names numerically. Keep the parser's key set
// off the object so first-error reporting can follow the original bytes.
const wireOrder = new WeakMap<object, ReadonlySet<string>>();
export function bindingMemberNames(value: object): string[] {
  const keys = wireOrder.get(value);
  // Replay may have removed terms from a private copy.
  return keys ? [...keys].filter(key => Object.hasOwn(value, key)) : Object.keys(value);
}

// A replay copy is not another wire artifact. Preserve the parser's order
// without expanding UTF-8 strings to canonical ASCII escapes.
export function copyBindingJson(value: unknown, depth = 0, memberNames = bindingMemberNames): JsonValue {
  bindingNeed(depth <= REQUEST_BINDING_LIMITS.maxDepth, "JSON_DEPTH_EXCEEDED");
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number") {
    domain(value, depth);
    return value === 0 ? 0 : value;
  }
  if (Array.isArray(value)) {
    const copy: JsonValue[] = [];
    for (let i = 0; i < value.length; i++) copy.push(copyBindingJson(value[i], depth + 1, memberNames));
    return copy;
  }
  bindingNeed(typeof value === "object", "UNSUPPORTED_JSON_VALUE");
  const proto = Object.getPrototypeOf(value);
  bindingNeed(proto === null || Object.getPrototypeOf(proto) === null, "UNSUPPORTED_JSON_VALUE");
  const copy: Record<string, JsonValue> = Object.create(null);
  for (const key of memberNames(value)) {
    copy[key] = copyBindingJson((value as Record<string, unknown>)[key], depth + 1, memberNames);
  }
  const order = wireOrder.get(value);
  if (order) wireOrder.set(copy, order);
  return copy;
}

// Retain token spelling and duplicate names until validation. JSON.parse alone
// loses duplicate members and the distinction between integer 1 and float 1.0.
class Parser {
  private offset = 0;
  private readonly number = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
  constructor(private readonly source: string) {}
  private invalid(): never { throw new RequestBindingError("INVALID_JSON"); }
  private whitespace(): void {
    while (/[ \n\r\t]/.test(this.source[this.offset] ?? "x")) this.offset++;
  }
  private consume(value: string): boolean {
    if (!this.source.startsWith(value, this.offset)) return false;
    this.offset += value.length;
    return true;
  }
  private string(): string {
    const start = this.offset;
    if (!this.consume('"')) return this.invalid();
    while (this.offset < this.source.length) {
      const character = this.source[this.offset++];
      if (character === "\\") this.offset++;
      else if (character === '"') {
        let value: string;
        try { value = JSON.parse(this.source.slice(start, this.offset)) as string; }
        catch { return this.invalid(); }
        domain(value);
        return value;
      }
    }
    return this.invalid();
  }
  private value(depth: number): JsonValue {
    // Bound parser recursion as well as the complete decoded domain.
    bindingNeed(depth <= REQUEST_BINDING_LIMITS.maxDepth, "JSON_DEPTH_EXCEEDED");
    this.whitespace();
    const character = this.source[this.offset];
    if (character === '"') return this.string();
    if (this.consume("{")) {
      const object: Record<string, JsonValue> = Object.create(null);
      const keys = new Set<string>();
      this.whitespace();
      if (this.consume("}")) return object;
      do {
        this.whitespace();
        const key = this.string();
        this.whitespace();
        if (!this.consume(":")) this.invalid();
        const item = this.value(depth + 1);
        bindingNeed(!keys.has(key), "DUPLICATE_JSON_KEY");
        keys.add(key);
        if (/^[0-9]/.test(key)) wireOrder.set(object, keys);
        object[key] = item;
        this.whitespace();
        if (this.consume("}")) return object;
      } while (this.consume(","));
      return this.invalid();
    }
    if (this.consume("[")) {
      const array: JsonValue[] = [];
      this.whitespace();
      if (this.consume("]")) return array;
      do {
        array.push(this.value(depth + 1));
        this.whitespace();
        if (this.consume("]")) return array;
      } while (this.consume(","));
      return this.invalid();
    }
    if (this.consume("true")) return true;
    if (this.consume("false")) return false;
    if (this.consume("null")) return null;
    for (const token of ["NaN", "Infinity", "-Infinity"]) {
      if (this.consume(token)) throw new RequestBindingError("UNSUPPORTED_JSON_NUMBER");
    }
    this.number.lastIndex = this.offset;
    const match = this.number.exec(this.source);
    if (!match) return this.invalid();
    this.offset = this.number.lastIndex;
    bindingNeed(!/[.eE]/.test(match[0]), "UNSUPPORTED_JSON_NUMBER");
    const number = Number(match[0]);
    bindingNeed(Number.isSafeInteger(number), "UNSAFE_JSON_INTEGER");
    return number === 0 ? 0 : number; // Python's integer -0 is 0.
  }
  parse(): JsonValue {
    const result = this.value(0);
    this.whitespace();
    if (this.offset !== this.source.length) this.invalid();
    domain(result);
    return result;
  }
}

/** Strict raw-byte entry for the v1 binding contract; this is not JCS. */
export function parseRequestBindingJson(bytes: Uint8Array): JsonValue {
  bindingNeed(isUint8Array(bytes), "SCHEMA_INVALID");
  bindingNeed(bytes.byteLength <= REQUEST_BINDING_LIMITS.maxBytes, "ARTIFACT_TOO_LARGE");
  let source: string;
  try {
    // Preserve a BOM so the parser rejects it, as Python's UTF-8 entry does.
    source = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch { throw new RequestBindingError("INVALID_JSON"); }
  return new Parser(source).parse();
}

/** Internal canonicalizer: callers must supply values from the strict parser. */
export function bindingCanonicalBytes(value: JsonValue): Uint8Array {
  domain(value);
  const bytes = stableJsonBytes(value);
  bindingNeed(bytes.byteLength <= REQUEST_BINDING_LIMITS.maxBytes, "ARTIFACT_TOO_LARGE");
  return bytes;
}

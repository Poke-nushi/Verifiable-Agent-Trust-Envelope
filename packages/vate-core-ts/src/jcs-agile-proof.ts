import { Buffer } from "node:buffer";
import { createHash, createPublicKey, verify, type KeyObject } from "node:crypto";
import { exact, hex, isObject } from "./binding-support.js";
import { sha256Hex as sha } from "./digest.js";
import { assertUnicode, JCS_INPUT_LIMITS, serialize } from "./jcs.js";
import type { JsonValue } from "./types.js";

export const JCS_AGILE_PROFILE = "vate-jcs-detached-proof-v2";
export const JCS_AGILE_PROOF_LIMIT = 16384;
export type ProofAlgorithm = "ES256" | "ML-DSA-65";
export interface AgileVerificationKey {
  alg: ProofAlgorithm;
  spki_der_base64: string;
  key_sha256: string;
  jwk_akp_pub?: string;
}
export interface AgileSignatureResult {
  profile: typeof JCS_AGILE_PROFILE;
  status: "verified" | "invalid" | "not_assessed";
  reason: string;
  claimed_alg: string | null;
  key_sha256: string | null;
  source_sha256: string | null;
  proof_sha256: string | null;
  canonical_sha256: string | null;
  signing_input_sha256: string | null;
}

// Keep scanning after a number or depth defect. Even a malformed suffix
// beyond the recursion limit takes precedence over both diagnostics.
export function parseAgileJson(bytes: Uint8Array): JsonValue {
  if (bytes.byteLength > JCS_INPUT_LIMITS.maxBytes) throw new TypeError("INPUT_TOO_LARGE");
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  const scalar = /true|false|null|NaN|-?Infinity|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
  type Container = JsonValue[] | Record<string, JsonValue>;
  const root: JsonValue[] = [], stack: Container[] = [];
  let pos = 0, deep = false, unsafe = false;
  function invalid(): never { throw new TypeError("JCS_INVALID_JSON"); }
  function space() {
    while (pos < text.length && /[ \t\n\r]/.test(text[pos]!)) pos++;
  }
  function string(): string {
    const start = pos;
    if (text[pos++] !== '"') invalid();
    while (pos < text.length) {
      const ch = text[pos++];
      if (ch === "\\") pos++;
      else if (ch === '"') {
        const value: string = JSON.parse(text.slice(start, pos));
        assertUnicode(value);
        return value;
      }
    }
    return invalid();
  }
  space();
  let first = true;
  while (stack.length || !root.length) {
    const parent = stack.at(-1) ?? root;
    let key: string | undefined;
    if (stack.length) {
      if (text[pos] === (Array.isArray(parent) ? "]" : "}")) {
        stack.pop();
        pos++;
        space();
        first = false;
        continue;
      }
      if (!first) {
        if (text[pos++] !== ",") invalid();
        space();
      }
      if (!Array.isArray(parent)) {
        key = string();
        space();
        if (Object.hasOwn(parent, key) || text[pos++] !== ":") invalid();
        space();
      }
    }
    const ch = text[pos];
    let value: JsonValue;
    first = ch === "[" || ch === "{";
    if (first) {
      const child: Container = ch === "[" ? [] : Object.create(null);
      value = child;
      stack.push(child);
      if (stack.length > JCS_INPUT_LIMITS.maxDepth) deep = true;
      pos++;
    } else if (ch === '"') {
      value = string();
    } else {
      scalar.lastIndex = pos;
      const token = scalar.exec(text)?.[0];
      if (!token) invalid();
      pos = scalar.lastIndex;
      if (token === "null") value = null;
      else if (token === "true" || token === "false") value = token === "true";
      else {
        value = Number(token);
        if (/[.eE]/.test(token) || !Number.isSafeInteger(value)) unsafe = true;
        if (value === 0) value = 0;
      }
    }
    if (Array.isArray(parent)) parent.push(value);
    else parent[key!] = value;
    space();
  }
  if (pos !== text.length) invalid();
  if (deep) throw new TypeError("JCS_EXCEEDS_MAX_DEPTH");
  if (unsafe) throw new TypeError("JCS_UNSAFE_NUMBER");
  return root[0]!;
}

const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
const shake = (input: Uint8Array, outputLength: number, algorithm: "shake128" | "shake256" = "shake256") =>
  createHash(algorithm, { outputLength }).update(input).digest();

// FIPS 204, ML-DSA-65. Reduce each product before the next multiplication.
// Residues below q keep every butterfly and pointwise product below 2^47.
const q = 8380417, gamma1 = 1 << 19, gamma2 = (q - 1) / 32;
const k = 6, l = 5, tau = 49, beta = 196, omega = 55;
const mod = (n: number) => (n % q + q) % q;
const roots = Array.from({ length: 256 }, (_, i) => {
  let r = 1;
  for (let bit = 0; bit < 8; bit++) {
    r = (r * r) % q;
    if (i & (1 << bit)) r = (r * 1753) % q;
  }
  return r;
});

function transform(a: number[], inverse = false): number[] {
  let index = inverse ? 256 : 0;
  for (let stage = 0; stage < 8; stage++) {
    const width = 1 << (inverse ? stage : 7 - stage);
    for (let start = 0; start < 256; start += 2 * width) {
      const w = roots[inverse ? --index : ++index]!;
      for (let i = start; i < start + width; i++) {
        const u = a[i]!, v = a[i + width]!;
        a[i] = mod(u + (inverse ? v : v * w));
        a[i + width] = mod(inverse ? (v - u) * w : u - v * w);
      }
    }
  }
  return inverse ? a.map(x => x * 8347681 % q) : a;
}

function unpack(bytes: Uint8Array, start: number, bits: 10 | 20): number[] {
  return Array.from({ length: 256 }, (_, i) => {
    const pos = start + Math.floor(i * bits / 8);
    const word = bytes[pos]! | (bytes[pos + 1]! << 8) | ((bytes[pos + 2] ?? 0) << 16);
    return (word >>> ((i * bits) % 8)) & ((1 << bits) - 1);
  });
}

function stream(seed: Uint8Array, algorithm: "shake128" | "shake256") {
  let bytes = shake(seed, 1024, algorithm), offset = 0;
  return () => {
    if (offset === bytes.length) bytes = shake(seed, 2 * offset, algorithm);
    return bytes[offset++]!;
  };
}

function challenge(seed: Uint8Array) {
  const read = stream(seed, "shake256");
  const signs = Array.from({ length: 8 }, read);
  const c = new Array<number>(256).fill(0);
  for (let b = 0; b < tau; b++) {
    const i = 256 - tau + b;
    let j = read();
    while (j > i) j = read();
    c[i] = c[j]!;
    c[j] = 1 - 2 * ((signs[b >> 3]! >> (b % 8)) & 1);
  }
  return transform(c);
}

function useHint(v: number, hint: boolean) {
  const high = Math.floor((v + gamma2 - 1) / (2 * gamma2)) % 16;
  const low = v - high * 2 * gamma2;
  return hint ? (high + (low > 0 && low <= (q - 1) / 2 ? 1 : 15)) % 16 : high;
}

/** Internal decoding boundary, before the challenge comparison. */
export function decodeMlResponse(signature: Uint8Array) {
  if (signature.length !== 3309) return null;
  const hints = signature.subarray(3248);
  const z: number[][] = [];
  for (let col = 0; col < l; col++) {
    const poly = unpack(signature, 48 + col * 640, 20).map(v => gamma1 - v);
    if (poly.some(v => Math.abs(v) >= gamma1 - beta)) return null;
    z.push(poly);
  }
  const rows: Set<number>[] = [];
  let cursor = 0;
  for (let row = 0; row < k; row++) {
    const end = hints[omega + row]!;
    if (end < cursor || end > omega) return null;
    for (let i = cursor + 1; i < end; i++) if (hints[i - 1]! >= hints[i]!) return null;
    rows.push(new Set(hints.subarray(cursor, end)));
    cursor = end;
  }
  if (hints.subarray(cursor, omega).some(x => x !== 0)) return null;
  return { z, rows };
}

/** FIPS 204 algorithms 3 and 8, pure ML-DSA-65 with an empty context. */
export function verifyMlDsa65(pk: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (pk.length !== 1952) return false;
  const response = decodeMlResponse(signature);
  if (!response) return false;
  const { z, rows } = response;
  for (const poly of z) transform(poly);
  const seed = signature.subarray(0, 48);
  const mu = shake(concat(shake(pk, 64), new Uint8Array(2), message), 64);
  const c = challenge(seed), encoded = new Uint8Array(k * 128);
  for (let row = 0; row < k; row++) {
    const t = transform(unpack(pk, 32 + row * 320, 10).map(x => x << 13));
    const w = t.map((v, i) => mod(-v * c[i]!));
    for (let col = 0; col < l; col++) {
      const read = stream(concat(pk.subarray(0, 32), Uint8Array.of(col, row)), "shake128");
      for (let i = 0; i < 256;) {
        const a = read() | (read() << 8) | ((read() & 127) << 16);
        if (a >= q) continue;
        w[i] = mod(w[i]! + a * z[col]![i]!);
        i++;
      }
    }
    const high = transform(w, true).map((v, i) => useHint(v, rows[row]!.has(i)));
    for (let i = 0; i < 256; i += 2) encoded[row * 128 + i / 2] = high[i]! | (high[i + 1]! << 4);
  }
  return shake(concat(mu, encoded), 48).every((x, i) => seed[i] === x);
}

const esPrefix = "3059301306072a8648ce3d020106082a8648ce3d03010703420004";
const mlPrefix = "308207b2300b0609608648016503040312038207a100";
const n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const url = (b: Uint8Array) => Buffer.from(b).toString("base64url");
function segment(s: string) {
  const bytes = Buffer.from(s, "base64url");
  if (!s || url(bytes) !== s) throw new Error();
  return bytes;
}
function scalar(bytes: Uint8Array) {
  const x = BigInt("0x" + Buffer.from(bytes).toString("hex"));
  return x > 0n && x < n;
}
type Key = { alg: "ML-DSA-65"; pk: Uint8Array } | { alg: "ES256"; pk: KeyObject };

function importKey(entry: AgileVerificationKey): Key {
  exact(entry, ["alg", "spki_der_base64", "key_sha256"], ["jwk_akp_pub"]);
  const { alg, spki_der_base64: text } = entry;
  if (typeof text !== "string" || ![124, 2632].includes(text.length)) throw new Error();
  const der = Buffer.from(text, "base64");
  if (der.toString("base64") !== text || sha(der) !== entry.key_sha256) throw new Error();
  if (alg === "ML-DSA-65" && der.length === 1974 && der.toString("hex").startsWith(mlPrefix)) {
    const pk = der.subarray(22);
    if ("jwk_akp_pub" in entry && entry.jwk_akp_pub !== url(pk)) throw new Error();
    return { alg, pk };
  }
  if (alg !== "ES256" || "jwk_akp_pub" in entry || der.length !== 91 || !der.toString("hex").startsWith(esPrefix)) {
    throw new Error();
  }
  const pk = createPublicKey({ key: der, format: "der", type: "spki" });
  if (pk.asymmetricKeyType !== "ec" || pk.asymmetricKeyDetails?.namedCurve !== "prime256v1") throw new Error();
  return { alg, pk };
}

export class JcsAgileVerifier {
  readonly #keys = new Map<string, Key>();
  readonly #enabled: Set<string>;

  constructor(options: { expectedProfile: string; verificationKeys: readonly AgileVerificationKey[];
    enabledAlgorithms?: readonly ProofAlgorithm[] }) {
    try {
      const { verificationKeys: keys, enabledAlgorithms: enabled = ["ES256", "ML-DSA-65"] } = options;
      if (options.expectedProfile !== JCS_AGILE_PROFILE || !Array.isArray(keys) || keys.length < 1 || keys.length > 16 ||
          !Array.isArray(enabled) || !enabled.every(a => a === "ES256" || a === "ML-DSA-65")) throw new Error();
      this.#enabled = new Set(enabled);
      if (this.#enabled.size !== enabled.length) throw new Error();
      for (const entry of keys) {
        const key = importKey(entry);
        if (this.#keys.has(entry.key_sha256)) throw new Error();
        this.#keys.set(entry.key_sha256, key);
      }
    } catch {
      throw new TypeError("SCHEMA_INVALID");
    }
  }

  verify({ source, proof, expectedType }: {
    source: Uint8Array | null; proof: Uint8Array | null; expectedType: string;
  }): AgileSignatureResult {
    const result: AgileSignatureResult = {
      profile: JCS_AGILE_PROFILE, status: "not_assessed", reason: "MISSING_RECEIPT",
      claimed_alg: null, key_sha256: null, source_sha256: null, proof_sha256: null,
      canonical_sha256: null, signing_input_sha256: null,
    };
    const finish = (status: AgileSignatureResult["status"], reason: string) => ({ ...result, status, reason });
    if (source === null) return result;
    try {
      if (!(source instanceof Uint8Array)) return finish("invalid", "INVALID_BYTES");
      if (source.byteLength > JCS_INPUT_LIMITS.maxBytes) return finish("invalid", "INPUT_TOO_LARGE");
      source = new Uint8Array(source);
      if (source.byteLength > JCS_INPUT_LIMITS.maxBytes) return finish("invalid", "INPUT_TOO_LARGE");
      if (proof !== null) {
        if (!(proof instanceof Uint8Array)) return finish("invalid", "INVALID_BYTES");
        if (proof.byteLength > JCS_AGILE_PROOF_LIMIT) return finish("invalid", "INPUT_TOO_LARGE");
        proof = new Uint8Array(proof);
        if (proof.byteLength > JCS_AGILE_PROOF_LIMIT) return finish("invalid", "INPUT_TOO_LARGE");
      }
    } catch {
      return finish("invalid", "INVALID_BYTES");
    }
    result.source_sha256 = sha(source);
    if (proof === null) return finish("not_assessed", "MISSING_PROOF");
    result.proof_sha256 = sha(proof);
    let protectedPart: string, sig: Uint8Array, alg: string, kid: string, typ: string;
    try {
      const parts = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(proof).split(".");
      if (parts.length !== 3 || parts[1] !== "") throw new Error();
      protectedPart = parts[0]!;
      sig = segment(parts[2]!);
      const bytes = segment(protectedPart);
      const header: unknown = parseAgileJson(bytes);
      if (!isObject(header) || typeof header.alg !== "string" || !header.alg || /[^\x20-\x7e]/.test(header.alg) ||
          !hex(header.kid) || typeof header.typ !== "string") throw new Error();
      ({ alg, kid, typ } = header);
      result.claimed_alg = alg;
      result.key_sha256 = kid;
      if (Object.keys(header).length !== 3) return finish("not_assessed", "UNSUPPORTED_PROTECTED_HEADER");
    } catch {
      return finish("invalid", "INVALID_DETACHED_JWS");
    }
    if (alg === "none") return finish("invalid", "ALG_NONE_FORBIDDEN");
    if (!this.#enabled.has(alg)) return finish("not_assessed", "UNSUPPORTED_ALGORITHM");
    if (typ !== expectedType) return finish("invalid", "RECEIPT_TYPE_MISMATCH");
    if (sig.length !== (alg === "ES256" ? 64 : 3309)) return finish("invalid", "INVALID_DETACHED_JWS");
    const key = this.#keys.get(kid);
    if (!key) return finish("not_assessed", "UNKNOWN_KEY");
    if (alg !== key.alg) return finish("invalid", "KEY_ALGORITHM_MISMATCH");
    let canonical: Uint8Array;
    try {
      canonical = new TextEncoder().encode(serialize(parseAgileJson(source)));
    } catch (error) {
      if (error instanceof TypeError && ["JCS_EXCEEDS_MAX_DEPTH", "JCS_UNSAFE_NUMBER"].includes(error.message))
        return finish("invalid", error.message);
      return finish("invalid", "JCS_INVALID_JSON");
    }
    const input = new TextEncoder().encode(protectedPart + "." + url(canonical));
    result.canonical_sha256 = sha(canonical);
    result.signing_input_sha256 = sha(input);
    const ok = key.alg === "ML-DSA-65" ? verifyMlDsa65(key.pk, input, sig) :
      scalar(sig.subarray(0, 32)) && scalar(sig.subarray(32)) &&
      verify("sha256", input, { key: key.pk, dsaEncoding: "ieee-p1363" }, sig);
    return ok ? finish("verified", "SIGNATURE_VERIFIED") : finish("invalid", "SIGNATURE_MISMATCH");
  }
}

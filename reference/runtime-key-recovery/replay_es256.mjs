// Read-only ES256 excerpt reader. No imports from the Python recovery implementation.
import { createPublicKey, verify } from 'node:crypto';
import { sha, require, object, exact, digest, canonical, STATUS, utf8, parse, readManifest, fileRef,
  url64, pemDer, Unavailable, selection, signed, KeyStatus, runReader } from './replay_common.mjs';

export { parse };

const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const FIELD = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004', 'hex');
function number(raw) { return BigInt('0x' + raw.toString('hex')); }
function point(der) {
  require(der.length === 91 && der.subarray(0, PREFIX.length).equals(PREFIX), 'expected P-256 SPKI');
  const x = number(der.subarray(-64, -32)), y = number(der.subarray(-32));
  require(x < FIELD && y < FIELD && ((y * y - x * x * x + 3n * x - B) % FIELD + FIELD) % FIELD === 0n,
    'invalid P-256 point');
  return der;
}
const pem = text => point(pemDer(text));
function cryptoCall(fn) {
  try { return fn(); } catch {
    // An error on a selected key or signature cannot establish lack of ES256 support.
    throw new Unavailable('verification_unavailable', 'crypto_operation_failed');
  }
}
function inputs(path) {
  const { raw, request, root } = readManifest(path);
  exact(request, ['format', 'selection', 'notices', 'queries']);
  require(request.format === 'vate-es256-status-replay-1');
  const selection = fileRef(root, request.selection);
  require(Array.isArray(request.notices) && request.notices.length > 0 && request.notices.length <= 64 &&
    Array.isArray(request.queries) && request.queries.length <= 64);
  const ids = new Set(); let previous = 0;
  const notices = request.notices.map(entry => {
    exact(entry, ['id', 'original', 'at']);
    require(typeof entry.id === 'string' && entry.id && !ids.has(entry.id)); ids.add(entry.id);
    require(Number.isSafeInteger(entry.at) && entry.at >= previous); previous = entry.at;
    return [entry, fileRef(root, entry.original)];
  });
  ids.clear();
  const queries = request.queries.map(entry => {
    exact(entry, ['id', 'original', 'format', 'role', 'context']);
    require(typeof entry.id === 'string' && entry.id && !ids.has(entry.id)); ids.add(entry.id);
    require(['spki-pem', 'jwk', 'jwk-thumbprint'].includes(entry.format));
    require(entry.role === null || typeof entry.role === 'string' && Array.from(entry.role).length > 0 && Array.from(entry.role).length <= 128);
    require(entry.context === null || digest(entry.context));
    return [entry, fileRef(root, entry.original)];
  });
  return { raw, selection, notices, queries };
}

function readNotice(raw, authority) {
  const scalars = sig => sig.length === 64 && [sig.subarray(0, 32), sig.subarray(32)]
    .every(s => number(s) > 0n && number(s) < ORDER);
  return signed(raw, 'ES256', STATUS, scalars, (input, sig) => cryptoCall(() => {
    const key = createPublicKey({ key: authority, format: 'der', type: 'spki' });
    const verdict = verify('sha256', input, { key, dsaEncoding: 'ieee-p1363' }, sig);
    if (typeof verdict !== 'boolean') throw new Error('missing signature verdict');
    return verdict;
  }));
}

function jwk(raw) {
  const data = parse(raw);
  require(object(data) && data.kty !== 'oct' &&
    !['d', 'k', 'p', 'q', 'dp', 'dq', 'qi', 'oth'].some(k => Object.hasOwn(data, k)), 'expected public JWK');
  require(typeof data.kty === 'string' && data.kty, 'missing JWK key type');
  require(data.kty !== 'EC' || typeof data.crv === 'string' && data.crv, 'missing EC curve');
  for (const field of ['kid', 'alg', 'use'])
    require(!Object.hasOwn(data, field) || typeof data[field] === 'string' && data[field]);
  const ops = data.key_ops;
  require(ops === undefined || Array.isArray(ops) && ops.every(op => typeof op === 'string' && op) && new Set(ops).size === ops.length);
  const incompatible = (data.alg ?? 'ES256') !== 'ES256' || (data.use ?? 'sig') !== 'sig' ||
    (ops !== undefined && (ops.length !== 1 || ops[0] !== 'verify'));
  if (data.kty !== 'EC' || data.crv !== 'P-256')
    return { constraints: incompatible ? 'incompatible' : 'unresolved' };

  const x = url64(data.x), y = url64(data.y);
  require(x.length === 32 && y.length === 32);
  point(Buffer.concat([PREFIX, x, y]));
  const core = { crv: data.crv, kty: data.kty, x: data.x, y: data.y };
  const extra = Object.keys(data).some(k => !['kty', 'crv', 'x', 'y', 'kid', 'alg', 'use', 'key_ops'].includes(k));
  const constraints = incompatible ? 'incompatible' : extra ? 'unresolved' : 'compatible';
  return { core, constraints, thumbprint: sha(canonical(core)) };
}
function lookupMaterial(format, raw) {
  if (format === 'spki-pem') return { fingerprint: sha(pem(utf8.decode(raw))), constraints: 'compatible' };
  if (format === 'jwk') return jwk(raw);
  const data = parse(raw); exact(data, ['alg', 'format', 'value']);
  require(data.alg === 'sha-256' && data.format === 'jwk-thumbprint' && digest(data.value));
  return { thumbprint: data.value, constraints: 'unresolved' };
}
function lookup(entry, raw, material, selected) {
  const { core, thumbprint = null, constraints } = material;
  let fingerprint = material.fingerprint ?? null;
  if (core) {
    const der = cryptoCall(() => createPublicKey({ key: core, format: 'jwk' }).export({ format: 'der', type: 'spki' }));
    fingerprint = sha(point(der));
  }
  const identity = fingerprint === null ? 'unresolved' : fingerprint === selected.runtime ? 'same' : 'different';
  const scope = entry.role === null || entry.context === null ? 'unresolved' :
    entry.role === 'runtime' && entry.context === selected.context ? 'same' : 'outside';
  return { id: entry.id, original_sha256: sha(raw), format: entry.format,
    selected_role: entry.role, selected_context_sha256: entry.context,
    spki_sha256: fingerprint, jwk_thumbprint_sha256: thumbprint,
    identity, scope, constraints };
}

export function replay(path) {
  const input = inputs(path);
  const selected = selection(input.selection, 'local-runtime-key-recovery-v1', pem);
  // An unavailable JWK importer must not hide a later malformed lookup.
  const materials = input.queries.map(([entry, raw]) => lookupMaterial(entry.format, raw));
  const queries = input.queries.map(([entry, raw], i) => lookup(entry, raw, materials[i], selected));
  const state = new KeyStatus();
  const observations = input.notices.map(([entry, raw]) => {
    const { claims, header, signature } = readNotice(raw, selected.authority);
    const outcome = state.observe(raw, claims, entry.at, selected.context, selected.runtime);
    return { id: entry.id, original_sha256: sha(raw), at: entry.at, signature,
      authenticated_header: header, authenticated_payload: claims, outcome,
      first_revocation_sha256: state.revoked };
  });
  const { revoked } = state;
  // Identity checks alone never produce a provisional revocation finding.
  for (const query of queries) {
    const { identity, scope, constraints } = query;
    query.revocation = identity === 'different' || scope === 'outside' || constraints === 'incompatible' ? 'not_applied' :
      identity === 'same' && scope === 'same' && constraints === 'compatible' ? (revoked ? 'key_revoked' : 'none_observed') : 'unresolved';
    query.first_revocation_sha256 = query.revocation === 'key_revoked' ? revoked : null;
  }
  return { verified: true, input_sha256: sha(input.raw), context_sha256: selected.context,
    runtime_spki_sha256: selected.runtime, status_authority_spki_sha256: sha(selected.authority),
    operation_authorization: 'not_evaluated', scope: 'selected-notices-only', observations, queries };
}

runReader(import.meta, replay);

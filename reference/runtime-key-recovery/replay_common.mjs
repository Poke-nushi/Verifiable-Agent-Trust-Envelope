// Shared by the two Node readers. The Python receiver has its own parser and state.
import { createHash } from 'node:crypto';
import { openSync, closeSync, readSync, fstatSync, lstatSync, statSync, realpathSync, constants } from 'node:fs';
import { dirname, resolve, isAbsolute, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

const sha = raw => createHash('sha256').update(raw).digest('hex');
class InvalidInput extends Error {}
const require = (ok, message = 'invalid input') => { if (!ok) throw new InvalidInput(message); };
const malformed = err => err instanceof InvalidInput || err instanceof SyntaxError ||
  err.code === 'ERR_ENCODING_INVALID_ENCODED_DATA';
const object = v => v !== null && typeof v === 'object' &&
  (Object.getPrototypeOf(v) === null || Object.getPrototypeOf(v) === Object.prototype);
const fieldsAre = (v, fields) => object(v) && Object.keys(v).length === fields.length && fields.every(k => Object.hasOwn(v, k));
const exact = (v, fields) => require(fieldsAre(v, fields));
const digest = v => typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
const whole = v => typeof v === 'bigint' || Number.isSafeInteger(v);
const canonical = v => typeof v === 'bigint' ? v.toString() : object(v) ?
  '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}' : JSON.stringify(v);
const STATUS = 'vate-recovery-key-status+jws';

// Only the signed segments use the historical reader's JSON byte detection.
// Keep the compact JWS untouched for verification and the revocation digest.
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
function signedJsonText(raw, countLabel = false) {
  const mark = raw.length >= 4 ? raw.readUInt32BE() : null;
  const prefix = raw.length >= 2 ? raw.readUInt16BE() : null;
  let width, little, offset = 0;
  if (mark === 0x0000feff || mark === 0xfffe0000) {
    width = 4;
    offset = 4;
    little = mark === 0xfffe0000;
  } else if (prefix === 0xfeff || prefix === 0xfffe) {
    width = 2;
    offset = 2;
    little = prefix === 0xfffe;
  } else if (raw.length >= 4 && (raw[0] === 0 || raw[1] === 0)) {
    // The first JSON token or whitespace starts with an ASCII character.
    little = raw[0] !== 0;
    width = (little ? raw[2] === 0 && raw[3] === 0 : raw[1] === 0) ? 4 : 2;
  } else {
    if (raw.length >= 3 && raw.readUIntBE(0, 3) === 0xefbbbf) offset = 3;
    // The archived decoder preserves isolated surrogates. Decode the
    // surrounding chunks strictly, including any other malformed bytes.
    let text = '';
    for (let i = offset; i + 2 < raw.length; i++) {
      if (raw[i] === 0xed && (raw[i + 1] & 0xe0) === 0xa0 && (raw[i + 2] & 0xc0) === 0x80) {
        text += utf8.decode(raw.subarray(offset, i));
        const unit = 0xd000 | ((raw[i + 1] & 63) << 6) | (raw[i + 2] & 63);
        text += countLabel ? 'x' : String.fromCharCode(unit);
        offset = i + 3;
      }
    }
    return text + utf8.decode(raw.subarray(offset));
  }
  require(raw.length % width === 0, 'truncated JSON code unit');
  if (width === 2) {
    const units = raw.subarray(offset);
    const text = (little ? units : Buffer.from(units).swap16()).toString('utf16le');
    return countLabel ? text.toWellFormed() : text;
  }
  let text = '';
  for (let i = offset; i < raw.length; i += 4) {
    const cp = little ? raw.readUInt32LE(i) : raw.readUInt32BE(i);
    require(cp <= 0x10ffff, 'invalid UTF-32 code point');
    text += countLabel && cp >= 0xd800 && cp <= 0xdfff ? 'x' : String.fromCodePoint(cp);
  }
  return text;
}

function validLabel(kid, headerBytes) {
  if (typeof kid !== 'string' || !kid.length) return false;
  if (kid.length <= 128) return true;
  // JS can join two separately encoded surrogate code points into one
  // character. For counting only, give each isolated unit one position
  // before JSON escape processing. Never change the header or signing input.
  const counted = JSON.parse(signedJsonText(headerBytes, true)).kid;
  return Array.from(counted).length <= 128;
}

// JSON.parse alone discards duplicate members and integer/decimal distinctions.
export function parse(raw, signedSegment = false) {
  const text = signedSegment ? signedJsonText(raw) : utf8.decode(raw);
  let pos = 0;
  const space = () => { while (/[ \r\n\t]/.test(text[pos] ?? 'x')) pos++; };
  function string() {
    const start = pos++;
    while (pos < text.length) {
      const char = text[pos++];
      if (char === '\\') pos++;
      else if (char === '"') return JSON.parse(text.slice(start, pos));
    }
    throw new InvalidInput('unterminated string');
  }
  function value(depth) {
    space();
    if (text[pos] === '"') return string();
    if (text[pos] === '{' || text[pos] === '[') {
      require(depth < 32, 'JSON nesting limit');
      const map = text[pos++] === '{', end = map ? '}' : ']';
      const result = map ? Object.create(null) : [];
      space();
      if (text[pos] === end) { pos++; return result; }
      while (true) {
        space();
        if (map) {
          require(text[pos] === '"');
          const key = string();
          require(!Object.hasOwn(result, key), 'duplicate JSON member');
          space(); require(text[pos++] === ':');
          result[key] = value(depth + 1);
        } else result.push(value(depth + 1));
        space();
        if (text[pos] === end) { pos++; return result; }
        require(text[pos++] === ',');
      }
    }
    for (const [token, val] of [['true', true], ['false', false], ['null', null]]) {
      if (text.startsWith(token, pos)) { pos += token.length; return val; }
    }
    const token = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(text.slice(pos))?.[0];
    require(token !== undefined);
    pos += token.length;
    const n = Number(token);
    require(Number.isFinite(n));
    if (!/[.eE]/.test(token)) return Number.isSafeInteger(n) ? n : BigInt(token);
    return new Number(n); // Boxed decimals cannot pass integer-field checks.
  }
  const result = value(0);
  space(); require(pos === text.length);
  return result;
}

function read(path, limit = 1024 * 1024) {
  // Opening sockets and devices can fail with platform-specific errors.
  // Still check the opened descriptor in case the path changed.
  require(lstatSync(path).isFile(), 'expected a regular file');
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = fstatSync(fd);
    require(info.isFile() && info.nlink === 1 && info.size <= limit, 'unsafe or oversized file');
    // Some filesystems report an approximate size. Limit both the metadata
    // and the bytes read, and retain only a small buffer for small originals.
    let buffer = Buffer.alloc(info.size + 1);
    let length = 0;
    for (;;) {
      const count = readSync(fd, buffer, length, buffer.length - length, null);
      if (!count) break;
      length += count;
      require(length <= limit, 'oversized file');
      if (length === buffer.length) {
        const larger = Buffer.alloc(limit + 1);
        buffer.copy(larger);
        buffer = larger;
      }
    }
    const bytes = buffer.subarray(0, length);
    if (length === info.size) return bytes;
    require(fstatSync(fd).size === info.size, 'file size changed during read');
    return Buffer.from(bytes);
  } finally { closeSync(fd); }
}
function resolvedPath(path) {
  // Reject undecodable link destinations before reusing the resolved name.
  return utf8.decode(realpathSync.native(path, { encoding: 'buffer' }));
}
function readManifest(path) {
  // Like Python's Path, drop "." and empty components but leave ".." for the OS.
  // Open the original path first so missing or non-directory components fail
  // and the final component still goes through the regular-file checks.
  const parts = path.split(sep).filter(part => part && part !== '.');
  const manifest = (isAbsolute(path) ? sep : '') + parts.join(sep);
  const raw = read(manifest);
  return { raw, request: parse(raw), root: resolvedPath(dirname(manifest)) };
}
function insideDirectory(root, path) {
  // A directory link can spell an ancestor differently on a folding volume.
  // Compare exact filesystem identities without folding names on other volumes.
  const base = statSync(root, { bigint: true });
  let parent = dirname(resolvedPath(path));
  while (true) {
    const dir = statSync(parent, { bigint: true });
    if (dir.dev === base.dev && dir.ino === base.ino) return true;
    const next = dirname(parent);
    if (next === parent) return false;
    parent = next;
  }
}
function fileRef(root, ref) {
  exact(ref, ['path', 'sha256']);
  require(typeof ref.path === 'string' && ref.path.length && ref.path.isWellFormed() && digest(ref.sha256));
  require(!isAbsolute(ref.path) && !ref.path.split(sep).includes('..'));
  const path = resolve(root, ref.path);
  require(insideDirectory(root, path), 'input outside selected directory');
  const raw = read(path);
  require(sha(raw) === ref.sha256, 'selected original digest mismatch');
  return raw;
}
function url64(text) {
  require(typeof text === 'string' && /^[A-Za-z0-9_-]+$/.test(text));
  const raw = Buffer.from(text, 'base64url');
  require(raw.toString('base64url') === text);
  return raw;
}
function pemDer(text) {
  require(typeof text === 'string' && text.length > 0 && text.length <= 4096);
  const match = /^-----BEGIN PUBLIC KEY-----\n([A-Za-z0-9+/=\n]+)-----END PUBLIC KEY-----\n$/.exec(text);
  require(match);
  const lines = match[1].split('\n'); require(lines.pop() === '');
  require(lines.length > 0 && lines.slice(0, -1).every(line => line.length === 64) &&
    lines.at(-1).length > 0 && lines.at(-1).length <= 64);
  const body = lines.join(''), der = Buffer.from(body, 'base64');
  require(der.toString('base64') === body);
  return der;
}
class Unavailable extends Error {
  constructor(error, detail) { super(error); this.error = error; this.detail = detail; }
}
function demoDomain(value) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return true;
  if (typeof value === 'number') return Number.isSafeInteger(value);
  if (Array.isArray(value)) return value.every(demoDomain);
  return object(value) && Object.values(value).every(demoDomain);
}
const uuid = value => typeof value === 'string' && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(value);

function selection(raw, profile, parseKey) {
  const data = parse(raw);
  require(demoDomain(data));
  const fields = ['profile', 'lineage', 'agent', 'runtime', 'receiver', 'provider', 'resource',
    'policy', 'initial_key', 'status_authority', 'recovery_authority', 'permit_authority'];
  if (profile === 'local-runtime-key-recovery-ml-dsa-65-v1') {
    fields.push('predecessor');
    require(object(data) && data.predecessor === null, 'mixed recovery is outside this excerpt');
  }
  exact(data, fields);
  require(data.profile === profile && data.agent === 'urn:vate:demo:requester' &&
    data.runtime === 'urn:vate:demo:file-provider' && uuid(data.lineage));
  for (const field of ['provider', 'receiver', 'resource'])
    require(typeof data[field] === 'string' && data[field].length && Array.from(data[field]).length <= 256);
  const keys = ['initial_key', 'status_authority', 'recovery_authority', 'permit_authority'].map(k => parseKey(data[k]));
  require(new Set(keys.map(sha)).size === 4, 'keys must have distinct roles');
  const [initial, authority, recovery, permit] = keys;
  return { context: sha(raw), data, runtime: sha(initial), authority, recovery, permit };
}

function signed(raw, algorithm, purpose, checkSignature, verify) {
  let parts, header, body, sig;
  try {
    require(raw.length > 0 && raw.length <= 65536 && raw.every(b => b < 128));
    parts = raw.toString('ascii').split('.'); require(parts.length === 3);
    const headerBytes = url64(parts[0]);
    header = parse(headerBytes, true);
    body = parse(url64(parts[1]), true);
    sig = url64(parts[2]);
    require(demoDomain(header) && demoDomain(body));
    exact(header, ['alg', 'kid', 'typ']);
    require(header.alg === algorithm && header.typ === purpose && validLabel(header.kid, headerBytes) && object(body));
    require(checkSignature(sig));
  } catch (err) {
    if (!malformed(err)) throw err;
    return { claims: null, header: null, signature: 'not_checked' };
  }
  // Only format errors count as not_checked. A failed backend must stop the entire read.
  const valid = verify(Buffer.from(parts[0] + '.' + parts[1], 'ascii'), sig);
  return { claims: valid ? body : null, header: valid ? header : null, signature: valid ? 'valid' : 'invalid' };
}

class KeyStatus {
  versions = new Map();
  revoked = null;
  conflict = false;
  highest = 0n;

  observe(raw, claims, at, context, target) {
    const now = BigInt(at);
    let outcome = 'status_invalid';
    const fields = ['context', 'runtime_key', 'sequence', 'state', 'issued_at', 'expires_at'];
    if (claims && fieldsAre(claims, fields) &&
        claims.context === context && claims.runtime_key === target &&
        whole(claims.sequence) && BigInt(claims.sequence) >= 1n && whole(claims.issued_at) && whole(claims.expires_at) &&
        BigInt(claims.issued_at) >= 0n && BigInt(claims.issued_at) <= now && BigInt(claims.issued_at) < BigInt(claims.expires_at) &&
        BigInt(claims.expires_at) <= BigInt(claims.issued_at) + 60n && ['active', 'suspended', 'revoked'].includes(claims.state)) {
      const seq = BigInt(claims.sequence), identity = sha(canonical(claims));
      if (this.versions.has(seq) && this.versions.get(seq) !== identity) this.conflict = true;
      if (!this.versions.has(seq)) this.versions.set(seq, identity);
      if (seq > this.highest) this.highest = seq;
      if (claims.state === 'revoked' && this.revoked === null) this.revoked = sha(raw);
      outcome = this.revoked !== null ? 'key_revoked' : this.conflict ? 'status_conflict' :
        seq < this.highest || now >= BigInt(claims.expires_at) ? 'status_stale' : claims.state === 'active' ? 'active' : 'key_suspended';
    }
    return outcome;
  }
}

function runReader(meta, replay) {
  const entry = process.argv[1];
  if (!entry || entry === '-' || meta.main === false) return;
  // Older runtimes lack import.meta.main. Under -e the first argument
  // can be arbitrary caller data, including a name that does not exist.
  if (meta.main === undefined) {
    if (process.execArgv.some(arg => ['-e', '-p', '-pe', '-ep', '--eval', '--print'].includes(arg) ||
        arg.startsWith('--eval=') || arg.startsWith('--print='))) return;
    try {
      if (meta.url !== pathToFileURL(realpathSync(entry)).href) return;
    } catch {
      return;
    }
  }
  const args = process.argv.slice(2);
  if (args.length === 1 && ['-h', '--help'].includes(args[0])) {
    console.log(`Usage: node ${entry} [--] INPUT`);
    return;
  }
  let report;
  try {
    const escaped = args[0] === '--';
    if (escaped) args.shift();
    require(args.length === 1 && (escaped || args[0] === '-' || !args[0].startsWith('-')),
      'expected one receiver input file');
    if (Number(process.versions.node.split('.')[0]) < 22)
      throw new Unavailable('verification_unavailable', 'unsupported_runtime');
    report = replay(args[0]);
  } catch (err) {
    if (err instanceof Unavailable) {
      report = { verified: false, error: err.error,
        [err.error === 'algorithm_unsupported' ? 'algorithm' : 'reason']: err.detail };
      process.exitCode = 2;
    } else if (malformed(err) || ['ENOENT', 'ENOTDIR', 'EISDIR', 'ELOOP', 'ENAMETOOLONG',
      'EACCES', 'EPERM', 'ERR_INVALID_ARG_VALUE'].includes(err.code)) {
      report = { verified: false, error: 'invalid_input_or_history' };
      process.exitCode = 1;
    } else {
      report = { verified: false, error: 'verification_unavailable',
        reason: err.syscall || ['EIO', 'EMFILE', 'ENFILE'].includes(err.code) ? 'io_failed' : 'reader_failed' };
      process.exitCode = 2;
    }
  }
  process.stdout.write(JSON.stringify(report) + '\n');
}

export { sha, require, object, fieldsAre, exact, digest, canonical, STATUS, utf8, read, readManifest, fileRef,
  url64, pemDer, Unavailable, uuid, selection, signed, KeyStatus, runReader };

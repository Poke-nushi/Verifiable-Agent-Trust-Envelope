// Inputs for this comparison come from one fixed AMEP revision.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

// To change revisions, review both modules and the 15 inputs before updating
// their file hashes. Check the canonical A3 packet and four ordered histories
// against the new source. Keep the commit in pins, CI and README in sync.
export const pins = JSON.parse(readFileSync(new URL('./pins.json', import.meta.url)));
export const task = 'interop/a2a-open-task';
export const custody = `${task}/receipt-custody`;
export const completion = `${custody}/presented/e2-reference-bytes-unavailable.json`;
export const sha = bytes => createHash('sha256').update(bytes).digest('hex');

export function checked(file, expected, revision) {
  const bytes = readFileSync(file);
  const hint = revision ? ` (expected AMEP ${revision})` : '';
  assert.equal(sha(bytes), expected, `Unexpected bytes in ${file}${hint}`);
  return bytes;
}

export function source(root, file) {
  return checked(join(root, file), pins.files[file], pins.commit);
}

// Import the two checked buffers together, without resolving modules in the supplied checkout.
export async function verifier(root) {
  const dir = mkdtempSync(join(tmpdir(), 'amep-verifier-'));
  try {
    for (const name of ['core.mjs', 'node.mjs']) {
      writeFileSync(join(dir, name), source(root, `packages/js/src/${name}`), { flag: 'wx' });
    }
    const { canon, digest, ed25519StrictOk, parseStrict } = await import(pathToFileURL(join(dir, 'core.mjs')));
    const { sigOk, verifyPacket } = await import(pathToFileURL(join(dir, 'node.mjs')));
    const utf8 = new TextDecoder('utf-8', { fatal: true });
    const parse = bytes => parseStrict(utf8.decode(bytes));
    return { canon, digest, ed25519StrictOk, parse, sigOk, verifyPacket };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// Also check the gate's second receipt, even though it never enters the referenced packet.
export function proof(engine, keys, record, kid) {
  const key = keys[kid];
  const p = record.proof;
  const valid = p.kid === kid && p.v === 2 && p.alg === 'Ed25519' && key.alg === p.alg
    && engine.ed25519StrictOk(key.x, p.sig) && engine.sigOk(record, key);
  assert.ok(valid, `Invalid test signature for ${record.id}`);
}

export function assess(engine, keys, packet, state = {}) {
  const { results, verdict } = engine.verifyPacket(structuredClone(packet), keys, { state });
  assert.equal(results.length, 1);
  const { id, outcome, invariant, blame, gaps } = results[0];
  assert.equal(id, packet.invocations[0].id);
  assert.deepEqual([verdict.outcome, verdict.invariant], [outcome, invariant]);
  return { outcome, invariant, blame: blame ?? null, gaps: gaps ?? [] };
}

import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { pins, verifier } from './amep.mjs';
import { capture, reopen } from './handoff.mjs';
import { compare } from './compare.mjs';

const [root, mode, destination] = process.argv.slice(2);
if (!root || !(process.argv.length === 3 ||
    (process.argv.length === 5 && ['save', 'read'].includes(mode) && destination))) {
  throw new Error('Usage: node replay.mjs AMEP_CHECKOUT [save NEW_DIRECTORY | read DIRECTORY]');
}

// Reserve a new name, even if an existing directory happens to be empty.
function publish(dir, target) {
  mkdirSync(target, { mode: 0o700 });
  try {
    renameSync(dir, target);
  } catch (error) {
    rmdirSync(target);
    throw error;
  }
}

const engine = await verifier(root);
const expected = JSON.parse(readFileSync(new URL('./expected.json', import.meta.url)));
// Stage saves on the same filesystem as the destination until replay succeeds.
const parent = mode === 'save' ? dirname(destination) : tmpdir();
const temp = mode === 'read' ? null : mkdtempSync(join(parent, '.amep-handoff-'));
try {
  const dir = temp ? join(temp, 'transfer') : destination;
  if (mode !== 'read') {
    capture(root, engine, dir);
    console.error(`AMEP ${pins.commit.slice(0, 7)}: 5 custody cases matched`);
  }
  const result = compare(engine, reopen(dir, engine));
  assert.deepEqual(result, expected);
  if (mode === 'save') publish(dir, destination);
  console.error('4 retrieval histories and 8 assessments of the same retry matched');
  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
} finally {
  if (temp) rmSync(temp, { recursive: true, force: true });
}

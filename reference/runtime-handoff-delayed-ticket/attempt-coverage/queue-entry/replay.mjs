import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadVerifier } from '../amep.mjs';
import { capture } from './capture.mjs';
import { bothOperators } from './review.mjs';

const here = fileURLToPath(new URL('.', import.meta.url));
const names = ['receiver', 'handoff', 'queue', 'verifier'];
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const encode = value => Buffer.from(JSON.stringify(value, null, 2) + '\n');

function read(directory, pins) {
  const inputs = {};
  for (const name of names) {
    const file = name + '.json';
    const bytes = readFileSync(join(directory, file));
    assert.equal(hash(bytes), pins[file], 'Unexpected bytes: ' + file);
    inputs[name] = JSON.parse(bytes);
  }
  return inputs;
}

function generate(directory, sdk) {
  const inputs = capture(sdk);
  const folder = join(directory, 'inputs');
  const pins = {};
  mkdirSync(directory);
  mkdirSync(folder);
  for (const name of names) {
    const file = name + '.json';
    const bytes = encode(inputs[name]);
    pins[file] = hash(bytes);
    writeFileSync(join(folder, file), bytes, { flag: 'wx' });
  }
  writeFileSync(join(directory, 'pins.json'), encode(pins), { flag: 'wx' });
  return read(folder, pins);
}

function describe(a2) {
  if (!a2.entries.length) return 'No A2 entry at handoff. Check with the sender.';
  if (!a2.presentations.length) return 'A2 absent from verifier inputs. Show the verifier the signed call from the queue.';
  if (!a2.statement) return 'A2 presented without an outcome. Ask the provider what happened to A2.';
  return 'A2 presented with signed not_executed from ' + a2.statement.observer +
    ' in packet ' + a2.statement.packet + '.';
}

function print({ operator, hostOperator, sameOperator, histories }) {
  const source = sameOperator ? 'host report only' : 'separate operator assumed';
  console.log('Queue ' + operator + ' | host ' + hostOperator + ' | ' + source);
  for (const [name, reviews] of Object.entries(histories)) {
    for (const { packet, retry, attempts } of reviews) {
      const gap = retry.gaps.map(g => ' / ' + g.need).join('');
      console.log(name + ' packet ' + packet + ' | A3 ' + retry.outcome + gap + ' | ' + describe(attempts[1]));
    }
  }
}

const [option, checkout, mode, path, pinFile, ...extra] = process.argv.slice(2);
if (option !== '--amep' || !checkout?.trim() || extra.length ||
    (mode !== undefined && (!['--inputs', '--capture'].includes(mode) || !path?.trim())) ||
    (pinFile !== undefined && (mode !== '--inputs' || !pinFile.trim()))) {
  console.error('Usage: node replay.mjs --amep CHECKOUT [--inputs DIR [TRUSTED_PINS_JSON] | --capture NEW_DIR]');
  process.exit(64);
}
const sdk = await loadVerifier(checkout);
const inputs = mode === '--capture' ? generate(path, sdk) :
  read(path ?? join(here, 'inputs'), JSON.parse(readFileSync(pinFile ?? join(here, 'pins.json'))));
const reports = bothOperators(inputs, sdk);
const { handoff, queue, receiver } = inputs;
console.log('Signed queue entries | at handoff ' + handoff.count + ' | at review ' + queue.checkpoint.count);
for (const [label, id] of Object.entries(receiver.attempts)) {
  const entries = queue.entries.filter(e => e.invocation.id === id);
  for (const entry of entries) {
    console.log(label + ' | entry ' + entry.seq + ' | ' + id + ' | ' + entry.invocation_digest);
  }
}
reports.forEach(print);

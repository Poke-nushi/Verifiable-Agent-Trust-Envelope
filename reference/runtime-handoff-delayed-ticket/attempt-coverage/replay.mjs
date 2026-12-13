// Run from any working directory. These pins cover the exact bytes, including line endings.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { compare, loadVerifier } from './amep.mjs';
import { checkExample, checkHandoffs } from './handoff.mjs';

const args = process.argv.slice(2);
if (args.length && (args.length !== 2 || args[0] !== '--amep' || !args[1].trim())) {
  console.error('Usage: node replay.mjs [--amep PATH_TO_TRUSTED_AMEP_CHECKOUT]');
  process.exit(64);
}

function record(name, sha256) {
  const bytes = readFileSync(new URL('records/' + name + '.json', import.meta.url));
  assert.equal(createHash('sha256').update(bytes).digest('hex'), sha256, 'Unexpected bytes: ' + name + '.json');
  return bytes;
}

const context = record('context', 'c8a9a1327696068953ff0d12788d8fb432bf0cb48b46ed16dc0520d5a3c9110d');
const bundle = JSON.parse(record('final', '50e15df2064052cb62219e03edf11684f0f35d4ff52100e53681f7e13abd3158'));
const operation = JSON.parse(record('operation', '0a97fcc7ea35f0f3c0ff4774166e626854f1718673cc3b31774e15b6693862f0'));
const example = JSON.parse(record('amep', '611f0fedf6e94b8a7590f5b026735b725001d24f6ad5aa8ce44828e78b020f4b'));

const ids = checkHandoffs(context, operation, bundle);
checkExample(example, operation, bundle, ids);
if (args.length) {
  compare(example, operation, await loadVerifier(args[1]));
} else {
  console.log('Fixed records only. Pass --amep PATH to run the AMEP comparison.');
}

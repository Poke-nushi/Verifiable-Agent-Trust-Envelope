import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync,
  symlinkSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { completion, custody, pins, source, task, verifier } from './amep.mjs';
import { capture, observe, reopen } from './handoff.mjs';
import { compare } from './compare.mjs';

const configured = process.env.VATE_AMEP_CHECKOUT;
assert.ok(configured, 'Set VATE_AMEP_CHECKOUT to the pinned AMEP checkout');
// Resolve before the CLI tests change the child's working directory.
const checkout = resolve(configured);
const engine = await verifier(checkout);
const cli = fileURLToPath(new URL('./replay.mjs', import.meta.url));
const expected = JSON.parse(readFileSync(new URL('./expected.json', import.meta.url)));

function workspace(t) {
  const dir = mkdtempSync(join(tmpdir(), 'receipt handoff '));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function transfer(t) {
  const dir = join(workspace(t), 'records');
  capture(checkout, engine, dir);
  return dir;
}

// Write fresh files so tests can change their own copies even with a read-only checkout.
function scratchInputs(t, folder) {
  const root = workspace(t);
  for (const file of Object.keys(pins.files)) {
    if (!file.startsWith(`${folder}/`)) continue;
    const target = join(root, file);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, source(checkout, file), { flag: 'wx', mode: 0o600 });
  }
  return root;
}

test('read the moved records in a second process with only the two verifier modules', t => {
  const cwd = workspace(t);
  const run = (...args) => execFileSync(process.execPath, [cli, ...args],
    { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
  const saved = run(checkout, 'save', 'out');
  renameSync(join(cwd, 'out'), join(cwd, 'moved records'));
  const read = run(scratchInputs(t, 'packages/js/src'), 'read', 'moved records');
  assert.deepEqual(JSON.parse(read), expected);
  assert.deepEqual(read, saved);
  assert.deepEqual(read, run(checkout));
});

test('capture refuses to overwrite a prior handoff', t => {
  const dir = transfer(t);
  assert.throws(() => capture(checkout, engine, dir), { code: 'EEXIST' });
  assert.deepEqual(compare(engine, reopen(dir, engine)), expected);
});

test('save leaves existing directories alone, even empty ones', t => {
  const cwd = workspace(t);
  mkdirSync(join(cwd, 'empty'));
  capture(checkout, engine, join(cwd, 'records'));
  for (const dir of ['empty', 'records']) {
    assert.throws(() => execFileSync(process.execPath, [cli, checkout, 'save', dir],
      { cwd, stdio: 'pipe' }), /EEXIST/);
  }
  assert.deepEqual(readdirSync(cwd).sort(), ['empty', 'records']);
  assert.deepEqual(readdirSync(join(cwd, 'empty')), []);
  assert.deepEqual(compare(engine, reopen(join(cwd, 'records'), engine)), expected);
});

test('a failed comparison after capture leaves no handoff or staging directory', t => {
  const app = workspace(t);
  const cwd = workspace(t);
  for (const file of ['replay.mjs', 'amep.mjs', 'handoff.mjs', 'compare.mjs', 'pins.json']) {
    copyFileSync(join(dirname(cli), file), join(app, file));
  }
  writeFileSync(join(app, 'expected.json'), '{}');
  assert.throws(() => execFileSync(process.execPath,
    [join(app, 'replay.mjs'), checkout, 'save', 'out'], { cwd, stdio: 'pipe' }), error => {
    assert.match(error.stderr.toString(), /5 custody cases matched/);
    assert.match(error.stderr.toString(), /ERR_ASSERTION/);
    return true;
  });
  assert.deepEqual(readdirSync(cwd), []);
});

test('an intervening mismatch survives a later match even when the native results agree', t => {
  const records = reopen(transfer(t), engine);
  const { NWM, NNM } = records.observations;
  assert.deepEqual(NWM[2], NNM[2]);
  assert.equal(NWM[1].finding.cause, 'digest_mismatch');
  assert.equal(NNM[1].finding.cause, 'bytes_unavailable');
  const { histories } = compare(engine, records);
  assert.deepEqual(histories.NWM.carried, histories.NNM.carried);
  assert.deepEqual(histories.NWM.different_receipt_at, [2]);
  assert.deepEqual(histories.NNM.different_receipt_at, []);
});

test('the same signed receipt has different roles in the two A3 controls', t => {
  const { retry } = compare(engine, reopen(transfer(t), engine));
  assert.equal(retry.other_as_URI_result.gaps[0].need, 'held_outcome');
  assert.equal(retry.other_as_direct_effect_control.invariant, 'I2');
});

test('two receipts with one ID give a different I7 gap from a missing receipt', t => {
  const { keys, packet, observations } = reopen(transfer(t), engine);
  const [, { receipt: other }, { receipt: match }] = observations.NWM;
  const evaluate = effects => engine.verifyPacket(structuredClone({ ...packet, effects }), keys).verdict;
  assert.equal(other.id, match.id);
  assert.notEqual(engine.digest(other), engine.digest(match));
  const missing = evaluate([]);
  assert.equal(missing.invariant, 'I7');
  assert.deepEqual(missing.gaps, [{ need: 'receipt', ref: packet.invocations[0].id }]);
  // Direct native inputs only. The receiver would never join both records.
  for (const receipt of [match, other]) {
    assert.equal(evaluate([receipt]).outcome, 'preserved');
  }
  for (const pair of [[match, other], [other, match]]) {
    const result = evaluate(pair);
    assert.equal(result.outcome, 'unresolved');
    assert.equal(result.invariant, 'I7');
    assert.deepEqual(result.gaps, [{ need: 'well_formed_packet', ref: '-' }]);
    assert.match(result.reason, /duplicate object id/);
  }
});

test('formatting changes the file hash but leaves the signed reference intact', t => {
  const transferData = reopen(transfer(t), engine);
  const [a, b] = transferData.observations.MFM;
  assert.notEqual(a.finding.file_sha256, b.finding.file_sha256);
  assert.equal(a.finding.receipt_sha256, b.finding.receipt_sha256);
  assert.equal(b.match, true);
  const { MFM, NWM } = compare(engine, transferData).histories;
  assert.deepEqual(MFM.same_receipt_different_bytes_at, [2]);
  assert.deepEqual(MFM.different_receipt_at, []);
  assert.deepEqual(NWM.same_receipt_different_bytes_at, []);
  assert.deepEqual(NWM.different_receipt_at, [2]);
});

test('a receipt signed for A3 cannot count as a conflicting receipt for A2', t => {
  const { keys, packet, third } = reopen(transfer(t), engine);
  const bytes = Buffer.from(engine.canon(third.effects[0]));
  assert.throws(() => observe(engine, keys, packet, bytes), /different invocation/);
});

test('reject ambiguous receipt text even if ordinary parsing would restore the signed object', t => {
  const { keys, packet, observations } = reopen(transfer(t), engine);
  const receipt = observations.NWM[2].receipt;
  const text = '{"id":"another-id",' + engine.canon(receipt).slice(1);
  assert.deepEqual(JSON.parse(text), receipt);
  assert.throws(() => observe(engine, keys, packet, Buffer.from(text)), /duplicate member name/);
});

test('an invalid signature cannot be described as another signed receipt', t => {
  const { keys, packet, observations } = reopen(transfer(t), engine);
  const other = observations.NWM[1].receipt;
  other.executed.t++;
  assert.throws(() => observe(engine, keys, packet, Buffer.from(JSON.stringify(other))), /Invalid test signature/);
});

test('changing the reference breaks the gate signature', t => {
  const { keys, packet } = reopen(transfer(t), engine);
  packet.call_statements[0]['x-a2a-effect-receipts'][0].uri += '?v=2';
  assert.throws(() => observe(engine, keys, packet, null), /Invalid test signature/);
});

// These substitutions fail the pinned byte checks before any changed content is parsed.
for (const [title, from, to] of [
  ['erase a discrepancy with a matching receipt', 'NWM/3.json', 'NWM/2.json'],
  ['reformat a saved receipt', 'MFM/2.json', 'NWM/3.json'],
  ['substitute a different retrieval history', 'NNM/history.json', 'NWM/history.json'],
  ['substitute another packet for the retry', 'completion.json', 'retry.json'],
  ['replace the expected key set', 'retry.json', 'keys.json'],
]) {
  test(`reject an altered handoff: ${title}`, t => {
    const dir = transfer(t);
    copyFileSync(join(dir, from), join(dir, to));
    assert.throws(() => reopen(dir, engine), /Unexpected bytes/);
  });
}

test('a different valid statement about A2 does not replace the selected one', t => {
  const dir = transfer(t);
  const other = source(checkout, `${custody}/presented/e3-reference-bytes-match.json`);
  assert.deepEqual(JSON.parse(other).invocations, JSON.parse(source(checkout, completion)).invocations);
  writeFileSync(join(dir, 'completion.json'), other);
  assert.throws(() => reopen(dir, engine), /Unexpected bytes/);
});

test('the history digest rejects reordered events even with the matching files', t => {
  const dir = transfer(t);
  const path = join(dir, 'NWM/history.json');
  const log = JSON.parse(readFileSync(path));
  log.events.reverse();
  log.events.forEach((row, i) => { row.position = i + 1; });
  renameSync(join(dir, 'NWM/3.json'), join(dir, 'NWM/1.json'));
  writeFileSync(path, engine.canon(log));
  assert.throws(() => reopen(dir, engine), /Unexpected bytes.*history\.json/);
});

test('missing saved evidence is not an unavailable retrieval', t => {
  const dir = transfer(t);
  unlinkSync(join(dir, 'NWM/2.json'));
  assert.throws(() => reopen(dir, engine), /Unexpected contents/);
});

test('reject extra evidence at a position where nothing arrived', t => {
  const dir = transfer(t);
  copyFileSync(join(dir, 'NWM/2.json'), join(dir, 'NNM/2.json'));
  assert.throws(() => reopen(dir, engine), /Unexpected contents/);
});

test('the saved directory must match the file list, including hidden files', t => {
  const dir = transfer(t);
  writeFileSync(join(dir, '.DS_Store'), '');
  assert.throws(() => reopen(dir, engine), /Unexpected contents/);
});

test('require self-contained files even for an identical receipt', t => {
  const dir = transfer(t);
  const path = join(dir, 'NWM/3.json');
  unlinkSync(path);
  symlinkSync('../NNM/3.json', path);
  assert.throws(() => reopen(dir, engine), /Expected regular file/);
});

test('check upstream fixtures before saving', t => {
  const root = scratchInputs(t, task);
  const file = join(root, custody, 'store/e4.json');
  writeFileSync(file, Buffer.concat([readFileSync(file), Buffer.from(' ')]));
  assert.throws(() => capture(root, engine, join(root, 'out')), /Unexpected bytes.*e4.json/);
});

for (const file of ['core.mjs', 'node.mjs']) {
  test(`check ${file} before importing`, async t => {
    const root = scratchInputs(t, 'packages/js/src');
    writeFileSync(join(root, 'packages/js/src', file), '// different version');
    await assert.rejects(verifier(root), error =>
      error.message.includes('Unexpected bytes') && error.message.includes(pins.commit));
  });
}

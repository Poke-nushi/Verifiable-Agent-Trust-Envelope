import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { appendFileSync, copyFileSync, cpSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { compare, loadVerifier } from '../amep.mjs';
import { checkLog, createQueue } from './queue.mjs';
import { bothOperators, review } from './review.mjs';

assert.ok(process.env.VATE_AMEP_CHECKOUT?.trim(), 'Set VATE_AMEP_CHECKOUT to the pinned checkout');
const checkout = resolve(process.env.VATE_AMEP_CHECKOUT);
const sdk = await loadVerifier(checkout);
const here = fileURLToPath(new URL('.', import.meta.url));
const read = path => JSON.parse(readFileSync(path));
const inputDir = join(here, 'inputs');
const inputs = () => Object.fromEntries(['receiver', 'handoff', 'queue', 'verifier']
  .map(name => [name, read(join(inputDir, name + '.json'))]));
const original = read(join(here, '../records/amep.json'));
const [a1, a2, a3] = original.packet.invocations;

function freshQueue() {
  const data = inputs();
  const { receiver } = data;
  const signer = sdk.Key.generate(receiver.log_kid, ['log']);
  receiver.keys[signer.kid].x = signer.publicEntry().x;
  return { data, receiver, signer, queue: createQueue(receiver, signer, sdk) };
}

test('the new verifier calls replay the original three histories, including every retry receipt', () => {
  function record(history) {
    const states = new Map();
    return { ...sdk, verifyPacket(packet, keys, options) {
      if (!states.has(options.state)) {
        states.set(options.state, []);
        history.push(states.get(options.state));
      }
      states.get(options.state).push(structuredClone(packet));
      return sdk.verifyPacket(packet, keys, options);
    } };
  }
  const baseline = [], received = [];
  compare(original, read(join(here, '../records/operation.json')), record(baseline));
  review(inputs(), record(received));
  const [unseen, delayed, complete] = baseline;
  assert.deepEqual(received, [unseen, complete, delayed]);
});

test('the same A2 entry and preserved A3 distinguish an absent call from a signed statement', () => {
  const { H1: [absent], H2: [present] } = review(inputs(), sdk).histories;
  assert.equal(absent.retry.outcome, 'preserved');
  assert.deepEqual(present.retry, absent.retry);
  assert.deepEqual(absent.attempts[1], {
    id: a2.id, entries: [2], digest: sdk.digest(a2), presentations: [], statement: null,
  });
  assert.deepEqual(present.attempts[1], {
    ...absent.attempts[1], presentations: [1, 2],
    statement: { id: 'not-executed-A2', observer: 'provider-local', packet: 2 },
  });
});

test('a late statement settles the same hold without revising the first review or adding an entry', () => {
  const { H3: [before, after] } = review(inputs(), sdk).histories;
  assert.equal(before.retry.outcome, 'unresolved');
  assert.deepEqual(before.retry.gaps, [{ need: 'held_outcome', ref: a2.id }]);
  assert.deepEqual(before.attempts[1].presentations, [1]);
  assert.equal(before.attempts[1].statement, null);
  assert.equal(after.retry.outcome, 'preserved');
  assert.deepEqual(after.attempts[1].presentations, [1, 3]);
  assert.equal(after.attempts[1].statement.packet, 3);
  assert.deepEqual(after.attempts[1].entries, [2]);
});

test('the I10 control changes only the log operator in the key set', () => {
  const calls = [];
  const [separate, same] = bothOperators(inputs(), { ...sdk, verifyPacket(packet, keys, options) {
    calls.push(structuredClone({ packet, keys }));
    return sdk.verifyPacket(packet, keys, options);
  } });
  assert.equal(separate.sameOperator, false);
  assert.equal(same.sameOperator, true);
  assert.deepEqual(separate.histories, same.histories);
  const half = calls.length / 2;
  const expected = calls.slice(0, half);
  for (const { keys } of expected) keys['queue-log'].operator = keys['runtime-a'].operator;
  assert.deepEqual(calls.slice(half), expected);
});

test('dispatch needs a signed entry and cannot rewrite or drain the log', () => {
  const { queue } = freshQueue();
  assert.throws(() => queue.take(1), /No pending entry/);
  assert.throws(() => queue.accept({ ...a1, operation: 'changed' }), /Invalid signature/);
  assert.equal(queue.checkpoint().count, 0);
  const input = structuredClone(a1);
  const seq = queue.accept(input);
  const saved = queue.snapshot();
  input.operation = 'changed';
  const delivered = queue.take(seq);
  assert.deepEqual(delivered, a1);
  delivered.operation = 'changed';
  assert.throws(() => queue.take(seq), /No pending entry/);
  assert.deepEqual(queue.snapshot(), saved);
  saved.entries.pop();
  assert.equal(queue.snapshot().entries.length, 1);
});

test('a call stopped before queue entry leaves no queue evidence for A2', () => {
  const { data, queue } = freshQueue();
  queue.accept(a1);
  data.handoff = queue.checkpoint();
  queue.accept(a3);
  data.queue = queue.snapshot();
  data.verifier.histories = { H1: data.verifier.histories.H1 };
  const a2AtHandoff = review(data, sdk).histories.H1[0].attempts[1];
  assert.deepEqual(a2AtHandoff.entries, []);
  assert.equal(a2AtHandoff.digest, undefined);
  assert.equal(a2AtHandoff.statement, null);
});

test('two submissions of the same signed call retain both queue positions', () => {
  const { data, queue } = freshQueue();
  for (const call of [a1, a2, a2]) queue.accept(call);
  data.handoff = queue.checkpoint();
  queue.accept(a3);
  data.queue = queue.snapshot();
  const { H3: [before] } = review(data, sdk).histories;
  assert.deepEqual(before.attempts[1].entries, [2, 3]);
  assert.deepEqual(before.attempts[1].presentations, [1]);
});

test('a retry on both sides of handoff cannot silently disappear from the comparison', () => {
  const { data, queue } = freshQueue();
  for (const call of [a1, a2, a3]) queue.accept(call);
  data.handoff = queue.checkpoint();
  queue.accept(a3);
  data.queue = queue.snapshot();
  assert.throws(() => review(data, sdk), /Unexpected call before handoff/);
});

test('a valid shorter log and a freshly signed fork both fail against the retained head', () => {
  const { queue, receiver, signer } = freshQueue();
  queue.accept(a1);
  const short = queue.snapshot();
  queue.accept(a2);
  const retained = queue.checkpoint();
  assert.throws(() => checkLog(short, retained, receiver, sdk), /Missing queue prefix/);
  const fork = createQueue(receiver, signer, sdk);
  for (const call of [a1, a3, a2]) fork.accept(call);
  checkLog(fork.snapshot(), short.checkpoint, receiver, sdk);
  assert.throws(() => checkLog(fork.snapshot(), retained, receiver, sdk), /prefix differs/);
});

test('check the signed links and recompute the digest with the invocation proof', () => {
  const { queue, receiver, signer } = freshQueue();
  queue.accept(a1);
  queue.accept(a2);
  const { proof, ...body } = a2;
  assert.notEqual(sdk.digest(body), sdk.digest(a2));
  const { entries, checkpoint } = queue.snapshot();
  const sign = obj => signer.sign(obj, { v: 2 });
  for (const [change, message] of [
    [{ seq: 1 }, /Nonconsecutive/],
    [{ prev: null }, /Broken queue link/],
    [{ invocation_digest: sdk.digest(body) }, /Wrong invocation digest/],
    [{ invocation: { ...body, proof: a1.proof } }, /Invalid signature on invocation/],
  ]) {
    const last = sign({ ...entries[1], ...change });
    const point = sign({ ...checkpoint, head: sdk.digest(last) });
    assert.throws(() => checkLog({ entries: [entries[0], last], checkpoint: point }, point, receiver, sdk), message);
  }
});

test('a valid alternative A3 with the same ID and arguments cannot match the queued A3', () => {
  const data = inputs();
  const { P4 } = data.verifier.packets;
  Object.assign(P4, original.fresh);
  assert.equal(P4.invocations[0].id, a3.id);
  assert.equal(P4.invocations[0].args_digest, a3.args_digest);
  assert.equal(sdk.verifyPacket(P4, data.receiver.keys).results[0].outcome, 'preserved');
  assert.throws(() => review(data, sdk), /Retry differs/);
});

test('wrong keys, key aliases, unassigned operators and a different queue cannot supply a match', () => {
  const check = change => {
    const { queue, receiver, handoff } = inputs();
    change(receiver, receiver.keys['queue-log'], receiver.keys['runtime-a']);
    checkLog(queue, handoff, receiver, sdk);
  };
  assert.throws(() => check((r, log) => { log.x = r.keys.owner.x; }), /Invalid signature on x-vate-queue-entry/);
  assert.throws(() => check((r, log, host) => { log.x = host.x; }), /distinct keys/);
  assert.throws(() => check((r, log) => { delete log.operator; }), /operator/);
  assert.throws(() => check((r, log, host) => { host.operator = ' '; }), /operator/);
  assert.throws(() => check(r => { r.queue = 'other'; }), /other/);
  assert.throws(() => check(r => { r.resource = 'other'; }), /Different queue resource/);
});

test('an incomplete trace or invalid statement cannot stand in for a reviewed history', () => {
  const data = inputs();
  data.verifier.histories.H1.shift();
  assert.throws(() => review(data, sdk), /Missing initial A1 evidence/);
  const altered = inputs();
  altered.verifier.packets.P3.call_statements[0].proof.sig += '00';
  assert.throws(() => review(altered, sdk), /Invalid signature on call_statement/);
  assert.throws(() => review(inputs(), { ...sdk, verifyPacket: () => ({ results: [] }) }), /Incomplete verifier/);
});

function scratch(t) {
  const dir = mkdtempSync(join(tmpdir(), 'queue replay '));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}
function run(cwd, ...args) {
  return spawnSync(process.execPath, [join(here, 'replay.mjs'), '--amep', checkout, ...args],
    { cwd, encoding: 'utf8', timeout: 30000 });
}

test('the four input files travel alone and each is pinned before any result', t => {
  const cwd = scratch(t);
  const dir = join(cwd, 'inputs');
  cpSync(inputDir, dir, { recursive: true });
  assert.deepEqual(readdirSync(dir).sort(), ['handoff.json', 'queue.json', 'receiver.json', 'verifier.json']);
  const replay = run(cwd, '--inputs', dir);
  assert.equal(replay.status, 0, replay.stderr);
  assert.match(replay.stdout, /host report only/);
  assert.match(replay.stdout, /separate operator assumed/);
  assert.equal(replay.stdout, run(cwd).stdout);
  for (const file of readdirSync(dir)) {
    appendFileSync(join(dir, file), ' ');
    const changed = run(cwd, '--inputs', dir);
    assert.equal(changed.status, 1);
    assert.ok(changed.stderr.includes('Unexpected bytes: ' + file));
    assert.equal(changed.stdout, '');
    copyFileSync(join(inputDir, file), join(dir, file));
  }
});

test('a new capture changes only queue signing material and refuses to overwrite', t => {
  const cwd = scratch(t);
  const dir = join(cwd, 'new capture');
  const capture = run(cwd, '--capture', dir);
  assert.equal(capture.status, 0, capture.stderr);
  const folder = join(dir, 'inputs');
  const receiver = read(join(folder, 'receiver.json'));
  const log = receiver.keys['queue-log'];
  assert.deepEqual(Object.keys(log).sort(), ['alg', 'kid', 'operator', 'roles', 'x']);
  const saved = inputs();
  assert.notEqual(log.x, saved.receiver.keys['queue-log'].x);
  saved.receiver.keys['queue-log'].x = log.x;
  assert.deepEqual(receiver, saved.receiver);
  assert.deepEqual(read(join(folder, 'verifier.json')), saved.verifier);
  assert.equal(run(cwd, '--inputs', folder).status, 1);
  assert.match(run(cwd, '--capture', dir).stderr, /EEXIST/);
  const replay = run(cwd, '--inputs', folder, join(dir, 'pins.json'));
  assert.equal(replay.status, 0, replay.stderr);
  assert.equal(replay.stdout, capture.stdout);
  assert.equal(replay.stdout, run(cwd).stdout);
});

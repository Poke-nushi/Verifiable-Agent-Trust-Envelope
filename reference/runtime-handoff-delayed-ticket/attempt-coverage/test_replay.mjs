import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { appendFileSync, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { compare, loadVerifier } from './amep.mjs';

const here = fileURLToPath(new URL('.', import.meta.url));
const checkout = process.env.VATE_AMEP_CHECKOUT;
if (process.env.CI) assert.ok(checkout?.trim(), 'CI requires VATE_AMEP_CHECKOUT for all AMEP tests');
const run = (script, ...args) => spawnSync(process.execPath, [script, ...args], {
  encoding: 'utf8', timeout: 30000,
});
const read = file => JSON.parse(readFileSync(file));
function scratch(t) {
  const dir = mkdtempSync(join(tmpdir(), 'attempt coverage '));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('offline replay reports two handoffs without reporting an AMEP verdict', () => {
  const { status, stdout, stderr } = run(join(here, 'replay.mjs'));
  assert.equal(status, 0, stderr);
  assert.equal(stdout.match(/Submission decision only for A1/g)?.length, 2);
  assert.match(stdout, /Fixed records only/);
  assert.doesNotMatch(stdout, /A3 (preserved|unresolved)/);
});

test('a missing checkout argument stops before replay', () => {
  const { status, stdout, stderr } = run(join(here, 'replay.mjs'), '--amep');
  assert.equal(status, 64);
  assert.equal(stdout, '');
  assert.match(stderr, /Usage:/);
});

test('each raw record is pinned, including whitespace', t => {
  const dir = scratch(t);
  for (const name of ['replay.mjs', 'amep.mjs', 'handoff.mjs']) copyFileSync(join(here, name), join(dir, name));
  cpSync(join(here, 'records'), join(dir, 'records'), { recursive: true });
  for (const name of ['context.json', 'final.json', 'operation.json', 'amep.json']) {
    const file = join(dir, 'records', name);
    appendFileSync(file, ' ');
    const result = run(join(dir, 'replay.mjs'));
    assert.equal(result.status, 1);
    assert.ok(result.stderr.includes('Unexpected bytes: ' + name));
    copyFileSync(join(here, 'records', name), file);
  }
});

const withVerifier = { skip: checkout ? false : 'Set VATE_AMEP_CHECKOUT to the pinned checkout' };
test('a changed module stops the comparison before any AMEP result', withVerifier, t => {
  const dir = scratch(t);
  const sub = 'packages/js/src';
  mkdirSync(join(dir, sub), { recursive: true });
  for (const name of ['core.mjs', 'node.mjs']) {
    const file = join(dir, sub, name);
    copyFileSync(join(checkout, sub, name), file);
    appendFileSync(file, ' ');
    const result = run(join(here, 'replay.mjs'), '--amep', dir);
    assert.equal(result.status, 1);
    assert.ok(result.stderr.includes('Unexpected bytes: ' + name));
    assert.doesNotMatch(result.stdout, /A3 (preserved|unresolved)/);
    copyFileSync(join(checkout, sub, name), file);
  }
});

test('both alternate retries require valid signatures', withVerifier, async () => {
  const sdk = await loadVerifier(checkout);
  const example = read(join(here, 'records', 'amep.json'));
  const operation = read(join(here, 'records', 'operation.json'));
  const altered = structuredClone(example);
  altered.separate.invocations[0].operation += '-changed';
  assert.throws(() => compare(altered, operation, sdk), /Failed test signature/);
  example.fresh.approvals[0].expiry++;
  assert.throws(() => compare(example, operation, sdk), /Failed test signature: ap-next/);
});

function stagingDirectory(t) {
  const dir = scratch(t);
  for (const name of ['context.json', 'operation.json', 'final.json']) {
    copyFileSync(join(here, 'records', name), join(dir, name));
  }
  return dir;
}

test('a matching job ID cannot join a different target to this capture', withVerifier, t => {
  const dir = stagingDirectory(t);
  const file = join(dir, 'operation.json');
  const operation = read(file);
  operation.target.resource += '-elsewhere';
  writeFileSync(file, JSON.stringify(operation));
  const result = run(join(here, 'regenerate.mjs'), '--amep', checkout, dir);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Operation differs from provider registration/);
  assert.equal(existsSync(join(dir, 'amep.json')), false);
});

test('a matching store ID cannot substitute for the handoff context', withVerifier, t => {
  const dir = stagingDirectory(t);
  appendFileSync(join(dir, 'context.json'), ' ');
  const result = run(join(here, 'regenerate.mjs'), '--amep', checkout, dir);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Context differs from handoff request/);
  assert.equal(existsSync(join(dir, 'amep.json')), false);
});

test('rebuild preserves the comparison with new keys and refuses to overwrite', withVerifier, t => {
  const dir = stagingDirectory(t);
  const rebuild = () => run(join(here, 'regenerate.mjs'), '--amep', checkout, dir);
  const result = rebuild();
  assert.equal(result.status, 0, result.stderr);
  const saved = run(join(here, 'replay.mjs'), '--amep', checkout);
  assert.equal(saved.status, 0, saved.stderr);
  const rows = text => text.split('\n').filter(line => line.includes('| A3 '));
  assert.equal(rows(saved.stdout).length, 6);
  assert.deepEqual(rows(result.stdout), rows(saved.stdout));
  const file = join(dir, 'amep.json');
  const before = readFileSync(file);
  const original = read(join(here, 'records', 'amep.json'));
  const regenerated = read(file);
  for (const [name, key] of Object.entries(regenerated.keys)) {
    assert.notEqual(key.x, original.keys[name].x);
    assert.deepEqual(Object.keys(key).sort(), ['alg', 'clock_skew', 'kid', 'roles', 'x']);
  }
  // compare() has already checked all signatures and their invocation digests in each run.
  const claims = example => JSON.parse(JSON.stringify(example, (key, value) =>
    ['sig', 'invocation_digest', 'x'].includes(key) ? undefined : value));
  assert.deepEqual(claims(regenerated), claims(original));
  assert.match(rebuild().stderr, /EEXIST/);
  assert.deepEqual(readFileSync(file), before);
});

test('if both calls wrote, the second receipt set reviewed triggers I2 in either order', withVerifier, async () => {
  // A separate hypothetical history. There is no not_executed statement for A2 here.
  const { digest, Key, verifyPacket } = await loadVerifier(checkout);
  const { packet, keys } = read(join(here, 'records', 'amep.json'));
  const [a1, a2, a3] = packet.invocations;
  const observer = Key.generate('test-witness', ['observer']);
  keys[observer.kid] = { ...observer.publicEntry(), clock_skew: 0 };
  const call = (inv, effects) => ({ ...packet, invocations: [inv], call_statements: [], effects });
  const earlier = call(a2, packet.effects.map((e, i) => observer.sign({
    kind: 'effect', id: 'eff-A2-' + i, invocation: a2.id, invocation_digest: digest(a2),
    observed_by: observer.kid, assurance: 'L1', executed: { ...e.executed, t: 23 },
  }, { v: 2 })));
  const retry = call(a3, packet.effects);
  assert.ok(earlier.effects[0].executed.t < a3.t);
  for (const [first, second] of [[earlier, retry], [retry, earlier]]) {
    const state = {};
    function evaluate(input) {
      const { results } = verifyPacket(structuredClone(input), keys, { state });
      assert.equal(results.length, 1);
      assert.equal(results[0].id, input.invocations[0].id);
      return results[0];
    }
    const start = { ...call(a1, []), call_statements: [packet.call_statements[0]] };
    assert.equal(evaluate(start).outcome, 'preserved');
    assert.deepEqual(evaluate(call(a2, [])).gaps, [{ need: 'receipt', ref: a2.id }]);
    const initial = evaluate(first);
    assert.equal(initial.outcome, first === earlier ? 'preserved' : 'unresolved');
    if (first === retry) assert.deepEqual(initial.gaps, [{ need: 'held_outcome', ref: a2.id }]);
    const duplicate = evaluate(second);
    assert.equal(duplicate.outcome, 'violated');
    assert.equal(duplicate.invariant, 'I2');
    assert.ok(duplicate.reason.includes(first.invocations[0].id));
    assert.match(duplicate.reason, /executed twice/);
  }
});

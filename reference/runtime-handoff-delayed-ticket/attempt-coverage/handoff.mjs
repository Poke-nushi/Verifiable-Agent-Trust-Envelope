// Shared checks on the saved example and a trusted capture already read by VATE.
// These field comparisons do not verify the provider's signatures.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';

export function checkHandoffs(contextBytes, operation, bundle) {
  const context = JSON.parse(contextBytes);
  const contextHash = createHash('sha256').update(contextBytes).digest('hex');
  const decode = text => JSON.parse(Buffer.from(text, 'base64url'));
  const events = bundle.records.map(row => decode(row.raw));
  assert.equal(events[0].kind, 'registered');
  assert.deepEqual(events[0].body.operation, operation, 'Operation differs from provider registration');
  assert.equal(context.store, bundle.store);
  assert.equal(operation.operation_key, bundle.operation_id);
  assert.equal(operation.action, 'demo.create_file_set');
  assert.equal(Object.keys(bundle.inventory).length, 2);
  const tickets = events.filter(e => e.kind === 'ticket');
  const ids = tickets.map(e => e.body.attempt_id);
  const [a1, a2, a3] = ids;
  assert.deepEqual(tickets.map(e => [e.body.runtime, e.body.generation]), [
    ['runtime-a', 1], ['runtime-a', 1], ['runtime-a', 3],
  ]);
  assert.equal(new Set(ids).size, 3);

  const decisions = events.filter(e => e.kind === 'denied' || e.kind === 'accepted');
  const handoffs = events.filter(e => e.kind === 'handoff');
  assert.equal(handoffs.length, 2);
  assert.ok(tickets[2].index < decisions[1].index, 'A3 was issued before A2 was refused');
  const runtimes = ['runtime-a', 'runtime-b', 'runtime-a'];
  for (const [i, handoff] of handoffs.entries()) {
    const issued = tickets.filter(e => e.index < handoff.index).map(e => e.body.attempt_id);
    const request = decode(handoff.body.request_raw);
    assert.equal(request.context_sha256, contextHash, 'Context differs from handoff request');
    assert.equal(request.operation_id, operation.operation_key);
    assert.equal(request.expected_generation, i + 1);
    assert.equal(request.old_runtime, runtimes[i]);
    assert.equal(request.authorization.runtime, runtimes[i + 1]);
    assert.deepEqual(issued, [a1, a2]);
    assert.deepEqual(handoff.body.retained_attempts, [...issued].sort());
    assert.deepEqual(request.read_attempts, [a1]);

    // A citation tells us nothing about whether the provider accepted or refused a submission.
    const decided = decisions.filter(e => e.index < handoff.index).map(e => e.body.attempt_id);
    const awaiting = issued.filter(id => !decided.includes(id));
    assert.deepEqual(decided, [a1]);
    assert.deepEqual(awaiting, [a2]);
    assert.equal(handoff.body.worker_excluded, true);
    assert.deepEqual(handoff.body.inventory, {});
    assert.equal(handoff.body.effect_state, 'confirmed_unexecuted');
    console.log('Handoff ' + (i + 1) + ' | Issued A1, A2. Cited A1. Submission decision only for A1.');
    console.log('Follow up on A2 | ' + awaiting[0]);
  }

  assert.deepEqual(decisions.map(e => [e.body.attempt_id, e.kind, e.body.reason ?? null]), [
    [a1, 'denied', 'status_not_active'], [a2, 'denied', 'old_generation'], [a3, 'accepted', null],
  ]);
  console.log('Later entries | The provider refused A2 (old_generation) and accepted A3.');
  return ids;
}

export function declaredWrite(operation) {
  return {
    action: operation.action, effect: 'write_local',
    resource: 'store:handoff/' + operation.target.resource.split(':').at(-1),
  };
}

export function checkExample(example, operation, bundle, ids) {
  assert.deepEqual(example.packet.invocations.map(i => i.id), ids);
  for (const inv of example.packet.invocations) {
    assert.equal(inv.operation, operation.operation_key);
    assert.deepEqual(inv.declared, declaredWrite(operation));
  }
  const effects = example.packet.effects;
  assert.equal(effects.length, 2);
  assert.deepEqual(effects.map(e => e.executed['x-file'].name).sort(), Object.keys(bundle.inventory).sort());
  for (const effect of effects) {
    const { name, ...info } = effect.executed['x-file'];
    assert.equal(effect.invocation, ids[2]);
    assert.equal(effect.assurance, 'L1');
    assert.deepEqual(info, bundle.inventory[name]);
  }
}

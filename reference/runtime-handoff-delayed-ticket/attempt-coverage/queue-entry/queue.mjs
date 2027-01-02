// A local queue for one resource. These two signed objects stay outside AMEP packets.
import assert from 'node:assert/strict';

const ENTRY = 'x-vate-queue-entry';
const HEAD = 'x-vate-queue-head';

export function checkSignature(obj, kind, key, role, sdk) {
  assert.equal(obj.kind, kind);
  assert.equal(key.alg, 'Ed25519');
  assert.deepEqual(key.roles, [role]);
  assert.deepEqual(obj.proof, { kid: key.kid, alg: key.alg, v: 2, sig: obj.proof.sig });
  assert.ok(sdk.ed25519StrictOk(key.x, obj.proof.sig) && sdk.sigOk(obj, key),
    'Invalid signature on ' + kind);
}

export function checkInvocation(invocation, receiver, sdk) {
  const { keys, host_kid, resource } = receiver;
  assert.equal(keys[host_kid].kid, host_kid);
  checkSignature(invocation, 'invocation', keys[host_kid], 'host', sdk);
  assert.equal(invocation.declared.resource, resource, 'Different queue resource');
}

export function createQueue(receiver, signer, sdk) {
  const { queue, resource, log_kid } = receiver;
  assert.deepEqual(signer.roles, ['log']);
  assert.equal(signer.kid, log_kid);
  assert.equal(signer.publicEntry().x, receiver.keys[log_kid].x);
  const entries = [];
  const pending = new Map();
  const head = () => entries.length ? sdk.digest(entries.at(-1)) : null;
  const sign = body => signer.sign(body, { v: 2 });

  return {
    accept(original) {
      const invocation = structuredClone(original);
      checkInvocation(invocation, receiver, sdk);
      const seq = entries.length + 1;
      entries.push(sign({
        kind: ENTRY, queue, seq, prev: head(), invocation, invocation_digest: sdk.digest(invocation),
      }));
      // Only an appended call can be dispatched. Taking it never consumes the log.
      pending.set(seq, invocation);
      return seq;
    },
    take(seq) {
      assert.ok(pending.has(seq), 'No pending entry at ' + seq);
      const invocation = pending.get(seq);
      pending.delete(seq);
      return structuredClone(invocation);
    },
    checkpoint() {
      return sign({ kind: HEAD, queue, resource, count: entries.length, head: head() });
    },
    snapshot() {
      return { entries: structuredClone(entries), checkpoint: this.checkpoint() };
    },
  };
}

// The receiver keeps its own handoff checkpoint, separately from the later log.
export function checkLog({ entries, checkpoint }, handoff, receiver, sdk) {
  const { queue, resource, keys, host_kid, log_kid } = receiver;
  const log = keys[log_kid];
  const host = keys[host_kid];
  assert.equal(log.kid, log_kid);
  assert.notEqual(log.x, host.x, 'The queue and host must use distinct keys');
  for (const key of [host, log]) {
    assert.ok(typeof key.operator === 'string' && key.operator.trim() &&
      key.operator === key.operator.trim(), 'Missing or ambiguous operator for ' + key.kid);
  }
  const heads = [null];
  for (const [i, entry] of entries.entries()) {
    checkSignature(entry, ENTRY, log, 'log', sdk);
    assert.equal(entry.queue, queue);
    assert.equal(entry.seq, i + 1, 'Nonconsecutive queue entry');
    assert.equal(entry.prev, heads[i], 'Broken queue link');
    checkInvocation(entry.invocation, receiver, sdk);
    assert.equal(entry.invocation_digest, sdk.digest(entry.invocation), 'Wrong invocation digest');
    heads.push(sdk.digest(entry));
  }
  for (const point of [handoff, checkpoint]) {
    checkSignature(point, HEAD, log, 'log', sdk);
    assert.equal(point.queue, queue);
    assert.equal(point.resource, resource);
    assert.ok(Number.isSafeInteger(point.count) && point.count >= 0 && point.count <= entries.length,
      'Missing queue prefix');
    assert.equal(point.head, heads[point.count], 'Queue prefix differs from checkpoint');
  }
  assert.equal(checkpoint.count, entries.length, 'Checkpoint does not cover the full log');
  return {
    atHandoff: entries.slice(0, handoff.count),
    later: entries.slice(handoff.count),
    operator: log.operator,
    hostOperator: host.operator,
  };
}

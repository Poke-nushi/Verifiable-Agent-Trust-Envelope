// AMEP ed44453ba741796383a0a92b88ab19dbb80c5ef2. Both files use only each other and Node built-ins.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export async function loadVerifier(checkout) {
  function pinned(name, expected) {
    const file = resolve(checkout, 'packages/js/src', name);
    const hash = createHash('sha256').update(readFileSync(file)).digest('hex');
    assert.equal(hash, expected, 'Unexpected bytes: ' + name);
    return pathToFileURL(file);
  }
  const core = pinned('core.mjs', '60c538e9289356fbe608a39607c1cfdd608d24a046659e376953d99ec58d48cc');
  const node = pinned('node.mjs', '6749d6fe52ed0408995ddee37371cb0128c7a2c2029a91ca224b98df5d7a4734');
  const { digest, approvalDigest, ed25519StrictOk } = await import(core);
  const { sigOk, verifyPacket, Key } = await import(node);
  return { digest, approvalDigest, ed25519StrictOk, sigOk, verifyPacket, Key };
}

export function argsDigest(operation, digest) {
  const { action, operation_key, target } = operation;
  return digest({ action, operation_key, files: target.files });
}

export function compare({ keys, packet, fresh, separate }, operation, { digest, sigOk, verifyPacket }) {
  for (const group of [packet, fresh, separate]) {
    for (const obj of Object.values(group).filter(Array.isArray).flat()) {
      assert.equal(obj.proof.v, 2);
      assert.ok(sigOk(obj, keys[obj.proof.kid]), 'Failed test signature: ' + obj.id);
    }
  }
  const [a1, a2, a3] = packet.invocations;
  const [closed1, closed2] = packet.call_statements;
  const [approval] = packet.approvals;
  const [next] = fresh.approvals;
  const [changed] = fresh.invocations;
  const [other] = separate.invocations;
  assert.equal(new Set(packet.invocations.map(i => i.proof.kid)).size, 1);
  assert.ok(a2.t < closed2.t && closed2.t < a3.t, 'A2 statement precedes A3 on the AMEP clock');
  for (const inv of [a1, a2, a3]) {
    assert.equal(inv.approval_ref, approval.id);
    assert.equal(inv.operation, operation.operation_key);
    assert.equal(inv.args_digest, argsDigest(operation, digest));
  }
  for (const [st, inv] of [[closed1, a1], [closed2, a2]]) {
    assert.equal(st.invocation, inv.id);
    assert.equal(st.disposition, 'not_executed');
    assert.equal(st.invocation_digest, digest(inv));
  }

  // Independent A3 variants. Only one signed claim changes between adjacent variants.
  assert.notEqual(next.id, approval.id);
  assert.deepEqual(fresh.approvals, [{ ...approval, id: next.id, proof: next.proof }]);
  assert.deepEqual(fresh.invocations, [{ ...a3, approval_ref: next.id, proof: changed.proof }]);
  assert.notEqual(other.operation, a3.operation);
  assert.deepEqual(separate.invocations, [{ ...changed, operation: other.operation, proof: other.proof }]);
  for (const variant of [fresh, separate]) {
    const [call] = variant.invocations;
    assert.equal(variant.effects.length, packet.effects.length);
    for (const [i, effect] of packet.effects.entries()) {
      assert.equal(effect.invocation_digest, digest(a3));
      assert.deepEqual(variant.effects[i], {
        ...effect, invocation_digest: digest(call), proof: variant.effects[i].proof,
      });
    }
  }

  const part = (invocations, call_statements, effects = []) =>
    ({ ...packet, invocations, call_statements, effects });
  const retry = part([a3], [], packet.effects);
  const reapproved = { ...part([changed], [], fresh.effects), approvals: fresh.approvals };
  const relabeled = { ...part([other], [], separate.effects), approvals: fresh.approvals };
  const first = part([a1], [closed1]);
  const pending = part([a1, a2], [closed1]);
  const resolution = part([a2], [closed2]);
  const hold = { invocation: a2.id, digest: digest(a2) };

  function earlier(state, input) {
    const { results } = verifyPacket(structuredClone(input), keys, { state });
    assert.deepEqual(results.map(r => r.id).sort(), input.invocations.map(i => i.id).sort());
    const open = input === pending;
    for (const row of results) {
      if (open && row.id === a2.id) {
        assert.equal(row.outcome, 'unresolved');
        assert.deepEqual(row.gaps, [{ need: 'receipt', ref: a2.id }]);
      } else {
        assert.equal(row.outcome, 'preserved');
      }
    }
    assert.deepEqual(state.approvals_held?.[approval.id], open ? hold : undefined);
    assert.deepEqual(state.operations_held?.[a3.operation], open ? hold : undefined);
  }

  function assess(state, input, label, heldBy) {
    const { results } = verifyPacket(structuredClone(input), keys, { state });
    assert.equal(results.length, 1);
    const [row] = results;
    assert.equal(row.id, a3.id);
    assert.equal(row.outcome, heldBy ? 'unresolved' : 'preserved');
    if (heldBy) {
      assert.equal(row.invariant, 'I7');
      assert.deepEqual(row.gaps, [{ need: 'held_outcome', ref: a2.id }]);
      // This pinned version reports the same invariant and gap for two different checks.
      assert.equal(row.reason, heldBy + ' is held for ' + a2.id + ', whose outcome is unknown');
    } else {
      assert.deepEqual(row.gaps, []);
    }
    console.log(label + ' | A3 ' + row.outcome + (heldBy ? ' | ' + row.reason : ''));
    return row;
  }

  console.log('Synthetic AMEP evidence | Original approval');
  const unseen = {};
  earlier(unseen, first);
  const withoutA2 = assess(unseen, retry, 'No signed A2 call');

  const delayed = {};
  earlier(delayed, pending);
  assess(delayed, retry, 'Signed A2 call, outcome missing', 'approval ' + approval.id);
  // Continue the same history. The signed A3 and both effects are unchanged.
  earlier(delayed, resolution);
  const after = assess(delayed, retry, 'A2 outcome arrives after review, reassess');

  const complete = {};
  earlier(complete, pending);
  earlier(complete, resolution);
  const before = assess(complete, retry, 'A2 outcome arrives before review');
  assert.deepEqual(before, withoutA2);
  assert.deepEqual(after, before);

  console.log('Synthetic AMEP evidence | New approval');
  const split = {};
  earlier(split, pending);
  assess(split, reapproved, 'A2 outcome missing, same operation', 'operation ' + a3.operation);

  const different = {};
  earlier(different, pending);
  assess(different, relabeled, 'A2 outcome missing, different operation');
  assert.deepEqual(different.operations_held[a3.operation], hold);
  console.log('Original operation still on hold for A2 | ' + a2.id);
}

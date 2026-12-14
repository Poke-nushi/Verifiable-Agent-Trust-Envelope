// Each comparison starts with a fresh AMEP verifier state.
import assert from 'node:assert/strict';
import { assess, proof } from './amep.mjs';
import { withEffect } from './handoff.mjs';

function checkPair(engine, { keys, packet, third, observations }) {
  const [a2] = packet.invocations;
  const [a3] = third.invocations;
  assert.equal(a2.id, 'a2a:task-7c1e9a40:attempt-2');
  assert.equal(a3.id, 'a2a:task-7c1e9a40:attempt-3');
  assert.equal(a3.operation, a2.operation);
  assert.equal(a3.args_digest, a2.args_digest);
  assert.deepEqual(a3.declared, a2.declared);
  assert.notEqual(a3.authority_ref, a2.authority_ref);
  for (const record of [packet, third]) {
    for (const group of Object.values(record).filter(Array.isArray)) {
      for (const obj of group) proof(engine, keys, obj, obj.proof.kid);
    }
  }

  const [, other, match] = observations.NWM;
  assert.equal(other.match, false);
  assert.equal(match.match, true);
  assert.equal(other.receipt.id, match.receipt.id);
  assert.notEqual(other.receipt.executed.t, match.receipt.executed.t);
  assert.equal(observations.MFM[1].finding.receipt_sha256, match.finding.receipt_sha256);
  assert.notEqual(observations.MFM[1].finding.file_sha256, match.finding.file_sha256);
}

// Look at the operation maps before A3. A later packet can replace an entry.
function earlier(engine, keys, packet, state = {}) {
  const [inv] = packet.invocations;
  const actual = assess(engine, keys, packet, state);
  const expected = packet.effects.length
    ? { outcome: 'preserved', invariant: '-', blame: null, gaps: [] }
    : { outcome: 'unresolved', invariant: 'I7', blame: null, gaps: [{ need: 'receipt', ref: inv.id }] };
  assert.deepEqual(actual, expected);
  function present(map = {}) {
    if (!Object.keys(map).length) return false;
    assert.deepEqual(map, { [inv.operation]: { invocation: inv.id, digest: engine.digest(inv) } });
    return true;
  }
  return { outcome: actual.outcome, held: present(state.operations_held), done: present(state.operations_done) };
}

function selected(packet, observation) {
  return withEffect(packet, observation.match ? observation.receipt : null);
}

function history(engine, keys, packet, rows) {
  const state = {};
  const current = [], carried = [], retained = [];
  const different = [], differentBytes = [];
  let firstMatch;
  for (const [i, row] of rows.entries()) {
    const input = selected(packet, row);
    if (row.match) {
      firstMatch ??= row;
      if (row.finding.file_sha256 !== firstMatch.finding.file_sha256) differentBytes.push(i + 1);
    }
    if (row.finding.status === 'contradicted') different.push(i + 1);
    current.push(earlier(engine, keys, input).outcome);
    carried.push(earlier(engine, keys, input, state));
    retained.push(earlier(engine, keys, withEffect(packet, firstMatch?.receipt)).outcome);
  }
  return {
    custody: rows.map(({ finding }) => finding.cause ?? finding.status),
    current, carried: carried.map(r => r.outcome), retained,
    held: carried.map(r => r.held), done: carried.map(r => r.done),
    different_receipt_at: different,
    same_receipt_different_bytes_at: differentBytes,
  };
}

export function compare(engine, transfer) {
  checkPair(engine, transfer);
  const { keys, packet, third, observations } = transfer;
  const histories = {};
  for (const [name, rows] of Object.entries(observations)) {
    histories[name] = history(engine, keys, packet, rows);
  }
  const packets = name => observations[name].map(row => selected(packet, row));
  assert.deepEqual(packets('NWM'), packets('NNM'));

  const [match, other, unavailable] = packets('MWN');
  assert.deepEqual(other, unavailable);
  const runs = {
    only_A3: [],
    latest_unavailable: [unavailable],
    other_as_URI_result: [other],
    saved_match: [match],
    match_then_unavailable: [match, unavailable],
    match_then_other_then_unavailable: [match, other, unavailable],
    match_lost_then_recovered: [match, unavailable, match],
    // Separate control. Supply the other signed effect directly, outside URI resolution.
    other_as_direct_effect_control: [withEffect(packet, observations.MWN[1].receipt)],
  };
  const retry = {};
  for (const [name, inputs] of Object.entries(runs)) {
    const state = {};
    const before = inputs.map(p => earlier(engine, keys, p, state));
    retry[name] = {
      held: before.map(r => r.held), done: before.map(r => r.done),
      ...assess(engine, keys, third, state),
    };
  }
  return { histories, retry };
}

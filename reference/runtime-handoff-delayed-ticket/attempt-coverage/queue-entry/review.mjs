import assert from 'node:assert/strict';
import { checkInvocation, checkLog, checkSignature } from './queue.mjs';

// Only this boundary records what the verifier saw. Each history has its own state.
function observe(sequence, packets, receiver, sdk) {
  const state = {};
  const trace = [];
  for (const name of sequence) {
    const input = structuredClone(packets[name]);
    const seen = structuredClone(input);
    const { results } = sdk.verifyPacket(input, receiver.keys, { state });
    assert.deepEqual(results.map(r => r.id).sort(), seen.invocations.map(i => i.id).sort(),
      'Incomplete verifier results');
    trace.push({ seen, results });
  }
  return trace;
}

function checkStatement(statement, inv, result, keys, sdk) {
  const observer = keys[statement.observed_by];
  assert.equal(observer.kid, statement.observed_by);
  checkSignature(statement, 'call_statement', observer, 'observer', sdk);
  assert.equal(statement.disposition, 'not_executed');
  assert.equal(statement.effect_count, 0);
  assert.equal(statement.invocation_digest, sdk.digest(inv), 'Statement for a different signed call');
  assert.equal(statement.args_digest, inv.args_digest);
  assert.equal(result.outcome, 'preserved', 'AMEP did not accept the statement');
}

function compare(trace, log, receiver, sdk) {
  const { A1, A2, A3 } = receiver.attempts;
  const attempts = [A1, A2].map(id => {
    const entries = log.atHandoff.filter(e => e.invocation.id === id);
    const digests = new Set(entries.map(e => e.invocation_digest));
    assert.ok(digests.size <= 1, 'Different signed calls for one attempt at handoff');
    return { id, entries: entries.map(e => e.seq), digest: entries[0]?.invocation_digest,
      presentations: [], statement: null };
  });
  const reviews = [];
  for (const [index, { seen, results }] of trace.entries()) {
    assert.ok(seen.call_statements.every(s => seen.invocations.some(inv => inv.id === s.invocation)),
      'Statement without its call');
    for (const inv of seen.invocations) {
      checkInvocation(inv, receiver, sdk);
      const result = results.find(row => row.id === inv.id);
      const digest = sdk.digest(inv);
      if (inv.id === A3) {
        assert.equal(seen.invocations.length, 1);
        assert.ok(attempts[0].statement, 'Missing initial A1 evidence');
        assert.equal(log.later[0].invocation_digest, digest, 'Retry differs from the queued call');
        // Freeze this comparison before any later packet can settle an earlier call.
        reviews.push({ packet: index + 1, retry: result, attempts: structuredClone(attempts) });
        continue;
      }
      const attempt = attempts.find(a => a.id === inv.id);
      assert.equal(seen.effects.length, 0, 'Unexpected effect for an earlier call');
      assert.ok(attempt?.entries.length, 'No matching attempt in the handoff prefix');
      assert.equal(attempt.digest, digest, 'Different signed call for the same attempt');
      attempt.presentations.push(index + 1);
      const statements = seen.call_statements.filter(s => s.invocation === inv.id);
      assert.ok(statements.length <= 1);
      if (statements.length) {
        const [statement] = statements;
        checkStatement(statement, inv, result, receiver.keys, sdk);
        attempt.statement = { id: statement.id, observer: statement.observed_by, packet: index + 1 };
      }
    }
  }
  assert.ok(reviews.length, 'Missing retry review');
  return reviews;
}

export function review({ receiver, handoff, queue, verifier }, sdk) {
  const { histories, packets } = verifier;
  const traces = Object.entries(histories).map(([name, sequence]) =>
    [name, observe(sequence, packets, receiver, sdk)]);
  const log = checkLog(queue, handoff, receiver, sdk);
  // This fixture accounts for the whole prefix. Never silently filter an extra call.
  const { A1, A2, A3 } = receiver.attempts;
  assert.equal(new Set([A1, A2, A3]).size, 3);
  assert.ok(log.atHandoff.every(e => [A1, A2].includes(e.invocation.id)),
    'Unexpected call before handoff');
  assert.deepEqual(log.later.map(e => e.invocation.id), [A3], 'Expected only A3 after handoff');
  return {
    operator: log.operator, hostOperator: log.hostOperator,
    sameOperator: log.operator === log.hostOperator,
    histories: Object.fromEntries(traces.map(([name, trace]) => [name, compare(trace, log, receiver, sdk)])),
  };
}

export function bothOperators(inputs, sdk) {
  const control = structuredClone(inputs);
  const { keys, log_kid, alternate_log_operator } = control.receiver;
  keys[log_kid].operator = alternate_log_operator;
  return [review(inputs, sdk), review(control, sdk)];
}

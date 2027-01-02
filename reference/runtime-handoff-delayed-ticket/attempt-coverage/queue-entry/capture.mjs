import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createQueue } from './queue.mjs';

// Reuse only the original-approval AMEP calls. No provider journal or VATE signatures.
export function capture(sdk) {
  const source = readFileSync(new URL('../records/amep.json', import.meta.url));
  assert.equal(createHash('sha256').update(source).digest('hex'),
    '611f0fedf6e94b8a7590f5b026735b725001d24f6ad5aa8ce44828e78b020f4b',
    'Unexpected source AMEP records');
  const { keys, packet } = JSON.parse(source);
  const { invocations, call_statements, effects, ...common } = packet;
  const [first, delayed, retry] = invocations;
  const [statement1, statement2] = call_statements;
  const log = sdk.Key.generate('queue-log', ['log']);
  keys.owner.operator = 'demo-owner';
  keys['provider-local'].operator = 'demo-provider';
  keys['runtime-a'].operator = 'demo-host';
  keys[log.kid] = { ...log.publicEntry(), operator: 'demo-queue' };
  const receiver = {
    queue: 'handoff-queue', resource: first.declared.resource,
    attempts: { A1: first.id, A2: delayed.id, A3: retry.id },
    host_kid: 'runtime-a', log_kid: log.kid, keys, alternate_log_operator: 'demo-host',
  };

  const queue = createQueue(receiver, log, sdk);
  const one = queue.accept(first);
  const two = queue.accept(delayed);
  const a1 = queue.take(one);
  const handoff = queue.checkpoint();
  const three = queue.accept(retry);
  const a2 = queue.take(two);
  const a3 = queue.take(three);

  // Branch at the verifier's input. All three histories share the same dispatches.
  const part = (invocations, call_statements, effects = []) =>
    ({ ...common, invocations, call_statements, effects });
  const verifier = {
    packets: {
      P1: part([a1], [statement1]),
      P2: part([a1, a2], [statement1]),
      P3: part([a2], [statement2]),
      P4: part([a3], [], effects),
    },
    histories: {
      H1: ['P1', 'P4'],
      H2: ['P2', 'P3', 'P4'],
      H3: ['P2', 'P4', 'P3', 'P4'],
    },
  };
  return { receiver, handoff, queue: queue.snapshot(), verifier };
}

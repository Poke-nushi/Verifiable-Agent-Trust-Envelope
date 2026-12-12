// Build new synthetic AMEP evidence for a trusted, freshly replayed return-to-a capture.
// Write only into a staging directory. Test signing keys are never exported.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { argsDigest, compare, loadVerifier } from './amep.mjs';
import { checkExample, checkHandoffs, declaredWrite } from './handoff.mjs';

const [option, checkout, directory] = process.argv.slice(2);
if (process.argv.length !== 5 || option !== '--amep' || !checkout.trim() || !directory.trim()) {
  console.error('Usage: node regenerate.mjs --amep PATH_TO_TRUSTED_AMEP_CHECKOUT STAGING_DIRECTORY');
  process.exit(64);
}

const raw = name => readFileSync(join(directory, name + '.json'));
const inputs = { context: raw('context'), operation: raw('operation'), final: raw('final') };
const operation = JSON.parse(inputs.operation);
const bundle = JSON.parse(inputs.final);
const [id1, id2, id3] = checkHandoffs(inputs.context, operation, bundle);

const sdk = await loadVerifier(checkout);
const { Key, digest, approvalDigest } = sdk;
const owner = Key.generate('owner', ['issuer', 'approver']);
const host = Key.generate('runtime-a', ['host']);
const observer = Key.generate('provider-local', ['observer']);
const keys = Object.fromEntries([owner, host, observer].map(k =>
  [k.kid, { ...k.publicEntry(), clock_skew: 0 }]));
const sign = (key, body) => key.sign(body, { v: 2 });
const declared = declaredWrite(operation);
const files = Object.keys(bundle.inventory).sort().map(name => ({
  ...declared, t: 40, released: [], 'x-file': { name, ...bundle.inventory[name] },
}));
const approval = id => sign(owner, {
  kind: 'approval', id, effect_digests: files.map(approvalDigest), presence: 'host_ui', expiry: 90,
});
const invoke = (id, t, approval_ref, operationId = operation.operation_key) => sign(host, {
  kind: 'invocation', id, t, approval_ref, declared, operation: operationId,
  actor: 'urn:vate:demo:runtime-a', authority_ref: 'mandate', interpretation_ref: 'interp',
  args_digest: argsDigest(operation, digest),
});
// These statements are extra assumptions for the comparison, never inferred from a refusal.
const statement = (inv, id, t) => sign(observer, {
  kind: 'call_statement', id, t, invocation: inv.id, invocation_digest: digest(inv),
  args_digest: inv.args_digest, observed_by: observer.kid, disposition: 'not_executed', effect_count: 0,
});
const receipts = inv => files.map((executed, i) => sign(observer, {
  kind: 'effect', id: 'eff-A3-' + i, invocation: inv.id, invocation_digest: digest(inv),
  observed_by: observer.kid, assurance: 'L1', executed,
}));
const a1 = invoke(id1, 10, 'ap-1');
const a2 = invoke(id2, 11, 'ap-1');
const a3 = invoke(id3, 30, 'ap-1');
const changed = invoke(id3, 30, 'ap-next');
const packet = {
  amep_version: '0.3',
  mandates: [sign(owner, {
    kind: 'mandate', id: 'mandate', principal: 'urn:vate:demo:local-owner',
    claims: { actions: [operation.action], resources: ['store:handoff/*'], ceiling: 'write_local', exp: 100 },
  })],
  delegations: [],
  interpretations: [sign(host, {
    kind: 'interpretation', id: 'interp', source: 'curated', adapter: 'vate-demo-file-set', version: 'v1',
  })],
  approvals: [approval('ap-1')], invocations: [a1, a2, a3], effects: receipts(a3),
  call_statements: [statement(a1, 'not-executed-A1', 22), statement(a2, 'not-executed-A2', 23)],
};
const fresh = { approvals: [approval('ap-next')], invocations: [changed], effects: receipts(changed) };
// The final control changes only AMEP's operation ID, keeping the VATE job arguments.
const other = invoke(id3, 30, 'ap-next', 'another-operation');
const separate = { invocations: [other], effects: receipts(other) };
const example = { keys, packet, fresh, separate };
checkExample(example, operation, bundle, [id1, id2, id3]);
compare(example, operation, sdk);
const output = Buffer.from(JSON.stringify(example, null, 2) + '\n');
writeFileSync(join(directory, 'amep.json'), output, { flag: 'wx' });
for (const [name, bytes] of Object.entries({ ...inputs, amep: output })) {
  assert.deepEqual(raw(name), bytes, 'Staged file changed: ' + name);
  console.log(name + '.json  ' + createHash('sha256').update(bytes).digest('hex'));
}

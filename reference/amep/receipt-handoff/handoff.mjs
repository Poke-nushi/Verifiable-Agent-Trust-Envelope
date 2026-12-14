// Reconstruct retrievals for a single signed reference. The URI is a label, never fetched.
import assert from 'node:assert/strict';
import { lstatSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { assess, checked, completion, custody, pins, proof, sha, source, task } from './amep.mjs';

const reference = 'x-a2a-effect-receipts';
const gate = 'sanction-gate';
const keyFile = `${custody}/keys.json`;
const histories = ['NWM', 'NNM', 'MWN', 'MFM'];

export function observe(engine, keys, packet, bytes) {
  const [statement] = packet.call_statements;
  const [inv] = packet.invocations;
  proof(engine, keys, statement, gate);
  assert.equal(statement.invocation, inv.id);
  assert.equal(statement.invocation_digest, engine.digest(inv));
  assert.equal(statement.disposition, 'completed');
  assert.equal(statement.effect_count, 1);
  assert.deepEqual(packet.effects, []);
  const refs = statement[reference];
  if (refs === undefined) return { finding: { status: 'absent' } };
  if (refs === null) return { finding: { status: 'unresolved', cause: 'reference_null' } };
  assert.equal(refs.length, 1);
  if (!bytes) return { finding: { status: 'unresolved', cause: 'bytes_unavailable' } };

  // W specifically models a valid receipt for this call with a different digest.
  const receipt = engine.parse(bytes);
  proof(engine, keys, receipt, gate);
  assert.equal(receipt.kind, 'effect');
  assert.equal(receipt.invocation, inv.id, 'Receipt for a different invocation');
  assert.equal(receipt.invocation_digest, statement.invocation_digest, 'Different invocation digest');
  const hash = engine.digest(receipt);
  const match = hash === refs[0].sha256;
  const finding = {
    file_sha256: sha(bytes), receipt_sha256: hash, receipt_id: receipt.id,
    executed_t: receipt.executed.t, test_signature: 'verified',
    ...(match ? { status: 'verified' } : { status: 'contradicted', cause: 'digest_mismatch' }),
  };
  return { finding, receipt, match };
}

export function withEffect(packet, receipt) {
  return { ...packet, effects: receipt ? [receipt] : [] };
}

function controls(root, engine, keys, store) {
  const read = name => engine.parse(source(root, `${custody}/${name}.json`));
  const { _note, ...expected } = read('expected');
  assert.equal(Object.keys(expected).length, 5);
  for (const [name, { native, custody: result }] of Object.entries(expected)) {
    const packet = read(`presented/${name}`);
    const uri = packet.call_statements[0][reference]?.[0].uri;
    const { finding, receipt, match } = observe(engine, keys, packet, store.get(uri));
    const { status, cause } = finding;
    assert.deepEqual(cause ? { status, cause } : { status }, result, name);
    const joined = withEffect(packet, match ? receipt : null);
    assert.deepEqual(joined, read(`packets/${name}`), name);
    assert.deepEqual(assess(engine, keys, joined), native, name);
  }
}

function event(position, packet, finding) {
  return { position, uri: packet.call_statements[0][reference][0].uri, finding };
}

export function capture(root, engine, dir) {
  const keyBytes = source(root, keyFile);
  const keys = engine.parse(keyBytes);
  const packetBytes = source(root, completion);
  const packet = engine.parse(packetBytes);
  const M = source(root, `${custody}/store/e3.json`);
  const W = source(root, `${custody}/store/e4.json`);
  controls(root, engine, keys, new Map([
    ['https://receipts.example/gate/e3.json', M],
    ['https://receipts.example/gate/e4.json', W],
  ]));
  const matching = engine.parse(M);
  const F = Buffer.from(JSON.stringify(JSON.parse(engine.canon(matching)), null, 4));
  assert.ok(!F.equals(M));
  const responses = { N: null, W, M, F };

  const { sequences } = engine.parse(source(root, `${task}/sequences.json`));
  const [, { packet: second }, { packet: third }] = sequences['s1-not-executed-then-continued'];
  assert.deepEqual(second.invocations, packet.invocations);
  assert.deepEqual(second.effects, [matching]);
  const retry = engine.canon(third);
  assert.equal(sha(retry), pins.a3_compact_sha256);

  // Store the common records once and the exact bytes of each response separately.
  mkdirSync(dir, { mode: 0o700 });
  writeFileSync(join(dir, 'keys.json'), keyBytes);
  writeFileSync(join(dir, 'completion.json'), packetBytes);
  writeFileSync(join(dir, 'retry.json'), retry);
  for (const name of histories) {
    const folder = join(dir, name);
    mkdirSync(folder);
    const events = [...name].map((letter, i) => {
      const bytes = responses[letter];
      if (bytes) writeFileSync(join(folder, `${i + 1}.json`), bytes);
      return event(i + 1, packet, observe(engine, keys, packet, bytes).finding);
    });
    const log = engine.canon({ packet_sha256: sha(packetBytes), keyset_sha256: sha(keyBytes), events });
    assert.equal(sha(log), pins.histories[name], `Changed retrieval history: ${name}`);
    writeFileSync(join(folder, 'history.json'), log);
  }
}

function contents(dir, files, folders = []) {
  assert.ok(lstatSync(dir).isDirectory(), `Expected directory: ${dir}`);
  assert.deepEqual(readdirSync(dir).sort(), [...files, ...folders].sort(), `Unexpected contents: ${dir}`);
  for (const file of files) {
    assert.ok(lstatSync(join(dir, file)).isFile(), `Expected regular file: ${file}`);
  }
}

export function reopen(dir, engine) {
  contents(dir, ['keys.json', 'completion.json', 'retry.json'], histories);
  const keys = engine.parse(checked(join(dir, 'keys.json'), pins.files[keyFile]));
  const packet = engine.parse(checked(join(dir, 'completion.json'), pins.files[completion]));
  const third = engine.parse(checked(join(dir, 'retry.json'), pins.a3_compact_sha256));
  const observations = {};
  for (const name of histories) {
    const folder = join(dir, name);
    const file = join(folder, 'history.json');
    assert.ok(lstatSync(folder).isDirectory() && lstatSync(file).isFile(), 'Expected local history');
    const log = engine.parse(checked(file, pins.histories[name]));
    assert.equal(log.packet_sha256, pins.files[completion]);
    assert.equal(log.keyset_sha256, pins.files[keyFile]);
    assert.equal(log.events.length, 3);
    const files = ['history.json'];
    for (const [i, row] of log.events.entries()) {
      if (row.finding.file_sha256) files.push(`${i + 1}.json`);
    }
    contents(folder, files);
    observations[name] = log.events.map((row, i) => {
      const hash = row.finding.file_sha256;
      const bytes = hash ? checked(join(folder, `${i + 1}.json`), hash) : null;
      const observed = observe(engine, keys, packet, bytes);
      assert.deepEqual(event(i + 1, packet, observed.finding), row);
      return observed;
    });
  }
  return { keys, packet, third, observations };
}

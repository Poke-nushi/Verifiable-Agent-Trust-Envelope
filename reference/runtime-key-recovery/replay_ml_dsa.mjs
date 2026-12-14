// Independently check the selected ML-DSA-65 notices and replacement approvals.
import { createPublicKey, verify } from 'node:crypto';
import { sha, require, fieldsAre, exact, STATUS, utf8, parse, read, readManifest, fileRef, pemDer, Unavailable,
  uuid, selection, signed, KeyStatus, runReader } from './replay_common.mjs';

const ALG = 'ML-DSA-65';
const APPROVAL = 'vate-runtime-key-replacement+jws';
const SPKI = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');
const VECTOR = new URL('../post-admission-revocation-sample/fixtures/ml-dsa-65/known-answer.json', import.meta.url);

function publicKey(text) {
  const der = pemDer(text);
  require(der.length === 1974 && der.subarray(0, SPKI.length).equals(SPKI), 'expected ML-DSA-65 SPKI');
  return der;
}

function inputs(path) {
  const { raw, request, root } = readManifest(path);
  exact(request, ['format', 'selection', 'store_id', 'replacement', 'notices', 'approvals']);
  require(request.format === 'vate-ml-dsa-65-approval-replay-1' && uuid(request.store_id));
  const selected = selection(fileRef(root, request.selection), 'local-runtime-key-recovery-ml-dsa-65-v1', publicKey);
  const replacement = sha(publicKey(utf8.decode(fileRef(root, request.replacement))));
  const names = new Set();
  let previous = 0;
  function originals(list, notice) {
    require(Array.isArray(list) && list.length >= 1 && list.length <= 64);
    return list.map(entry => {
      exact(entry, notice ? ['id', 'original', 'at', 'target'] : ['id', 'original', 'at']);
      if (notice) require(['old', 'replacement'].includes(entry.target));
      require(typeof entry.id === 'string' && entry.id && !names.has(entry.id));
      names.add(entry.id);
      require(Number.isSafeInteger(entry.at) && entry.at >= previous);
      previous = entry.at;
      return [entry, fileRef(root, entry.original)];
    });
  }
  return { manifest: sha(raw), store: request.store_id, selected, replacement,
    notices: originals(request.notices, true), approvals: originals(request.approvals, false) };
}

function verifyBytes(der, bytes, signature, probe = false) {
  try {
    const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
    const verdict = verify(null, bytes, key, signature);
    if (typeof verdict !== 'boolean') throw new Error('missing signature verdict');
    return verdict;
  } catch (error) {
    // Only an unsupported operation on the local known answer establishes lack of support.
    if (probe && ['ERR_OSSL_UNSUPPORTED', 'ERR_OSSL_EVP_UNSUPPORTED',
      'ERR_CRYPTO_UNSUPPORTED_OPERATION'].includes(error.code))
      throw new Unavailable('algorithm_unsupported', ALG);
    throw new Unavailable('verification_unavailable', 'crypto_operation_failed');
  }
}

export function checkCapability() {
  let key, message, altered, signature;
  try {
    const vector = parse(read(VECTOR));
    require(vector.algorithm === ALG && vector.context === '');
    key = publicKey(vector.public_key_pem);
    [message, altered, signature] = ['message', 'altered_message', 'signature'].map(field => {
      const bytes = Buffer.from(vector[field], 'base64');
      require(bytes.length && bytes.toString('base64') === vector[field]);
      return bytes;
    });
    require(signature.length === 3309 && !message.equals(altered));
  } catch {
    throw new Unavailable('verification_unavailable', 'io_failed');
  }
  if (!verifyBytes(key, message, signature, true) || verifyBytes(key, altered, signature))
    throw new Unavailable('verification_unavailable', 'self_test_failed');
}

function approvalOutcome(input, oldState, newState, grant, now) {
  const { selected, replacement, store } = input;
  if (!oldState.revoked || oldState.conflict) return 'confirmed_revocation_required';
  const reserved = [selected.runtime, sha(selected.authority), sha(selected.recovery), sha(selected.permit)];
  if (reserved.includes(replacement) || newState.revoked || newState.conflict)
    return 'replacement_key_ineligible';
  if (!grant || !Number.isSafeInteger(grant.issued_at) || !Number.isSafeInteger(grant.expires_at) ||
      !(0 <= grant.issued_at && grant.issued_at <= now && now < grant.expires_at &&
        grant.expires_at - grant.issued_at <= 60)) return 'recovery_approval_invalid';
  const expected = { context: selected.context, store_id: store, receiver: selected.data.receiver,
    agent: selected.data.agent, from_generation: 0, to_generation: 1, previous_key: selected.runtime,
    replacement_key: replacement, revocation_sha256: oldState.revoked,
    issued_at: grant.issued_at, expires_at: grant.expires_at };
  const fields = Object.keys(expected);
  return fieldsAre(grant, fields) && fields.every(field => grant[field] === expected[field])
    ? 'approval_matches' : 'recovery_approval_invalid';
}

export function replay(path) {
  const input = inputs(path), { selected, replacement, store } = input;
  const oldState = new KeyStatus();
  // A repeated key cannot evade an earlier revocation by changing its label.
  const newState = replacement === selected.runtime ? oldState : new KeyStatus();
  let capable = false;
  function authenticate(entry, raw, purpose, key) {
    const { claims, header, signature } = signed(raw, ALG, purpose, sig => sig.length === 3309, (bytes, sig) => {
      if (!capable) { checkCapability(); capable = true; }
      return verifyBytes(key, bytes, sig);
    });
    return { id: entry.id, at: entry.at, original_sha256: sha(raw), signature,
      authenticated_header: header, authenticated_payload: claims };
  }
  const observations = input.notices.map(([entry, raw]) => {
    const row = authenticate(entry, raw, STATUS, selected.authority);
    const [state, key] = entry.target === 'old' ? [oldState, selected.runtime] : [newState, replacement];
    const outcome = state.observe(raw, row.authenticated_payload, entry.at, selected.context, key);
    return { ...row, target: entry.target, outcome, first_revocation_sha256: state.revoked };
  });
  const approvals = input.approvals.map(([entry, raw]) => {
    const row = authenticate(entry, raw, APPROVAL, selected.recovery);
    const outcome = approvalOutcome(input, oldState, newState, row.authenticated_payload, entry.at);
    return { ...row, outcome, first_revocation_sha256: oldState.revoked };
  });
  return { verified: true, algorithm: ALG, input_sha256: input.manifest,
    scope: 'selected-notices-and-approvals', context_sha256: selected.context,
    store_id: store, old_spki_sha256: selected.runtime, replacement_spki_sha256: replacement,
    status_authority_spki_sha256: sha(selected.authority), recovery_authority_spki_sha256: sha(selected.recovery),
    permit_authority_spki_sha256: sha(selected.permit), observations, approvals,
    registration: 'not_evaluated', operation_authorization: 'not_evaluated' };
}

runReader(import.meta, replay);

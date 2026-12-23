import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateNonExtractableDeviceKeyPair,
  computeDeviceFingerprint,
  signDeviceProof,
  verifyDeviceProof,
  getOrCreateDeviceIdentity,
  MemoryDeviceIdentityStore,
} from '../src/lib/identity/device-identity';

test('Device identity generates non-extractable ECDSA P-256 keys with VESPER_DEVICE_V1 fingerprint', async () => {
  const record = await generateNonExtractableDeviceKeyPair();

  assert.equal(record.keyPair.privateKey.extractable, false);
  assert.equal(record.keyPair.privateKey.algorithm.name, 'ECDSA');
  assert.match(record.fingerprintHex, /^[A-F0-9]{64}$/);
  assert.match(record.fingerprintFormatted, /^[A-F0-9]{4} · [A-F0-9]{4} · [A-F0-9]{4} · [A-F0-9]{4}$/);

  // Re-computing fingerprint from SPKI bytes is deterministic
  const recomputed = await computeDeviceFingerprint(record.publicKeySpki);
  assert.equal(recomputed.hex, record.fingerprintHex);
  assert.equal(recomputed.formatted, record.fingerprintFormatted);

  // Exporting the private key must fail because extractable === false
  await assert.rejects(() =>
    globalThis.crypto.subtle.exportKey('pkcs8', record.keyPair.privateKey)
  );
});

test('Device proof signing and verification use VESPER_DEVICE_PROOF_V1 domain separation', async () => {
  const recordA = await generateNonExtractableDeviceKeyPair();
  const recordB = await generateNonExtractableDeviceKeyPair();

  const challenge = 'pair-session-nonce-2026-01';
  const signature = await signDeviceProof(recordA, challenge);
  assert.ok(signature.byteLength > 0);

  const valid = await verifyDeviceProof(recordA.publicKeySpki, challenge, signature);
  assert.equal(valid, true);

  const wrongChallenge = await verifyDeviceProof(recordA.publicKeySpki, 'tampered-nonce', signature);
  assert.equal(wrongChallenge, false);

  const wrongKey = await verifyDeviceProof(recordB.publicKeySpki, challenge, signature);
  assert.equal(wrongKey, false);
});

test('getOrCreateDeviceIdentity uses atomic storeOnce and refuses to overwrite corrupted records', async () => {
  const store = new MemoryDeviceIdentityStore();

  const first = await getOrCreateDeviceIdentity(store);
  const second = await getOrCreateDeviceIdentity(store);
  assert.equal(first.id, second.id);
  assert.equal(first.fingerprintHex, second.fingerprintHex);

  // Simulate fingerprint corruption in storage: must throw instead of overwriting
  first.fingerprintHex = '0'.repeat(64);
  await assert.rejects(
    () => getOrCreateDeviceIdentity(store),
    /refusing to overwrite corrupted key store/i
  );
});

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SecretCodec,
  MemoryVaultMetadataStore,
  VaultAuthError,
  VaultLockedError,
  StaleUnlockError,
  STANDARD_KDF_ITERATIONS,
  HIGH_KDF_ITERATIONS,
  hashUiPrivacyPin,
  verifyUiPrivacyPin,
} from '../src/lib/security/secret-codec';
import { derivePbkdf2AesGcmKey } from '../src/lib/crypto/worker-core';

test('SecretCodec initializes, seals, locks, and unlocks with real PBKDF2-SHA256', async () => {
  const store = new MemoryVaultMetadataStore();
  const codec = new SecretCodec(store);
  const passphrase = 'vesper-strong-vault-passphrase!';

  // Reject short passphrase and weak iteration counts
  await assert.rejects(() => codec.initializeVault('short123', STANDARD_KDF_ITERATIONS), /at least 12/);
  await assert.rejects(() => codec.initializeVault(passphrase, 100_000), /at least 310000/);

  const meta = await codec.initializeVault(passphrase, STANDARD_KDF_ITERATIONS);
  assert.equal(meta.version, 1);
  assert.equal(meta.kdf, 'PBKDF2-SHA256');
  assert.equal(meta.iterations, STANDARD_KDF_ITERATIONS);
  assert.equal(codec.isUnlocked(), true);

  const sealed = await codec.sealJson({ note: 'classified' }, 'test-record-1');
  assert.ok(sealed.startsWith('vlt1.'));
  assert.ok(!sealed.includes('classified'));

  const unsealed = await codec.unsealJson<{ note: string }>(sealed, 'test-record-1');
  assert.equal(unsealed.note, 'classified');

  // Wrong AAD context fails closed
  await assert.rejects(
    () => codec.unsealJson(sealed, 'different-context'),
    /Failed to authenticate or decrypt/i
  );

  // Locking prevents sealing/unsealing
  codec.lock();
  assert.equal(codec.isUnlocked(), false);
  await assert.rejects(() => codec.unsealJson(sealed, 'test-record-1'), VaultLockedError);

  // Wrong passphrase fails with VaultAuthError and NEVER overwrites stored metadata
  const beforeWrongMeta = await store.get();
  await assert.rejects(() => codec.unlockVault('wrong-passphrase-12345'), VaultAuthError);
  assert.equal(codec.isUnlocked(), false);
  const afterWrongMeta = await store.get();
  assert.deepEqual(afterWrongMeta, beforeWrongMeta);

  // Correct passphrase unlocks and decrypts previously sealed data
  await codec.unlockVault(passphrase);
  assert.equal(codec.isUnlocked(), true);
  const restored = await codec.unsealJson<{ note: string }>(sealed, 'test-record-1');
  assert.equal(restored.note, 'classified');
});

test('SecretCodec invalidates superseded in-flight unlocks via unlockGeneration', async () => {
  const store = new MemoryVaultMetadataStore();

  // Deterministic controllable deriver so we can reliably overlap unlock & lock calls
  let callIndex = 0;
  let releaseFirstDerive!: () => void;
  const firstDeriveGate = new Promise<void>((resolve) => {
    releaseFirstDerive = resolve;
  });

  const deriveFastTestKey = async (passphrase: string, salt: Uint8Array, _iters: number) => {
    // Use real PBKDF2 with minimal salt-bound derivation via WebCrypto for test speed
    const keyMaterial = await globalThis.crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(passphrase),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return globalThis.crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: salt.buffer.slice(salt.byteOffset, salt.byteOffset + salt.byteLength) as ArrayBuffer,
        iterations: 5_000,
        hash: 'SHA-256',
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  };

  const controlledDerive = async (passphrase: string, salt: Uint8Array, iters: number) => {
    const idx = ++callIndex;
    if (idx === 2) {
      // Hold the first unlockVault() in-flight while lock() fires
      await firstDeriveGate;
    }
    return deriveFastTestKey(passphrase, salt, iters);
  };

  const codec = new SecretCodec(store, controlledDerive);
  const passphrase = 'race-condition-test-passphrase';

  await codec.initializeVault(passphrase, HIGH_KDF_ITERATIONS);
  codec.lock();

  // Start unlock #1 (will suspend inside controlledDerive)
  const staleUnlockPromise = codec.unlockVault(passphrase);

  // Trigger lock() before unlock #1 finishes -> bumps unlockGeneration
  codec.lock();
  releaseFirstDerive();

  await assert.rejects(() => staleUnlockPromise, StaleUnlockError);
  assert.equal(codec.isUnlocked(), false);

  // Subsequent unlock succeeds cleanly
  await codec.unlockVault(passphrase);
  assert.equal(codec.isUnlocked(), true);
});

test('SecretCodec serializes concurrent initializeVault calls and refuses to overwrite', async () => {
  const store = new MemoryVaultMetadataStore();
  const codec = new SecretCodec(store, async (pass, salt) =>
    derivePbkdf2AesGcmKey(pass, salt, STANDARD_KDF_ITERATIONS)
  );

  const [resA, resB] = await Promise.allSettled([
    codec.initializeVault('first-valid-vault-passphrase', STANDARD_KDF_ITERATIONS),
    codec.initializeVault('second-valid-vault-passphrase', STANDARD_KDF_ITERATIONS),
  ]);

  const fulfilled = [resA, resB].filter((r) => r.status === 'fulfilled');
  const rejected = [resA, resB].filter((r) => r.status === 'rejected');
  assert.equal(fulfilled.length, 1);
  assert.equal(rejected.length, 1);
});

test('UI privacy cover PIN uses salted SHA-256 verification and rejects invalid formats', async () => {
  await assert.rejects(() => hashUiPrivacyPin('123'), /4 digits/);
  await assert.rejects(() => hashUiPrivacyPin('abcd'), /4 digits/);

  const hash1 = await hashUiPrivacyPin('4829');
  const hash2 = await hashUiPrivacyPin('4829');
  assert.notEqual(hash1, hash2, 'Salted hashes must differ for identical PINs');
  assert.ok(!hash1.includes('4829'), 'Raw PIN must never appear in stored hash');

  assert.equal(await verifyUiPrivacyPin('4829', hash1), true);
  assert.equal(await verifyUiPrivacyPin('0000', hash1), false);
});

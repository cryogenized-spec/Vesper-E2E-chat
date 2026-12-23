import test from 'node:test';
import assert from 'node:assert/strict';
import {
  WebCryptoStaticAdapter,
  MESSAGE_ENVELOPE_PREFIX,
  MAX_MESSAGE_LENGTH,
  STATIC_PROTOCOL_ID,
  STATIC_SECURITY_TIER,
} from '../src/lib/crypto/webcrypto-adapter';
import { MemoryDeviceIdentityStore } from '../src/lib/identity/device-identity';
import { buildQrSvgModel } from '../src/utils/crypto';
import { STANDARD_KDF_ITERATIONS } from '../src/lib/security/secret-codec';

test('WebCryptoStaticAdapter encrypts and decrypts venc1 envelopes with strict AAD', async () => {
  const adapter = new WebCryptoStaticAdapter({
    identityStore: new MemoryDeviceIdentityStore(),
  });
  assert.equal(adapter.protocolId, STATIC_PROTOCOL_ID);
  assert.equal(adapter.securityTier, STATIC_SECURITY_TIER);

  const sessionKey = await adapter.createSessionKey();
  assert.equal(sessionKey.byteLength, 32);

  const plaintext = 'Confirming cipher suite migration — verified over local WebCrypto.';
  const envelope = await adapter.encryptText({
    sessionKey,
    threadId: 'thread-alpha',
    clientId: 'dev-local-01',
    plaintext,
  });

  assert.ok(envelope.startsWith(MESSAGE_ENVELOPE_PREFIX));
  assert.ok(!envelope.includes('Confirming'));

  const decrypted = await adapter.decryptText({
    sessionKey,
    threadId: 'thread-alpha',
    clientId: 'dev-local-01',
    envelope,
  });
  assert.equal(decrypted, plaintext);
});

test('WebCryptoStaticAdapter rejects tampered ciphertext, wrong key, and AAD mismatches', async () => {
  const adapter = new WebCryptoStaticAdapter({
    identityStore: new MemoryDeviceIdentityStore(),
  });
  const keyA = await adapter.createSessionKey();
  const keyB = await adapter.createSessionKey();

  const envelope = await adapter.encryptText({
    sessionKey: keyA,
    threadId: 'thread-1',
    clientId: 'client-1',
    plaintext: 'Authenticated payload',
  });

  // Wrong session key
  await assert.rejects(
    () =>
      adapter.decryptText({
        sessionKey: keyB,
        threadId: 'thread-1',
        clientId: 'client-1',
        envelope,
      }),
    /decryption failed/i
  );

  // Wrong threadId AAD
  await assert.rejects(
    () =>
      adapter.decryptText({
        sessionKey: keyA,
        threadId: 'thread-2',
        clientId: 'client-1',
        envelope,
      }),
    /decryption failed/i
  );

  // Wrong clientId AAD
  await assert.rejects(
    () =>
      adapter.decryptText({
        sessionKey: keyA,
        threadId: 'thread-1',
        clientId: 'client-2',
        envelope,
      }),
    /decryption failed/i
  );

  // Tampered ciphertext character inside the auth tag body (avoiding trailing base64 padding bits)
  const tamperIdx = envelope.length - 4;
  const origChar = envelope[tamperIdx];
  const flippedChar = origChar === 'A' ? 'B' : 'A';
  const tampered = envelope.slice(0, tamperIdx) + flippedChar + envelope.slice(tamperIdx + 1);
  await assert.rejects(
    () =>
      adapter.decryptText({
        sessionKey: keyA,
        threadId: 'thread-1',
        clientId: 'client-1',
        envelope: tampered,
      }),
    /decryption failed|Invalid base64url/i
  );

  // Missing venc1. prefix (plaintext fallback must NEVER occur)
  await assert.rejects(
    () =>
      adapter.decryptText({
        sessionKey: keyA,
        threadId: 'thread-1',
        clientId: 'client-1',
        envelope: 'plaintext-without-prefix',
      }),
    /Invalid ciphertext envelope prefix/i
  );
});

test('WebCryptoStaticAdapter enforces strict message length bounds (1..3000 chars)', async () => {
  const adapter = new WebCryptoStaticAdapter({
    identityStore: new MemoryDeviceIdentityStore(),
  });
  const sessionKey = await adapter.createSessionKey();

  await assert.rejects(
    () =>
      adapter.encryptText({
        sessionKey,
        threadId: 't1',
        clientId: 'c1',
        plaintext: '',
      }),
    /between 1 and 3000/i
  );

  await assert.rejects(
    () =>
      adapter.encryptText({
        sessionKey,
        threadId: 't1',
        clientId: 'c1',
        plaintext: 'x'.repeat(MAX_MESSAGE_LENGTH + 1),
      }),
    /between 1 and 3000/i
  );

  // Exact upper boundary succeeds
  const maxText = 'a'.repeat(MAX_MESSAGE_LENGTH);
  const env = await adapter.encryptText({
    sessionKey,
    threadId: 't1',
    clientId: 'c1',
    plaintext: maxText,
  });
  const dec = await adapter.decryptText({
    sessionKey,
    threadId: 't1',
    clientId: 'c1',
    envelope: env,
  });
  assert.equal(dec.length, MAX_MESSAGE_LENGTH);
});

test('SHA-256 safety number is deterministic, symmetric, and 12x5 digits', async () => {
  const adapter = new WebCryptoStaticAdapter({
    identityStore: new MemoryDeviceIdentityStore(),
  });
  const fpA = '8F92 · A1B4 · 3C8E · 9901';
  const fpB = '4A19 · D7C2 · 88E4 · 11B0';
  const fpC = '7C10 · E2A8 · 44F1 · 63D2';

  const ab = await adapter.getSafetyNumber(fpA, fpB);
  const ba = await adapter.getSafetyNumber(fpB, fpA);
  const ac = await adapter.getSafetyNumber(fpA, fpC);

  assert.equal(ab.length, 12);
  for (const block of ab) {
    assert.match(block, /^\d{5}$/);
  }
  assert.deepEqual(ab, ba);
  assert.notDeepEqual(ab, ac);
});

test('buildQrSvgModel generates a valid ISO/IEC 18004 QR SVG path', () => {
  const model = buildQrSvgModel('vesper:verify:v1:8F92A1B43C8E9901:4A19D7C288E411B0');
  assert.ok(model.moduleCount >= 21, 'QR version 1+ must be at least 21x21 modules');
  assert.equal(model.viewBoxSize, model.moduleCount + model.border * 2);
  assert.ok(model.pathData.includes('M') && model.pathData.includes('h1v1h-1z'));
});

test('PBKDF2 + AES-256-GCM encrypted backup round-trips and fails closed on tampering', async () => {
  const adapter = new WebCryptoStaticAdapter({
    identityStore: new MemoryDeviceIdentityStore(),
  });
  const passphrase = 'correct-horse-battery-staple-2026';
  const payload = {
    identity: { handle: '@tester', fingerprint: '8F92 · A1B4 · 3C8E · 9901' },
    sessionKeysBase64: { 'conv-1': 'secret-session-key-material' },
  };

  const archive = await adapter.exportBackup(payload, passphrase, STANDARD_KDF_ITERATIONS);
  assert.equal(archive.format, 'vesper-encrypted-keybackup');
  assert.equal(archive.version, 1);
  assert.equal(archive.kdf.algorithm, 'PBKDF2-SHA256');
  assert.equal(archive.kdf.iterations, STANDARD_KDF_ITERATIONS);
  assert.equal(archive.cipher.algorithm, 'AES-256-GCM');
  assert.match(archive.sha256, /^[A-F0-9]{64}$/);
  assert.ok(!JSON.stringify(archive).includes('secret-session-key-material'));

  const restored = await adapter.importBackup<typeof payload>(JSON.stringify(archive), passphrase);
  assert.deepEqual(restored, payload);

  // Wrong passphrase fails closed
  await assert.rejects(
    () => adapter.importBackup(archive, 'wrong-passphrase-that-is-long-enough'),
    /incorrect passphrase|failed to decrypt/i
  );

  // Tampered SHA-256 checksum fails closed before decryption
  const tamperedChecksum = { ...archive, sha256: '0'.repeat(64) };
  await assert.rejects(
    () => adapter.importBackup(tamperedChecksum, passphrase),
    /SHA-256 integrity checksum mismatch/i
  );

  // Plaintext JSON rejected
  await assert.rejects(
    () => adapter.importBackup(JSON.stringify(payload), passphrase),
    /only encrypted vesper-encrypted-keybackup v1/i
  );
});

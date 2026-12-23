import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createMemoryRatchetPickleStore,
  PeerIdentityKeyChangedError,
  VODOZEMAC_PROTOCOL_ID,
  VodozemacRatchetAdapter,
} from '../src/lib/crypto/vodozemac-adapter.ts';
import { MemoryVaultMetadataStore, SecretCodec } from '../src/lib/security/secret-codec.ts';

async function createUnlockedRatchetPeer(passphrase) {
  const codec = new SecretCodec(new MemoryVaultMetadataStore());
  await codec.initializeVault(passphrase, 310_000);
  const store = createMemoryRatchetPickleStore();
  const adapter = new VodozemacRatchetAdapter({ codec, store });
  return { codec, store, adapter };
}

test('VodozemacRatchetAdapter: 1:1 Olm Double Ratchet + out-of-order decryption + vault-sealed pickles', async () => {
  const alice = await createUnlockedRatchetPeer('alice-strong-vault-passphrase-1');
  const bob = await createUnlockedRatchetPeer('bob-strong-vault-passphrase-2');

  assert.equal(alice.adapter.protocolId, VODOZEMAC_PROTOCOL_ID);
  assert.equal(alice.adapter.securityTier, 'ratchet-audited-wasm');

  const threadId = 'thread-olm-verify-01';
  const dummyKey = new Uint8Array(32); // unused by Olm ratchet

  // Bob generates prekeys & marks published
  const bobBatch = await bob.adapter.generatePrekeyBatch(5);
  assert.ok(bobBatch.curve25519Key.length > 30);
  assert.ok(bobBatch.ed25519Key.length > 30);
  assert.equal(bobBatch.oneTimePrekeys.length, 5);
  await bob.adapter.markPrekeysPublished();

  // Alice starts outbound Olm session using Bob's first one-time prekey
  const sessionInfo = await alice.adapter.startOutboundOlmSession(threadId, {
    curve25519Key: bobBatch.curve25519Key,
    ed25519Key: bobBatch.ed25519Key,
    oneTimePrekey: bobBatch.oneTimePrekeys[0],
  });
  assert.ok(sessionInfo.sessionId.length > 0);
  assert.ok(sessionInfo.peerFingerprint.includes(' · '));

  // Verify every stored pickle in Alice's and Bob's stores is strictly vault-sealed ciphertext (`vlt1.`)
  const aliceRows = await alice.store.listAll();
  assert.ok(aliceRows.length >= 2);
  for (const row of aliceRows) {
    assert.ok(row.sealedPickle.startsWith('vlt1.'), 'Pickle must be vault-sealed with vlt1. prefix');
    assert.ok(!row.sealedPickle.includes('curve25519'), 'Raw pickle JSON must never appear in storage');
  }

  // Alice sends 3 messages in sequence
  const m1 = await alice.adapter.encryptText({
    sessionKey: dummyKey,
    plaintext: 'Message 1: initial prekey handshake',
    threadId,
    clientId: 'dev-alice0000001',
  });
  const m2 = await alice.adapter.encryptText({
    sessionKey: dummyKey,
    plaintext: 'Message 2: second in chain',
    threadId,
    clientId: 'dev-alice0000001',
  });
  const m3 = await alice.adapter.encryptText({
    sessionKey: dummyKey,
    plaintext: 'Message 3: delivered out of order',
    threadId,
    clientId: 'dev-alice0000001',
  });

  // All wire envelopes strictly satisfy relay ^venc1. contract
  for (const env of [m1, m2, m3]) {
    assert.match(env, /^venc1\.[A-Za-z0-9_-]+$/);
  }

  // Bob decrypts m1 first (establishes inbound session), then receives m3 BEFORE m2 (out-of-order!)
  const p1 = await bob.adapter.decryptText({
    sessionKey: dummyKey,
    envelope: m1,
    threadId,
    clientId: 'dev-alice0000001',
  });
  assert.equal(p1, 'Message 1: initial prekey handshake');

  const p3 = await bob.adapter.decryptText({
    sessionKey: dummyKey,
    envelope: m3,
    threadId,
    clientId: 'dev-alice0000001',
  });
  assert.equal(p3, 'Message 3: delivered out of order');

  const p2 = await bob.adapter.decryptText({
    sessionKey: dummyKey,
    envelope: m2,
    threadId,
    clientId: 'dev-alice0000001',
  });
  assert.equal(p2, 'Message 2: second in chain');

  // Bob replies (advances DH ratchet!) and Alice restores from vault-sealed pickle after simulated restart
  const replyEnv = await bob.adapter.encryptText({
    sessionKey: dummyKey,
    plaintext: 'Bob reply advancing DH ratchet',
    threadId,
    clientId: 'dev-bob000000002',
  });

  alice.adapter.disposeMemory();
  const aliceRestored = new VodozemacRatchetAdapter({ codec: alice.codec, store: alice.store });
  const replyPlain = await aliceRestored.decryptText({
    sessionKey: dummyKey,
    envelope: replyEnv,
    threadId,
    clientId: 'dev-bob000000002',
  });
  assert.equal(replyPlain, 'Bob reply advancing DH ratchet');

  // Locked vault refuses to unseal pickles
  alice.codec.lock();
  aliceRestored.disposeMemory();
  await assert.rejects(
    () => aliceRestored.getRatchetIdentityKeys(),
    /locked/i
  );

  // Wrong passphrase cannot unseal vault pickles
  await assert.rejects(
    () => alice.codec.unlockVault('wrong-passphrase-12345'),
    /incorrect|invalid|failed/i
  );

  bob.adapter.disposeMemory();
});

test('VodozemacRatchetAdapter: Curve25519/Ed25519 identity key change triggers hard PeerIdentityKeyChangedError', async () => {
  const alice = await createUnlockedRatchetPeer('alice-keychange-passphrase-1');
  const bob1 = await createUnlockedRatchetPeer('bob-identity-one-passphrase');
  const bob2 = await createUnlockedRatchetPeer('bob-identity-two-passphrase');
  const threadId = 'thread-tofu-check';

  const batch1 = await bob1.adapter.generatePrekeyBatch(2);
  await alice.adapter.startOutboundOlmSession(threadId, {
    curve25519Key: batch1.curve25519Key,
    ed25519Key: batch1.ed25519Key,
    oneTimePrekey: batch1.oneTimePrekeys[0],
  });

  // Attempting to establish session on the same thread with a DIFFERENT Curve25519/Ed25519 key MUST fail hard
  const batch2 = await bob2.adapter.generatePrekeyBatch(2);
  await assert.rejects(
    () =>
      alice.adapter.startOutboundOlmSession(threadId, {
        curve25519Key: batch2.curve25519Key,
        ed25519Key: batch2.ed25519Key,
        oneTimePrekey: batch2.oneTimePrekeys[0],
      }),
    PeerIdentityKeyChangedError
  );

  // Safety number verification is symmetric across both peers
  const aliceIds = await alice.adapter.getRatchetIdentityKeys();
  const bob1Ids = await bob1.adapter.getRatchetIdentityKeys();
  const snA = await alice.adapter.getSafetyNumber(aliceIds.fingerprint, bob1Ids.fingerprint);
  const snB = await bob1.adapter.getSafetyNumber(bob1Ids.fingerprint, aliceIds.fingerprint);
  assert.deepEqual(snA, snB);
  assert.equal(snA.length, 12);

  alice.adapter.disposeMemory();
  bob1.adapter.disposeMemory();
  bob2.adapter.disposeMemory();
});

test('VodozemacRatchetAdapter: Megolm group session encrypt/decrypt with out-of-order support', async () => {
  const sender = await createUnlockedRatchetPeer('megolm-sender-passphrase-1');
  const receiver = await createUnlockedRatchetPeer('megolm-receiver-passphrase-2');
  const groupId = 'group-ops-megolm';

  const { sessionId, sessionKey } = await sender.adapter.createOutboundGroupSession(groupId);
  const importedId = await receiver.adapter.importInboundGroupSession(groupId, sessionKey);
  assert.equal(importedId, sessionId);

  const g0 = await sender.adapter.encryptGroupText(groupId, 'Group message 0');
  const g1 = await sender.adapter.encryptGroupText(groupId, 'Group message 1');
  assert.equal(g0.messageIndex, 0);
  assert.equal(g1.messageIndex, 1);

  // Decrypt out of order (1 before 0)
  const d1 = await receiver.adapter.decryptGroupText(groupId, sessionId, g1.ciphertext);
  assert.equal(d1.plaintext, 'Group message 1');
  assert.equal(d1.messageIndex, 1);

  const d0 = await receiver.adapter.decryptGroupText(groupId, sessionId, g0.ciphertext);
  assert.equal(d0.plaintext, 'Group message 0');
  assert.equal(d0.messageIndex, 0);

  sender.adapter.disposeMemory();
  receiver.adapter.disposeMemory();
});

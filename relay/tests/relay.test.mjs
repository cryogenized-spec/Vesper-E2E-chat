import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';

import worker, { VesperRelayRoom } from '../src/index.mjs';
import { bytesToBase64Url, deriveDeviceIdentityFromSpki } from '../src/auth.mjs';
import {
  assertAllowedPushEndpoint,
  assertGenericWakePayload,
  buildGenericWakePayload,
  encryptWebPushPayload,
} from '../src/web-push.mjs';

/**
 * Lightweight Cloudflare Durable Object + SQLite + WebSocketPair test harness
 * backed by real Node 22 `node:sqlite` (`DatabaseSync`).
 */
class MockWebSocket {
  constructor() {
    this.readyState = 1;
    this.sent = [];
    this.closed = null;
    this._attachment = null;
    this._peer = null;
  }
  send(data) {
    if (this.readyState !== 1) throw new Error('WebSocket closed');
    this.sent.push(data);
    if (this._peer) {
      this._peer._received.push(data);
    }
  }
  close(code = 1000, reason = '') {
    this.readyState = 3;
    this.closed = { code, reason };
  }
  serializeAttachment(value) {
    this._attachment = structuredClone(value);
  }
  deserializeAttachment() {
    return this._attachment ? structuredClone(this._attachment) : null;
  }
}

class MockWebSocketPair {
  constructor() {
    const client = new MockWebSocket();
    const server = new MockWebSocket();
    client._received = [];
    server._received = [];
    client._peer = server;
    server._peer = client;
    this[0] = client;
    this[1] = server;
  }
}

function createSqliteAdapter() {
  const db = new DatabaseSync(':memory:');
  return {
    exec(query, ...params) {
      if (params.length === 0 && query.includes('CREATE TABLE')) {
        db.exec(query);
        return { toArray: () => [] };
      }
      const stmt = db.prepare(query);
      const upper = query.trim().toUpperCase();
      if (upper.startsWith('SELECT')) {
        const rows = stmt.all(...params);
        return { toArray: () => rows };
      }
      stmt.run(...params);
      return { toArray: () => [] };
    },
  };
}

function createTestEnv(overrides = {}) {
  const shards = new Map();
  const namespace = {
    idFromName(name) {
      return name;
    },
    get(id) {
      let shard = shards.get(id);
      if (!shard) {
        const sockets = [];
        const ctx = {
          storage: { sql: createSqliteAdapter() },
          acceptWebSocket(ws) {
            sockets.push(ws);
          },
          getWebSockets() {
            return sockets.filter((s) => s.readyState === 1);
          },
          setWebSocketAutoResponse() {},
        };
        const instance = new VesperRelayRoom(ctx, env);
        shard = { instance, ctx, sockets };
        shards.set(id, shard);
      }
      return {
        fetch: (input, init) => {
          const req = input instanceof Request ? input : new Request(input, init);
          return shard.instance.fetch(req);
        },
      };
    },
  };

  const env = {
    APP_ORIGIN: 'https://app.vesper.test',
    GUEST_ORIGIN: 'https://guest.vesper.test',
    SESSION_TOKEN_SECRET: 'test-only-hmac-session-secret-0123456789abcdef',
    ACCOUNT_REGISTRATION_ENABLED: 'false',
    PUSH_ENABLED: 'false',
    MEDIA_R2_ENABLED: 'false',
    TYPING_INDICATORS_ENABLED: 'true',
    VESPER_RELAY_ROOMS: namespace,
    ...overrides,
  };

  return { env, shards };
}

async function createTestDevice() {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign', 'verify']
  );
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey));
  const { deviceId, fingerprintHex } = await deriveDeviceIdentityFromSpki(spki);
  return {
    deviceId,
    fingerprintHex,
    spki,
    spkiB64: bytesToBase64Url(spki),
    async signChallenge(challenge) {
      const payload = new TextEncoder().encode(
        `VESPER_DEVICE_PROOF_V1:${fingerprintHex}:${challenge}`
      );
      const sig = await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        keyPair.privateKey,
        payload
      );
      return bytesToBase64Url(new Uint8Array(sig));
    },
  };
}

async function authenticateDevice(env, device, origin = 'https://app.vesper.test') {
  const chRes = await worker.fetch(
    new Request('https://relay.vesper.test/v1/auth/challenge', {
      method: 'POST',
      headers: { Origin: origin, 'Content-Type': 'application/json' },
      body: JSON.stringify({ deviceId: device.deviceId }),
    }),
    env
  );
  assert.equal(chRes.status, 200);
  const { challenge } = await chRes.json();

  const signature = await device.signChallenge(challenge);
  const verRes = await worker.fetch(
    new Request('https://relay.vesper.test/v1/auth/verify', {
      method: 'POST',
      headers: { Origin: origin, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge,
        publicKeySpki: device.spkiB64,
        signature,
      }),
    }),
    env
  );
  assert.equal(verRes.status, 200);
  const auth = await verRes.json();
  return { ...auth, challenge, signature };
}

function makeValidEnvelope(seedChar = 'A') {
  return `venc1.${seedChar.repeat(64)}`;
}

// Patch Response only for 101 WebSocket upgrade emulation in Node 22 tests
const NativeResponse = globalThis.Response;
globalThis.WebSocketPair = MockWebSocketPair;
globalThis.Response = class TestResponse extends NativeResponse {
  constructor(body, init) {
    if (init && init.status === 101 && init.webSocket) {
      return {
        status: 101,
        ok: false,
        webSocket: init.webSocket,
        headers: new Headers(init.headers || {}),
      };
    }
    super(body, init);
  }
};

test('ECDSA P-256 auth succeeds once and rejects challenge replay with 401', async () => {
  const { env } = createTestEnv();
  const alice = await createTestDevice();
  const { token, challenge, signature, deviceId } = await authenticateDevice(env, alice);

  assert.equal(deviceId, alice.deviceId);
  assert.ok(token.startsWith('vtok1.'));

  // Replaying the exact same signed challenge must be rejected
  const replayRes = await worker.fetch(
    new Request('https://relay.vesper.test/v1/auth/verify', {
      method: 'POST',
      headers: {
        Origin: 'https://app.vesper.test',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        challenge,
        publicKeySpki: alice.spkiB64,
        signature,
      }),
    }),
    env
  );
  assert.equal(replayRes.status, 401);
  const replayBody = await replayRes.json();
  assert.match(replayBody.error, /replay|unknown|expired/i);
});

test('CORS & guest origin strictly restricts app-only routes while permitting invite redeem & messaging', async () => {
  const { env } = createTestEnv();
  const host = await createTestDevice();
  const guest = await createTestDevice();

  const hostAuth = await authenticateDevice(env, host, 'https://app.vesper.test');
  const guestAuth = await authenticateDevice(env, guest, 'https://guest.vesper.test');
  assert.equal(guestAuth.scope, 'guest');

  // Unknown origin must be blocked with 403
  const evilRes = await worker.fetch(
    new Request('https://relay.vesper.test/v1/threads', {
      method: 'GET',
      headers: {
        Origin: 'https://evil.example.net',
        Authorization: `Bearer ${hostAuth.token}`,
      },
    }),
    env
  );
  assert.equal(evilRes.status, 403);

  // Guest origin blocked on app-only route POST /v1/invites
  const guestCreateInvite = await worker.fetch(
    new Request('https://relay.vesper.test/v1/invites', {
      method: 'POST',
      headers: {
        Origin: 'https://guest.vesper.test',
        Authorization: `Bearer ${guestAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ threadId: 'thread-alpha-1' }),
    }),
    env
  );
  assert.equal(guestCreateInvite.status, 403);

  // Guest token even without Origin header is blocked on app-only GET /v1/threads
  const guestListThreads = await worker.fetch(
    new Request('https://relay.vesper.test/v1/threads', {
      method: 'GET',
      headers: { Authorization: `Bearer ${guestAuth.token}` },
    }),
    env
  );
  assert.equal(guestListThreads.status, 403);

  // Host on APP_ORIGIN creates invite -> 201
  const createInvite = await worker.fetch(
    new Request('https://relay.vesper.test/v1/invites', {
      method: 'POST',
      headers: {
        Origin: 'https://app.vesper.test',
        Authorization: `Bearer ${hostAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ threadId: 'thread-alpha-1' }),
    }),
    env
  );
  assert.equal(createInvite.status, 201);
  const { inviteId } = await createInvite.json();

  // Guest on GUEST_ORIGIN redeems invite -> 200
  const redeemRes = await worker.fetch(
    new Request('https://relay.vesper.test/v1/invites/redeem', {
      method: 'POST',
      headers: {
        Origin: 'https://guest.vesper.test',
        Authorization: `Bearer ${guestAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ inviteId }),
    }),
    env
  );
  assert.equal(redeemRes.status, 200);
  assert.equal(redeemRes.headers.get('Access-Control-Allow-Origin'), 'https://guest.vesper.test');
});

test('Room ACL blocks non-members, enforces venc1. ciphertext-only, idempotency, and 409 collisions', async () => {
  const { env } = createTestEnv();
  const alice = await createTestDevice();
  const intruder = await createTestDevice();

  const aliceAuth = await authenticateDevice(env, alice);
  const intruderAuth = await authenticateDevice(env, intruder);

  // Alice creates thread via invite
  const invRes = await worker.fetch(
    new Request('https://relay.vesper.test/v1/invites', {
      method: 'POST',
      headers: {
        Origin: 'https://app.vesper.test',
        Authorization: `Bearer ${aliceAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ threadId: 'thread-cipher-99' }),
    }),
    env
  );
  assert.equal(invRes.status, 201);

  // Intruder cannot read or post to Alice's thread
  const intruderRead = await worker.fetch(
    new Request('https://relay.vesper.test/v1/threads/thread-cipher-99/messages', {
      method: 'GET',
      headers: { Authorization: `Bearer ${intruderAuth.token}` },
    }),
    env
  );
  assert.equal(intruderRead.status, 403);

  // Plaintext rejected with 422
  const plaintextRes = await worker.fetch(
    new Request('https://relay.vesper.test/v1/threads/thread-cipher-99/messages', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${aliceAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        clientMessageId: 'cmsg-plain-001',
        cipherEnvelope: 'hello plaintext world',
      }),
    }),
    env
  );
  assert.equal(plaintextRes.status, 422);

  // Valid venc1. ciphertext accepted with 201
  const envA = makeValidEnvelope('A');
  const firstPost = await worker.fetch(
    new Request('https://relay.vesper.test/v1/threads/thread-cipher-99/messages', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${aliceAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        clientMessageId: 'cmsg-valid-001',
        cipherEnvelope: envA,
      }),
    }),
    env
  );
  assert.equal(firstPost.status, 201);
  const firstData = await firstPost.json();
  assert.equal(firstData.seq, 1);
  assert.equal(firstData.idempotentReplay, false);

  // Exact replay with same clientMessageId + same ciphertext -> 200 idempotent
  const replayPost = await worker.fetch(
    new Request('https://relay.vesper.test/v1/threads/thread-cipher-99/messages', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${aliceAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        clientMessageId: 'cmsg-valid-001',
        cipherEnvelope: envA,
      }),
    }),
    env
  );
  assert.equal(replayPost.status, 200);
  const replayData = await replayPost.json();
  assert.equal(replayData.seq, 1);
  assert.equal(replayData.idempotentReplay, true);

  // Collision: same clientMessageId + DIFFERENT ciphertext -> 409 Conflict
  const collisionPost = await worker.fetch(
    new Request('https://relay.vesper.test/v1/threads/thread-cipher-99/messages', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${aliceAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        clientMessageId: 'cmsg-valid-001',
        cipherEnvelope: makeValidEnvelope('B'),
      }),
    }),
    env
  );
  assert.equal(collisionPost.status, 409);

  // Media endpoint rejects plaintext CEK/fileName fields with 422
  const badMedia = await worker.fetch(
    new Request('https://relay.vesper.test/v1/threads/thread-cipher-99/media', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${aliceAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        mediaId: 'm_abcdefghijkl1234',
        manifestSha256: 'A'.repeat(64),
        totalChunks: 1,
        cek: 'LEAKED_CEK',
        chunks: [{ index: 0, ivBase64Url: 'a'.repeat(16), ciphertextBase64Url: 'b'.repeat(32) }],
      }),
    }),
    env
  );
  assert.equal(badMedia.status, 422);

  // Media endpoint accepts ciphertext-only chunks and serves them back
  const goodMedia = await worker.fetch(
    new Request('https://relay.vesper.test/v1/threads/thread-cipher-99/media', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${aliceAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        mediaId: 'm_abcdefghijkl1234',
        manifestSha256: 'A'.repeat(64),
        totalChunks: 1,
        chunks: [{ index: 0, ivBase64Url: 'a'.repeat(16), ciphertextBase64Url: 'b'.repeat(32) }],
      }),
    }),
    env
  );
  assert.equal(goodMedia.status, 201);
});

test('WebSocket enforces single-use ticket auth, rejects query bearer tokens, delivers catch-up, and bounds frames', async () => {
  const { env, shards } = createTestEnv();
  const alice = await createTestDevice();
  const aliceAuth = await authenticateDevice(env, alice);

  await worker.fetch(
    new Request('https://relay.vesper.test/v1/invites', {
      method: 'POST',
      headers: {
        Origin: 'https://app.vesper.test',
        Authorization: `Bearer ${aliceAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ threadId: 'thread-ws-42' }),
    }),
    env
  );

  // Seed 2 encrypted messages
  for (let i = 1; i <= 2; i++) {
    const res = await worker.fetch(
      new Request('https://relay.vesper.test/v1/threads/thread-ws-42/messages', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${aliceAuth.token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          clientMessageId: `ws-msg-000${i}`,
          cipherEnvelope: makeValidEnvelope(i === 1 ? 'C' : 'D'),
        }),
      }),
      env
    );
    assert.equal(res.status, 201);
  }

  // Reject bearer token in WS query string
  const forbiddenQueryRes = await worker.fetch(
    new Request(
      `https://relay.vesper.test/v1/ws?threadId=thread-ws-42&token=${encodeURIComponent(aliceAuth.token)}`,
      { method: 'GET' }
    ),
    env
  );
  assert.equal(forbiddenQueryRes.status, 400);

  // Acquire single-use WS ticket
  const ticketRes = await worker.fetch(
    new Request('https://relay.vesper.test/v1/ws/ticket', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${aliceAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ threadId: 'thread-ws-42' }),
    }),
    env
  );
  assert.equal(ticketRes.status, 200);
  const { ticket } = await ticketRes.json();
  assert.ok(ticket.startsWith('vtkt1_'));

  // Connect with ticket + after=1 cursor -> 101 + receives missed seq 2
  const upgradeRes = await worker.fetch(
    new Request(
      `https://relay.vesper.test/v1/ws?threadId=thread-ws-42&ticket=${encodeURIComponent(ticket)}&after=1`,
      { method: 'GET', headers: { Upgrade: 'websocket' } }
    ),
    env
  );
  assert.equal(upgradeRes.status, 101);
  assert.ok(upgradeRes.webSocket);
  const initialFrames = upgradeRes.webSocket._received.map((s) => JSON.parse(s));
  assert.equal(initialFrames[0].type, 'connected');
  assert.equal(initialFrames[0].missed.length, 1);
  assert.equal(initialFrames[0].missed[0].seq, 2);

  // Second reuse of the same single-use ticket MUST fail with 401
  const reuseRes = await worker.fetch(
    new Request(
      `https://relay.vesper.test/v1/ws?threadId=thread-ws-42&ticket=${encodeURIComponent(ticket)}`,
      { method: 'GET', headers: { Upgrade: 'websocket' } }
    ),
    env
  );
  assert.equal(reuseRes.status, 401);

  // Verify hibernation webSocketMessage catchup + oversized 4 KiB frame close (1009)
  const roomShard = shards.get('thread:thread-ws-42');
  const serverWs = roomShard.sockets[0];
  await roomShard.instance.webSocketMessage(
    serverWs,
    JSON.stringify({ type: 'catchup', after: 0 })
  );
  const catchupFrame = JSON.parse(upgradeRes.webSocket._received.at(-1));
  assert.equal(catchupFrame.type, 'catchup');
  assert.equal(catchupFrame.messages.length, 2);

  // Oversized frame > 4096 bytes closes with 1009
  await roomShard.instance.webSocketMessage(serverWs, 'x'.repeat(4097));
  assert.equal(serverWs.closed?.code, 1009);
});

test('Web Push enforces host SSRF allowlist, generic wake-only payload, and RFC 8291 encryption', async () => {
  // Host allowlist checks
  assert.ok(
    assertAllowedPushEndpoint('https://fcm.googleapis.com/fcm/send/abc123').hostname ===
      'fcm.googleapis.com'
  );
  assert.throws(() => assertAllowedPushEndpoint('http://fcm.googleapis.com/fcm/send/abc'), /HTTPS/i);
  assert.throws(() => assertAllowedPushEndpoint('https://localhost/push'), /allowlisted/i);
  assert.throws(() => assertAllowedPushEndpoint('https://127.0.0.1/push'), /allowlisted/i);
  assert.throws(() => assertAllowedPushEndpoint('https://evil.example.com/push'), /allowlisted/i);

  // Generic wake-only payload enforcement
  const wake = buildGenericWakePayload();
  assert.equal(wake, '{"v":1,"type":"vesper_wake"}');
  assert.equal(assertGenericWakePayload(wake), wake);
  assert.throws(
    () => assertGenericWakePayload(JSON.stringify({ v: 1, type: 'vesper_wake', text: 'secret' })),
    /rejected/i
  );
  assert.throws(
    () => assertGenericWakePayload(JSON.stringify({ v: 1, type: 'vesper_wake', threadId: 't1' })),
    /rejected/i
  );

  // Pure WebCrypto RFC 8291 aes128gcm encryption with real P-256 subscription keys
  const receiverKeys = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  const p256dhRaw = new Uint8Array(await crypto.subtle.exportKey('raw', receiverKeys.publicKey));
  const authSecret = new Uint8Array(16);
  crypto.getRandomValues(authSecret);

  const encrypted = await encryptWebPushPayload({
    payloadText: wake,
    p256dhBase64Url: bytesToBase64Url(p256dhRaw),
    authBase64Url: bytesToBase64Url(authSecret),
  });

  // RFC 8291 header: 16-byte salt + 4-byte rs (4096) + 1-byte idlen (65) + 65-byte pubkey + ciphertext
  assert.ok(encrypted instanceof Uint8Array);
  assert.ok(encrypted.byteLength > 86 + 16);
  const view = new DataView(encrypted.buffer, encrypted.byteOffset, encrypted.byteLength);
  assert.equal(view.getUint32(16, false), 4096);
  assert.equal(encrypted[20], 65);
  assert.equal(encrypted[21], 0x04); // Uncompressed P-256 point
});

test('Prekey upload & atomic one-time prekey claim consumes each OTK exactly once and falls back cleanly', async () => {
  const { env } = createTestEnv();
  const alice = await createTestDevice();
  const bob = await createTestDevice();
  const aliceAuth = await authenticateDevice(env, alice);
  const bobAuth = await authenticateDevice(env, bob);

  const curveKey = 'A'.repeat(43);
  const edKey = 'B'.repeat(43);
  const otk1 = 'C'.repeat(43);
  const otk2 = 'D'.repeat(43);
  const fallback = 'E'.repeat(43);

  // Unauthenticated upload rejected
  const unauthRes = await worker.fetch(
    new Request('https://relay.vesper.test/v1/prekeys', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        curve25519Key: curveKey,
        ed25519Key: edKey,
        oneTimePrekeys: [{ keyId: 'k1', key: otk1 }],
      }),
    }),
    env
  );
  assert.equal(unauthRes.status, 401);

  // Bob uploads 2 one-time prekeys + 1 fallback key
  const uploadRes = await worker.fetch(
    new Request('https://relay.vesper.test/v1/prekeys', {
      method: 'POST',
      headers: {
        Origin: 'https://app.vesper.test',
        Authorization: `Bearer ${bobAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        curve25519Key: curveKey,
        ed25519Key: edKey,
        oneTimePrekeys: [
          { keyId: 'otk_1', key: otk1 },
          { keyId: 'otk_2', key: otk2 },
        ],
        fallbackKey: { keyId: 'fb_1', key: fallback },
      }),
    }),
    env
  );
  assert.equal(uploadRes.status, 201);
  const uploadBody = await uploadRes.json();
  assert.equal(uploadBody.uploaded, 2);
  assert.equal(uploadBody.availableOneTimePrekeys, 2);

  // First claim atomically consumes otk_1
  const claim1Res = await worker.fetch(
    new Request('https://relay.vesper.test/v1/prekeys/claim', {
      method: 'POST',
      headers: {
        Origin: 'https://app.vesper.test',
        Authorization: `Bearer ${aliceAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ targetDeviceId: bob.deviceId }),
    }),
    env
  );
  assert.equal(claim1Res.status, 200);
  const claim1 = await claim1Res.json();
  assert.equal(claim1.curve25519Key, curveKey);
  assert.equal(claim1.ed25519Key, edKey);
  assert.equal(claim1.oneTimePrekey.keyId, 'otk_1');
  assert.equal(claim1.oneTimePrekey.key, otk1);
  assert.equal(claim1.oneTimePrekey.isFallback, false);
  assert.equal(claim1.remainingOneTimePrekeys, 1);

  // Second claim MUST NOT return otk_1 again — returns otk_2
  const claim2Res = await worker.fetch(
    new Request('https://relay.vesper.test/v1/prekeys/claim', {
      method: 'POST',
      headers: {
        Origin: 'https://app.vesper.test',
        Authorization: `Bearer ${aliceAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ targetDeviceId: bob.deviceId }),
    }),
    env
  );
  assert.equal(claim2Res.status, 200);
  const claim2 = await claim2Res.json();
  assert.equal(claim2.oneTimePrekey.keyId, 'otk_2');
  assert.equal(claim2.oneTimePrekey.key, otk2);
  assert.equal(claim2.oneTimePrekey.isFallback, false);
  assert.equal(claim2.remainingOneTimePrekeys, 0);

  // Third claim after OTK pool exhausted falls back explicitly with isFallback: true
  const claim3Res = await worker.fetch(
    new Request('https://relay.vesper.test/v1/prekeys/claim', {
      method: 'POST',
      headers: {
        Origin: 'https://app.vesper.test',
        Authorization: `Bearer ${aliceAuth.token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ targetDeviceId: bob.deviceId }),
    }),
    env
  );
  assert.equal(claim3Res.status, 200);
  const claim3 = await claim3Res.json();
  assert.equal(claim3.oneTimePrekey.keyId, 'fb_1');
  assert.equal(claim3.oneTimePrekey.key, fallback);
  assert.equal(claim3.oneTimePrekey.isFallback, true);
  assert.equal(claim3.remainingOneTimePrekeys, 0);
});


/**
 * VesperRelayRoom — Cloudflare SQLite-backed Durable Object with WebSocket Hibernation API.
 *
 * Sharding design:
 * - Global registry shard (`registry:global`): stores auth challenges (2-min TTL, single-use),
 *   invite records, thread ACL memberships, push subscriptions, and rate limits.
 * - Per-thread room shard (`thread:<threadId>`): stores ordered `venc1.` ciphertext messages
 *   with monotonic `seq`, idempotent `clientMessageId` deduplication (409 on collision),
 *   ciphertext-only media blobs (with TTL & optional R2), single-use WebSocket tickets,
 *   and hibernatable WebSocket connections.
 */

import {
  base64UrlToBytes,
  CHALLENGE_TTL_MS,
  issueBearerSessionToken,
  randomBase64Url,
  verifyDeviceProofSignature,
  WS_TICKET_TTL_MS,
} from './auth.mjs';
import { checkRateLimit } from './rate-limit.mjs';
import { assertAllowedPushEndpoint, sendGenericWebPush } from './web-push.mjs';

export const CIPHER_ENVELOPE_REGEX = /^venc1\.[A-Za-z0-9_-]{38,8192}$/;
export const MAX_ENVELOPE_CHARS = 8192;
export const MAX_WS_FRAME_BYTES = 4096;
export const MAX_MEDIA_UPLOAD_BYTES = 25 * 1024 * 1024; // 25 MiB cap
export const DEFAULT_MEDIA_TTL_SECONDS = 86_400;

function json(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders,
    },
  });
}

async function readJsonBounded(request, maxBytes = 64 * 1024) {
  const raw = await request.text();
  if (raw.length > maxBytes) {
    throw Object.assign(new Error('Request body exceeds allowed size limit.'), { status: 413 });
  }
  try {
    return raw ? JSON.parse(raw) : {};
  } catch {
    throw Object.assign(new Error('Malformed JSON request body.'), { status: 400 });
  }
}

function getMediaTtlMs(env) {
  const sec = Number(env?.MEDIA_TTL_SECONDS ?? DEFAULT_MEDIA_TTL_SECONDS);
  if (!Number.isFinite(sec) || sec < 60) return DEFAULT_MEDIA_TTL_SECONDS * 1000;
  return Math.min(sec, 7 * 86_400) * 1000;
}

export class VesperRelayRoom {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx.storage.sql;
    this.initSchema();

    if (
      typeof this.ctx.setWebSocketAutoResponse === 'function' &&
      typeof WebSocketRequestResponsePair !== 'undefined'
    ) {
      this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
    }
  }

  initSchema() {
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS auth_challenges (
        challenge TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS invites (
        invite_id TEXT PRIMARY KEY,
        thread_id TEXT NOT NULL,
        creator_device_id TEXT NOT NULL,
        max_uses INTEGER NOT NULL DEFAULT 1,
        uses INTEGER NOT NULL DEFAULT 0,
        revoked INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS thread_members (
        thread_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        role TEXT NOT NULL,
        joined_at INTEGER NOT NULL,
        PRIMARY KEY (thread_id, device_id)
      );
      CREATE TABLE IF NOT EXISTS messages (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        client_message_id TEXT NOT NULL UNIQUE,
        sender_device_id TEXT NOT NULL,
        cipher_envelope TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS media_blobs (
        media_id TEXT PRIMARY KEY,
        sender_device_id TEXT NOT NULL,
        manifest_sha256 TEXT NOT NULL,
        total_chunks INTEGER NOT NULL,
        total_bytes INTEGER NOT NULL,
        storage_backend TEXT NOT NULL,
        payload_json TEXT,
        expires_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS ws_tickets (
        ticket TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        thread_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS push_subscriptions (
        device_id TEXT NOT NULL,
        endpoint TEXT NOT NULL,
        p256dh TEXT NOT NULL,
        auth TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (device_id, endpoint)
      );
      CREATE TABLE IF NOT EXISTS rate_limits (
        bucket_key TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        window_start INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS device_identity_keys (
        device_id TEXT PRIMARY KEY,
        curve25519_key TEXT NOT NULL,
        ed25519_key TEXT NOT NULL,
        fallback_key_id TEXT,
        fallback_key TEXT,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS one_time_prekeys (
        device_id TEXT NOT NULL,
        key_id TEXT NOT NULL,
        prekey TEXT NOT NULL,
        consumed INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (device_id, key_id)
      );
    `);
  }

  async fetch(request) {
    const url = new URL(request.url);
    const pathname = url.pathname;
    const method = request.method.toUpperCase();

    try {
      // --- Registry Shard Internal Routes ---
      if (pathname === '/internal/auth/challenge' && method === 'POST') {
        return await this.handleAuthChallenge(request);
      }
      if (pathname === '/internal/auth/verify' && method === 'POST') {
        return await this.handleAuthVerify(request);
      }
      if (pathname === '/internal/invites/create' && method === 'POST') {
        return await this.handleInviteCreate(request);
      }
      if (pathname === '/internal/invites/redeem' && method === 'POST') {
        return await this.handleInviteRedeem(request);
      }
      if (pathname === '/internal/invites/revoke' && method === 'POST') {
        return await this.handleInviteRevoke(request);
      }
      if (pathname === '/internal/threads/list' && method === 'POST') {
        return await this.handleListThreads(request);
      }
      if (pathname === '/internal/threads/check-member' && method === 'POST') {
        return await this.handleCheckMember(request);
      }
      if (pathname === '/internal/threads/members' && method === 'POST') {
        return await this.handleGetThreadMembers(request);
      }
      if (pathname === '/internal/push/subscribe' && method === 'POST') {
        return await this.handlePushSubscribe(request);
      }
      if (pathname === '/internal/push/unsubscribe' && method === 'POST') {
        return await this.handlePushUnsubscribe(request);
      }
      if (pathname === '/internal/push/wake-devices' && method === 'POST') {
        return await this.handlePushWakeDevices(request);
      }
      if (pathname === '/internal/prekeys/upload' && method === 'POST') {
        return await this.handlePrekeyUpload(request);
      }
      if (pathname === '/internal/prekeys/claim' && method === 'POST') {
        return await this.handlePrekeyClaim(request);
      }

      // --- Thread Room Shard Internal Routes ---
      if (pathname === '/internal/room/messages' && method === 'GET') {
        return this.handleGetMessages(request, url);
      }
      if (pathname === '/internal/room/messages' && method === 'POST') {
        return await this.handlePostMessage(request);
      }
      if (pathname === '/internal/room/media' && method === 'POST') {
        return await this.handlePostMedia(request);
      }
      if (pathname.startsWith('/internal/room/media/') && method === 'GET') {
        const mediaId = decodeURIComponent(pathname.slice('/internal/room/media/'.length));
        return await this.handleGetMedia(request, mediaId);
      }
      if (pathname === '/internal/room/ws-ticket' && method === 'POST') {
        return await this.handleIssueWsTicket(request);
      }
      if (pathname === '/internal/room/ws-connect' && method === 'GET') {
        return this.handleWsUpgrade(request, url);
      }

      return json({ error: 'Not found in VesperRelayRoom.' }, 404);
    } catch (err) {
      const status = typeof err?.status === 'number' ? err.status : 500;
      return json({ error: err instanceof Error ? err.message : 'Internal relay error.' }, status);
    }
  }

  // ==================== AUTH CHALLENGE & VERIFY ====================

  async handleAuthChallenge(request) {
    const body = await readJsonBounded(request, 8192);
    const deviceId = typeof body.deviceId === 'string' ? body.deviceId.trim() : '';
    if (!/^dev-[a-f0-9]{12}$/.test(deviceId)) {
      return json({ error: 'Valid deviceId (dev-<12 hex>) is required.' }, 400);
    }

    const rl = checkRateLimit(this.sql, deviceId, 'auth:challenge');
    if (!rl.allowed) {
      return json(
        { error: 'Rate limit exceeded for auth challenge.' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    const now = Date.now();
    this.sql.exec('DELETE FROM auth_challenges WHERE expires_at < ? OR consumed = 1', now);

    const challenge = randomBase64Url(32);
    const expiresAt = now + CHALLENGE_TTL_MS;
    this.sql.exec(
      'INSERT INTO auth_challenges (challenge, device_id, expires_at, consumed) VALUES (?, ?, ?, 0)',
      challenge,
      deviceId,
      expiresAt
    );

    return json({ challenge, expiresAt, ttlMs: CHALLENGE_TTL_MS }, 200);
  }

  async handleAuthVerify(request) {
    const body = await readJsonBounded(request, 16384);
    const challenge = typeof body.challenge === 'string' ? body.challenge.trim() : '';
    const publicKeySpkiB64 =
      typeof body.publicKeySpki === 'string' ? body.publicKeySpki.trim() : '';
    const signatureB64 = typeof body.signature === 'string' ? body.signature.trim() : '';
    const requestedScope = body.scope === 'guest' ? 'guest' : 'app';

    if (!challenge || !publicKeySpkiB64 || !signatureB64) {
      return json({ error: 'challenge, publicKeySpki, and signature are required.' }, 400);
    }

    const now = Date.now();
    const rows = this.sql
      .exec(
        'SELECT challenge, device_id, expires_at, consumed FROM auth_challenges WHERE challenge = ?',
        challenge
      )
      .toArray();

    if (rows.length === 0) {
      return json({ error: 'Unknown or expired authentication challenge.' }, 401);
    }

    const row = rows[0];
    if (row.consumed === 1) {
      return json({ error: 'Authentication challenge replay rejected.' }, 401);
    }
    if (now >= row.expires_at) {
      this.sql.exec('DELETE FROM auth_challenges WHERE challenge = ?', challenge);
      return json({ error: 'Authentication challenge expired.' }, 401);
    }

    // Consume challenge immediately to guarantee single-use replay protection
    this.sql.exec('UPDATE auth_challenges SET consumed = 1 WHERE challenge = ?', challenge);

    const rl = checkRateLimit(this.sql, row.device_id, 'auth:verify');
    if (!rl.allowed) {
      return json(
        { error: 'Rate limit exceeded for auth verification.' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    let verification;
    try {
      verification = await verifyDeviceProofSignature({
        publicKeySpki: base64UrlToBytes(publicKeySpkiB64),
        challenge,
        signature: base64UrlToBytes(signatureB64),
      });
    } catch (err) {
      return json(
        { error: err instanceof Error ? err.message : 'Invalid proof encoding.' },
        401
      );
    }

    if (!verification.valid || verification.deviceId !== row.device_id) {
      return json({ error: 'ECDSA P-256 device proof verification failed.' }, 401);
    }

    const issued = await issueBearerSessionToken({
      secret: this.env.SESSION_TOKEN_SECRET,
      deviceId: verification.deviceId,
      fingerprintHex: verification.fingerprintHex,
      scope: requestedScope,
      now,
    });

    return json({
      token: issued.token,
      deviceId: verification.deviceId,
      fingerprintHex: verification.fingerprintHex,
      scope: issued.payload.scope,
      expiresAt: issued.expiresAt,
    });
  }

  // ==================== INVITES & THREAD ACL REGISTRY ====================

  async handleInviteCreate(request) {
    const body = await readJsonBounded(request, 8192);
    const { deviceId, threadId, maxUses = 1, ttlSeconds = 3600 } = body;
    if (!deviceId || typeof threadId !== 'string' || !/^[A-Za-z0-9_-]{4,64}$/.test(threadId)) {
      return json({ error: 'Valid threadId (4-64 safe chars) is required.' }, 400);
    }

    const rl = checkRateLimit(this.sql, deviceId, 'invites:create');
    if (!rl.allowed) {
      return json(
        { error: 'Rate limit exceeded for invite creation.' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    const now = Date.now();
    const boundedMaxUses = Math.max(1, Math.min(20, Number(maxUses) || 1));
    const boundedTtlMs = Math.max(60, Math.min(7 * 86_400, Number(ttlSeconds) || 3600)) * 1000;
    const inviteId = `inv_${randomBase64Url(18)}`;
    const expiresAt = now + boundedTtlMs;

    this.sql.exec(
      `INSERT INTO invites (invite_id, thread_id, creator_device_id, max_uses, uses, revoked, expires_at, created_at)
       VALUES (?, ?, ?, ?, 0, 0, ?, ?)`,
      inviteId,
      threadId,
      deviceId,
      boundedMaxUses,
      expiresAt,
      now
    );

    // Enroll creator as authorized thread owner
    this.sql.exec(
      `INSERT OR IGNORE INTO thread_members (thread_id, device_id, role, joined_at)
       VALUES (?, ?, 'owner', ?)`,
      threadId,
      deviceId,
      now
    );

    return json({ inviteId, threadId, maxUses: boundedMaxUses, expiresAt }, 201);
  }

  async handleInviteRedeem(request) {
    const body = await readJsonBounded(request, 8192);
    const { deviceId, inviteId } = body;
    if (!deviceId || typeof inviteId !== 'string' || !inviteId.trim()) {
      return json({ error: 'inviteId is required.' }, 400);
    }

    const rl = checkRateLimit(this.sql, deviceId, 'invites:redeem');
    if (!rl.allowed) {
      return json(
        { error: 'Rate limit exceeded for invite redemption.' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    const now = Date.now();
    const rows = this.sql
      .exec(
        'SELECT invite_id, thread_id, max_uses, uses, revoked, expires_at FROM invites WHERE invite_id = ?',
        inviteId.trim()
      )
      .toArray();

    if (rows.length === 0) {
      return json({ error: 'Invite not found.' }, 404);
    }

    const inv = rows[0];
    if (inv.revoked === 1) {
      return json({ error: 'Invite has been revoked.' }, 410);
    }
    if (now >= inv.expires_at) {
      return json({ error: 'Invite has expired.' }, 410);
    }

    // Check if caller is already a member (idempotent)
    const existingMember = this.sql
      .exec(
        'SELECT 1 AS ok FROM thread_members WHERE thread_id = ? AND device_id = ?',
        inv.thread_id,
        deviceId
      )
      .toArray();

    if (existingMember.length === 0) {
      if (inv.uses >= inv.max_uses) {
        return json({ error: 'Invite usage limit reached.' }, 410);
      }
      this.sql.exec('UPDATE invites SET uses = uses + 1 WHERE invite_id = ?', inv.invite_id);
      this.sql.exec(
        `INSERT OR IGNORE INTO thread_members (thread_id, device_id, role, joined_at)
         VALUES (?, ?, 'member', ?)`,
        inv.thread_id,
        deviceId,
        now
      );
    }

    return json({ threadId: inv.thread_id, joined: true }, 200);
  }

  async handleInviteRevoke(request) {
    const body = await readJsonBounded(request, 8192);
    const { deviceId, inviteId } = body;
    if (!deviceId || typeof inviteId !== 'string' || !inviteId.trim()) {
      return json({ error: 'inviteId is required.' }, 400);
    }

    const rl = checkRateLimit(this.sql, deviceId, 'invites:revoke');
    if (!rl.allowed) {
      return json(
        { error: 'Rate limit exceeded for invite revocation.' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    const rows = this.sql
      .exec('SELECT creator_device_id FROM invites WHERE invite_id = ?', inviteId.trim())
      .toArray();
    if (rows.length === 0) {
      return json({ error: 'Invite not found.' }, 404);
    }
    if (rows[0].creator_device_id !== deviceId) {
      return json({ error: 'Only the invite creator can revoke this invite.' }, 403);
    }

    this.sql.exec('UPDATE invites SET revoked = 1 WHERE invite_id = ?', inviteId.trim());
    return json({ inviteId: inviteId.trim(), revoked: true }, 200);
  }

  async handleListThreads(request) {
    const body = await readJsonBounded(request, 4096);
    const { deviceId } = body;
    const rows = this.sql
      .exec(
        'SELECT thread_id, role, joined_at FROM thread_members WHERE device_id = ? ORDER BY joined_at DESC',
        deviceId
      )
      .toArray();

    return json({
      threads: rows.map((r) => ({
        threadId: r.thread_id,
        role: r.role,
        joinedAt: r.joined_at,
      })),
    });
  }

  async handleCheckMember(request) {
    const body = await readJsonBounded(request, 4096);
    const { threadId, deviceId } = body;
    const rows = this.sql
      .exec(
        'SELECT role FROM thread_members WHERE thread_id = ? AND device_id = ?',
        threadId,
        deviceId
      )
      .toArray();
    return json({ allowed: rows.length > 0, role: rows[0]?.role ?? null });
  }

  async handleGetThreadMembers(request) {
    const body = await readJsonBounded(request, 4096);
    const { threadId } = body;
    const rows = this.sql
      .exec('SELECT device_id FROM thread_members WHERE thread_id = ?', threadId)
      .toArray();
    return json({ deviceIds: rows.map((r) => r.device_id) });
  }

  // ==================== PUSH SUBSCRIPTIONS ====================

  async handlePushSubscribe(request) {
    const body = await readJsonBounded(request, 8192);
    const { deviceId, subscription } = body;
    const rl = checkRateLimit(this.sql, deviceId, 'push:write');
    if (!rl.allowed) {
      return json(
        { error: 'Rate limit exceeded for push subscription.' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    const endpoint = assertAllowedPushEndpoint(subscription?.endpoint).toString();
    const p256dh = typeof subscription?.keys?.p256dh === 'string' ? subscription.keys.p256dh : '';
    const auth = typeof subscription?.keys?.auth === 'string' ? subscription.keys.auth : '';
    if (!p256dh || !auth) {
      return json({ error: 'Push subscription keys.p256dh and keys.auth are required.' }, 400);
    }

    this.sql.exec(
      `INSERT INTO push_subscriptions (device_id, endpoint, p256dh, auth, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(device_id, endpoint) DO UPDATE SET p256dh = excluded.p256dh, auth = excluded.auth, updated_at = excluded.updated_at`,
      deviceId,
      endpoint,
      p256dh,
      auth,
      Date.now()
    );
    return json({ subscribed: true }, 200);
  }

  async handlePushUnsubscribe(request) {
    const body = await readJsonBounded(request, 4096);
    const { deviceId, endpoint } = body;
    if (typeof endpoint === 'string' && endpoint.trim()) {
      this.sql.exec(
        'DELETE FROM push_subscriptions WHERE device_id = ? AND endpoint = ?',
        deviceId,
        endpoint.trim()
      );
    } else {
      this.sql.exec('DELETE FROM push_subscriptions WHERE device_id = ?', deviceId);
    }
    return json({ unsubscribed: true }, 200);
  }

  async handlePushWakeDevices(request) {
    const body = await readJsonBounded(request, 8192);
    const { deviceIds } = body;
    if (this.env.PUSH_ENABLED !== 'true' || !Array.isArray(deviceIds) || deviceIds.length === 0) {
      return json({ sent: 0 });
    }
    if (!this.env.VAPID_PUBLIC_KEY || !this.env.VAPID_PRIVATE_KEY || !this.env.VAPID_SUBJECT) {
      return json({ sent: 0, skipped: 'VAPID secrets not configured' });
    }

    let sent = 0;
    for (const devId of deviceIds) {
      const subs = this.sql
        .exec(
          'SELECT endpoint, p256dh, auth FROM push_subscriptions WHERE device_id = ?',
          devId
        )
        .toArray();
      for (const sub of subs) {
        try {
          const res = await sendGenericWebPush({
            subscription: {
              endpoint: sub.endpoint,
              keys: { p256dh: sub.p256dh, auth: sub.auth },
            },
            vapidPublicKey: this.env.VAPID_PUBLIC_KEY,
            vapidPrivateKey: this.env.VAPID_PRIVATE_KEY,
            vapidSubject: this.env.VAPID_SUBJECT,
          });
          if (res.ok) {
            sent += 1;
          } else if (res.status === 404 || res.status === 410) {
            this.sql.exec(
              'DELETE FROM push_subscriptions WHERE device_id = ? AND endpoint = ?',
              devId,
              sub.endpoint
            );
          }
        } catch {
          // Non-fatal wake error; never leaks plaintext
        }
      }
    }
    return json({ sent });
  }

  // ==================== AUDITED RATCHET PREKEYS (ATOMIC DO SQLITE) ====================

  async handlePrekeyUpload(request) {
    const body = await readJsonBounded(request, 64 * 1024);
    const { deviceId, curve25519Key, ed25519Key, oneTimePrekeys, fallbackKey } = body;

    if (!deviceId || !/^dev-[a-f0-9]{12}$/.test(deviceId)) {
      return json({ error: 'Valid authenticated deviceId is required.' }, 400);
    }

    const rl = checkRateLimit(this.sql, deviceId, 'prekeys:upload');
    if (!rl.allowed) {
      return json(
        { error: 'Rate limit exceeded for prekey upload.' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    const b64KeyRegex = /^[A-Za-z0-9+/=_-]{40,88}$/;
    if (
      typeof curve25519Key !== 'string' ||
      !b64KeyRegex.test(curve25519Key.trim()) ||
      typeof ed25519Key !== 'string' ||
      !b64KeyRegex.test(ed25519Key.trim())
    ) {
      return json(
        { error: 'Valid base64 Curve25519 and Ed25519 identity keys are required.' },
        422
      );
    }

    if (!Array.isArray(oneTimePrekeys) || oneTimePrekeys.length > 100) {
      return json({ error: 'oneTimePrekeys must be an array of at most 100 keys.' }, 422);
    }

    let fbId = null;
    let fbKey = null;
    if (fallbackKey !== undefined && fallbackKey !== null) {
      if (
        typeof fallbackKey.keyId !== 'string' ||
        !/^[A-Za-z0-9_.:-]{1,64}$/.test(fallbackKey.keyId) ||
        typeof fallbackKey.key !== 'string' ||
        !b64KeyRegex.test(fallbackKey.key.trim())
      ) {
        return json({ error: 'Invalid fallbackKey structure.' }, 422);
      }
      fbId = fallbackKey.keyId;
      fbKey = fallbackKey.key.trim();
    }

    const now = Date.now();
    this.sql.exec(
      `INSERT INTO device_identity_keys (device_id, curve25519_key, ed25519_key, fallback_key_id, fallback_key, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(device_id) DO UPDATE SET
         curve25519_key = excluded.curve25519_key,
         ed25519_key = excluded.ed25519_key,
         fallback_key_id = COALESCE(excluded.fallback_key_id, device_identity_keys.fallback_key_id),
         fallback_key = COALESCE(excluded.fallback_key, device_identity_keys.fallback_key),
         updated_at = excluded.updated_at`,
      deviceId,
      curve25519Key.trim(),
      ed25519Key.trim(),
      fbId,
      fbKey,
      now
    );

    let uploaded = 0;
    for (let i = 0; i < oneTimePrekeys.length; i++) {
      const entry = oneTimePrekeys[i];
      if (
        !entry ||
        typeof entry.keyId !== 'string' ||
        !/^[A-Za-z0-9_.:-]{1,64}$/.test(entry.keyId) ||
        typeof entry.key !== 'string' ||
        !b64KeyRegex.test(entry.key.trim())
      ) {
        return json({ error: `Invalid one-time prekey at index ${i}.` }, 422);
      }
      this.sql.exec(
        `INSERT OR IGNORE INTO one_time_prekeys (device_id, key_id, prekey, consumed, created_at)
         VALUES (?, ?, ?, 0, ?)`,
        deviceId,
        entry.keyId,
        entry.key.trim(),
        now + i
      );
      uploaded += 1;
    }

    const countRows = this.sql
      .exec(
        'SELECT COUNT(*) AS cnt FROM one_time_prekeys WHERE device_id = ? AND consumed = 0',
        deviceId
      )
      .toArray();
    const availableOneTimePrekeys = Number(countRows[0]?.cnt ?? 0);

    return json({ uploaded, availableOneTimePrekeys }, 201);
  }

  async handlePrekeyClaim(request) {
    const body = await readJsonBounded(request, 8192);
    const { callerDeviceId, targetDeviceId } = body;

    if (!callerDeviceId || typeof targetDeviceId !== 'string' || !/^dev-[a-f0-9]{12}$/.test(targetDeviceId.trim())) {
      return json({ error: 'Valid targetDeviceId (dev-<12 hex>) is required.' }, 400);
    }

    const rl = checkRateLimit(this.sql, callerDeviceId, 'prekeys:claim');
    if (!rl.allowed) {
      return json(
        { error: 'Rate limit exceeded for prekey claim.' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    const target = targetDeviceId.trim();
    const idRows = this.sql
      .exec(
        'SELECT device_id, curve25519_key, ed25519_key, fallback_key_id, fallback_key FROM device_identity_keys WHERE device_id = ?',
        target
      )
      .toArray();

    if (idRows.length === 0) {
      return json({ error: 'No prekey bundle published for target device.' }, 404);
    }

    const idRow = idRows[0];

    // Atomic single-turn SQLite claim: select oldest unconsumed one-time prekey & immediately consume it
    const otkRows = this.sql
      .exec(
        `SELECT key_id, prekey FROM one_time_prekeys
         WHERE device_id = ? AND consumed = 0
         ORDER BY created_at ASC, key_id ASC
         LIMIT 1`,
        target
      )
      .toArray();

    let claimedPrekey = null;
    if (otkRows.length > 0) {
      const otk = otkRows[0];
      this.sql.exec(
        'UPDATE one_time_prekeys SET consumed = 1 WHERE device_id = ? AND key_id = ? AND consumed = 0',
        target,
        otk.key_id
      );
      claimedPrekey = {
        keyId: otk.key_id,
        key: otk.prekey,
        isFallback: false,
      };
    } else if (idRow.fallback_key && idRow.fallback_key_id) {
      claimedPrekey = {
        keyId: idRow.fallback_key_id,
        key: idRow.fallback_key,
        isFallback: true,
      };
    }

    const remainingRows = this.sql
      .exec(
        'SELECT COUNT(*) AS cnt FROM one_time_prekeys WHERE device_id = ? AND consumed = 0',
        target
      )
      .toArray();
    const remainingOneTimePrekeys = Number(remainingRows[0]?.cnt ?? 0);

    return json({
      deviceId: idRow.device_id,
      curve25519Key: idRow.curve25519_key,
      ed25519Key: idRow.ed25519_key,
      oneTimePrekey: claimedPrekey,
      remainingOneTimePrekeys,
    });
  }

  // ==================== THREAD ROOM MESSAGES ====================

  handleGetMessages(request, url) {
    const deviceId = request.headers.get('X-Vesper-Device-Id') || '';
    const rl = checkRateLimit(this.sql, deviceId || 'anon', 'messages:get');
    if (!rl.allowed) {
      return json(
        { error: 'Rate limit exceeded for message fetch.' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    const after = Math.max(0, Number.parseInt(url.searchParams.get('after') ?? '0', 10) || 0);
    const limit = Math.max(
      1,
      Math.min(100, Number.parseInt(url.searchParams.get('limit') ?? '50', 10) || 50)
    );

    const rows = this.sql
      .exec(
        `SELECT seq, client_message_id, sender_device_id, cipher_envelope, created_at
         FROM messages WHERE seq > ? ORDER BY seq ASC LIMIT ?`,
        after,
        limit
      )
      .toArray();

    const lastSeqRow = this.sql.exec('SELECT MAX(seq) AS max_seq FROM messages').toArray();
    const latestSeq = Number(lastSeqRow[0]?.max_seq ?? 0);

    return json({
      messages: rows.map((r) => ({
        seq: r.seq,
        clientMessageId: r.client_message_id,
        senderDeviceId: r.sender_device_id,
        cipherEnvelope: r.cipher_envelope,
        createdAt: r.created_at,
      })),
      latestSeq,
    });
  }

  async handlePostMessage(request) {
    const body = await readJsonBounded(request, 24 * 1024);
    const senderDeviceId = request.headers.get('X-Vesper-Device-Id') || '';
    const threadId = request.headers.get('X-Vesper-Thread-Id') || '';

    const rl = checkRateLimit(this.sql, senderDeviceId, 'messages:post');
    if (!rl.allowed) {
      return json(
        { error: 'Rate limit exceeded for sending messages.' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    const clientMessageId =
      typeof body.clientMessageId === 'string' ? body.clientMessageId.trim() : '';
    const cipherEnvelope =
      typeof body.cipherEnvelope === 'string' ? body.cipherEnvelope.trim() : '';

    if (!/^[A-Za-z0-9_-]{6,128}$/.test(clientMessageId)) {
      return json({ error: 'Valid clientMessageId (6-128 safe chars) is required.' }, 400);
    }
    if (cipherEnvelope.length > MAX_ENVELOPE_CHARS || !CIPHER_ENVELOPE_REGEX.test(cipherEnvelope)) {
      return json(
        {
          error:
            'Rejected payload: only authenticated venc1. ciphertext envelopes within size bounds are accepted.',
        },
        422
      );
    }

    // Idempotent clientMessageId check + 409 collision refusal
    const existing = this.sql
      .exec(
        'SELECT seq, client_message_id, sender_device_id, cipher_envelope, created_at FROM messages WHERE client_message_id = ?',
        clientMessageId
      )
      .toArray();

    if (existing.length > 0) {
      const row = existing[0];
      if (row.cipher_envelope === cipherEnvelope && row.sender_device_id === senderDeviceId) {
        return json(
          {
            seq: row.seq,
            clientMessageId: row.client_message_id,
            senderDeviceId: row.sender_device_id,
            createdAt: row.created_at,
            idempotentReplay: true,
          },
          200
        );
      }
      return json(
        {
          error:
            'clientMessageId collision: different ciphertext or sender attempted with an existing clientMessageId.',
        },
        409
      );
    }

    const now = Date.now();
    this.sql.exec(
      `INSERT INTO messages (client_message_id, sender_device_id, cipher_envelope, created_at)
       VALUES (?, ?, ?, ?)`,
      clientMessageId,
      senderDeviceId,
      cipherEnvelope,
      now
    );

    const inserted = this.sql
      .exec(
        'SELECT seq, client_message_id, sender_device_id, cipher_envelope, created_at FROM messages WHERE client_message_id = ?',
        clientMessageId
      )
      .toArray()[0];

    // Broadcast lightweight encrypted notification to connected hibernatable WebSockets
    this.broadcastToRoom({
      type: 'message',
      threadId,
      seq: inserted.seq,
      clientMessageId: inserted.client_message_id,
      senderDeviceId: inserted.sender_device_id,
      cipherEnvelope: inserted.cipher_envelope,
      createdAt: inserted.created_at,
    });

    return json(
      {
        seq: inserted.seq,
        clientMessageId: inserted.client_message_id,
        senderDeviceId: inserted.sender_device_id,
        createdAt: inserted.created_at,
        idempotentReplay: false,
      },
      201
    );
  }

  // ==================== CIPHERTEXT-ONLY MEDIA RELAY ====================

  async handlePostMedia(request) {
    const senderDeviceId = request.headers.get('X-Vesper-Device-Id') || '';
    const rl = checkRateLimit(this.sql, senderDeviceId, 'media:post');
    if (!rl.allowed) {
      return json(
        { error: 'Rate limit exceeded for encrypted media upload.' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    const rawText = await request.text();
    if (rawText.length > MAX_MEDIA_UPLOAD_BYTES) {
      return json({ error: 'Encrypted media upload exceeds 25 MiB cap.' }, 413);
    }

    let body;
    try {
      body = JSON.parse(rawText);
    } catch {
      return json({ error: 'Malformed JSON media payload.' }, 400);
    }

    const { mediaId, manifestSha256, totalChunks, chunks } = body;
    if (
      typeof mediaId !== 'string' ||
      !/^m_[A-Za-z0-9_-]{12,64}$/.test(mediaId) ||
      typeof manifestSha256 !== 'string' ||
      !/^[A-Fa-f0-9]{64}$/.test(manifestSha256) ||
      !Number.isInteger(totalChunks) ||
      totalChunks < 1 ||
      !Array.isArray(chunks) ||
      chunks.length !== totalChunks
    ) {
      return json({ error: 'Invalid ciphertext-only media blob manifest.' }, 422);
    }

    // Refuse any plaintext filename/cek fields on relay media upload
    if ('cek' in body || 'fileName' in body || 'plaintext' in body) {
      return json(
        { error: 'Rejected: relay media endpoint accepts ciphertext chunks only (no CEKs or filenames).' },
        422
      );
    }

    for (let i = 0; i < chunks.length; i++) {
      const c = chunks[i];
      if (
        !c ||
        c.index !== i ||
        typeof c.ivBase64Url !== 'string' ||
        typeof c.ciphertextBase64Url !== 'string'
      ) {
        return json({ error: `Invalid encrypted chunk structure at index ${i}.` }, 422);
      }
    }

    const now = Date.now();
    this.sql.exec('DELETE FROM media_blobs WHERE expires_at < ?', now);

    const expiresAt = now + getMediaTtlMs(this.env);
    const serialized = JSON.stringify({ mediaId, manifestSha256, totalChunks, chunks });

    if (this.env.MEDIA_R2_ENABLED === 'true' && this.env.VESPER_MEDIA_R2) {
      await this.env.VESPER_MEDIA_R2.put(`media/${mediaId}`, serialized);
      this.sql.exec(
        `INSERT OR REPLACE INTO media_blobs
         (media_id, sender_device_id, manifest_sha256, total_chunks, total_bytes, storage_backend, payload_json, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, 'r2', NULL, ?, ?)`,
        mediaId,
        senderDeviceId,
        manifestSha256.toUpperCase(),
        totalChunks,
        serialized.length,
        expiresAt,
        now
      );
    } else {
      this.sql.exec(
        `INSERT OR REPLACE INTO media_blobs
         (media_id, sender_device_id, manifest_sha256, total_chunks, total_bytes, storage_backend, payload_json, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, 'sqlite', ?, ?, ?)`,
        mediaId,
        senderDeviceId,
        manifestSha256.toUpperCase(),
        totalChunks,
        serialized.length,
        serialized,
        expiresAt,
        now
      );
    }

    return json({ mediaId, stored: true, expiresAt }, 201);
  }

  async handleGetMedia(request, mediaId) {
    const deviceId = request.headers.get('X-Vesper-Device-Id') || '';
    const rl = checkRateLimit(this.sql, deviceId || 'anon', 'media:get');
    if (!rl.allowed) {
      return json(
        { error: 'Rate limit exceeded for media fetch.' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    const now = Date.now();
    this.sql.exec('DELETE FROM media_blobs WHERE expires_at < ?', now);

    const rows = this.sql
      .exec(
        'SELECT media_id, storage_backend, payload_json, expires_at FROM media_blobs WHERE media_id = ?',
        mediaId
      )
      .toArray();

    if (rows.length === 0) {
      return json({ error: 'Encrypted media blob not found or expired.' }, 404);
    }
    const row = rows[0];
    if (now >= row.expires_at) {
      this.sql.exec('DELETE FROM media_blobs WHERE media_id = ?', mediaId);
      return json({ error: 'Encrypted media blob expired.' }, 404);
    }

    let rawJson = row.payload_json;
    if (row.storage_backend === 'r2' && this.env.VESPER_MEDIA_R2) {
      const obj = await this.env.VESPER_MEDIA_R2.get(`media/${mediaId}`);
      if (!obj) return json({ error: 'Encrypted media object missing in R2.' }, 404);
      rawJson = await obj.text();
    }

    return new Response(rawJson, {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    });
  }

  // ==================== WEBSOCKET HIBERNATION API ====================

  async handleIssueWsTicket(request) {
    const body = await readJsonBounded(request, 4096);
    const { deviceId, threadId } = body;
    const rl = checkRateLimit(this.sql, deviceId, 'ws:ticket');
    if (!rl.allowed) {
      return json(
        { error: 'Rate limit exceeded for WebSocket ticket issuance.' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    const now = Date.now();
    this.sql.exec('DELETE FROM ws_tickets WHERE expires_at < ?', now);

    const ticket = `vtkt1_${randomBase64Url(24)}`;
    const expiresAt = now + WS_TICKET_TTL_MS;
    this.sql.exec(
      'INSERT INTO ws_tickets (ticket, device_id, thread_id, expires_at) VALUES (?, ?, ?, ?)',
      ticket,
      deviceId,
      threadId,
      expiresAt
    );

    return json({ ticket, threadId, expiresAt, ttlMs: WS_TICKET_TTL_MS }, 200);
  }

  handleWsUpgrade(request, url) {
    const ticket = url.searchParams.get('ticket') || '';
    const threadId = url.searchParams.get('threadId') || '';
    const afterSeq = Math.max(0, Number.parseInt(url.searchParams.get('after') ?? '0', 10) || 0);

    if (!ticket || !threadId) {
      return json({ error: 'Single-use WebSocket ticket and threadId are required.' }, 401);
    }

    const now = Date.now();
    const rows = this.sql
      .exec(
        'SELECT ticket, device_id, thread_id, expires_at FROM ws_tickets WHERE ticket = ?',
        ticket
      )
      .toArray();

    if (rows.length === 0) {
      return json({ error: 'Invalid or already-consumed WebSocket ticket.' }, 401);
    }

    const row = rows[0];
    // Single-use: delete ticket immediately upon first use
    this.sql.exec('DELETE FROM ws_tickets WHERE ticket = ?', ticket);

    if (now >= row.expires_at || row.thread_id !== threadId) {
      return json({ error: 'Expired or thread-mismatched WebSocket ticket.' }, 401);
    }

    if (typeof WebSocketPair === 'undefined') {
      return json({ error: 'WebSocketPair unavailable in this runtime.' }, 500);
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];

    const attachment = { deviceId: row.device_id, threadId: row.thread_id };
    this.ctx.acceptWebSocket(server, [row.device_id, row.thread_id]);
    if (typeof server.serializeAttachment === 'function') {
      server.serializeAttachment(attachment);
    }

    // Immediate sequence catch-up on connect if client supplied `after` cursor
    const missedRows = this.sql
      .exec(
        `SELECT seq, client_message_id, sender_device_id, cipher_envelope, created_at
         FROM messages WHERE seq > ? ORDER BY seq ASC LIMIT 100`,
        afterSeq
      )
      .toArray();

    try {
      server.send(
        JSON.stringify({
          type: 'connected',
          threadId: row.thread_id,
          deviceId: row.device_id,
          missed: missedRows.map((r) => ({
            seq: r.seq,
            clientMessageId: r.client_message_id,
            senderDeviceId: r.sender_device_id,
            cipherEnvelope: r.cipher_envelope,
            createdAt: r.created_at,
          })),
        })
      );
    } catch {
      // ignore initial send failure
    }

    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    const raw = typeof message === 'string' ? message : new TextDecoder().decode(message);
    if (raw.length > MAX_WS_FRAME_BYTES) {
      ws.close(1009, 'Frame exceeds 4 KiB bound.');
      return;
    }

    if (raw === 'ping') {
      ws.send('pong');
      return;
    }

    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      ws.send(JSON.stringify({ type: 'error', error: 'Malformed WebSocket JSON frame.' }));
      return;
    }

    const meta =
      typeof ws.deserializeAttachment === 'function' ? ws.deserializeAttachment() : null;
    const senderDeviceId = meta?.deviceId ?? 'unknown';
    const threadId = meta?.threadId ?? '';

    if (parsed.type === 'ping') {
      ws.send(JSON.stringify({ type: 'pong', ts: Date.now() }));
      return;
    }

    if (parsed.type === 'catchup') {
      const after = Math.max(0, Number.parseInt(String(parsed.after ?? 0), 10) || 0);
      const rows = this.sql
        .exec(
          `SELECT seq, client_message_id, sender_device_id, cipher_envelope, created_at
           FROM messages WHERE seq > ? ORDER BY seq ASC LIMIT 100`,
          after
        )
        .toArray();
      ws.send(
        JSON.stringify({
          type: 'catchup',
          threadId,
          messages: rows.map((r) => ({
            seq: r.seq,
            clientMessageId: r.client_message_id,
            senderDeviceId: r.sender_device_id,
            cipherEnvelope: r.cipher_envelope,
            createdAt: r.created_at,
          })),
        })
      );
      return;
    }

    if (
      parsed.type === 'receipt' &&
      (Number.isInteger(parsed.seq) ||
        (typeof parsed.clientMessageId === 'string' && parsed.clientMessageId.length > 0)) &&
      (parsed.kind === 'delivered' || parsed.kind === 'read')
    ) {
      this.broadcastToRoom(
        {
          type: 'receipt',
          threadId,
          ...(Number.isInteger(parsed.seq) ? { seq: parsed.seq } : {}),
          ...(typeof parsed.clientMessageId === 'string'
            ? { clientMessageId: parsed.clientMessageId }
            : {}),
          kind: parsed.kind,
          fromDeviceId: senderDeviceId,
          ts: Date.now(),
        },
        ws
      );
      return;
    }

    if (parsed.type === 'typing' && typeof parsed.active === 'boolean') {
      if (this.env.TYPING_INDICATORS_ENABLED === 'false') return;
      this.broadcastToRoom(
        {
          type: 'typing',
          threadId,
          active: parsed.active,
          fromDeviceId: senderDeviceId,
          ts: Date.now(),
        },
        ws
      );
      return;
    }

    ws.send(JSON.stringify({ type: 'error', error: 'Unsupported WebSocket frame type.' }));
  }

  async webSocketClose(ws, code, reason) {
    try {
      ws.close(code || 1000, reason || 'Closed');
    } catch {
      // already closed
    }
  }

  async webSocketError(ws) {
    try {
      ws.close(1011, 'WebSocket transport error');
    } catch {
      // already closed
    }
  }

  broadcastToRoom(payload, excludeWs = null) {
    const sockets =
      typeof this.ctx.getWebSockets === 'function' ? this.ctx.getWebSockets() : [];
    const serialized = JSON.stringify(payload);
    for (const sock of sockets) {
      if (excludeWs && sock === excludeWs) continue;
      try {
        sock.send(serialized);
      } catch {
        // ignore stale socket
      }
    }
  }
}

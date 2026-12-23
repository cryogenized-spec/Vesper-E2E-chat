/**
 * Vesper Relay Cloudflare Worker Entry Point (`vesper-relay-staging`).
 *
 * Shards room traffic across per-thread `VesperRelayRoom` SQLite Durable Objects while
 * enforcing centralized auth/ACL membership checks via the registry shard so unauthenticated
 * or unauthorized callers cannot enumerate or join arbitrary rooms.
 */

import { extractBearerToken, verifyBearerSessionToken } from './auth.mjs';
import {
  classifyRouteAccess,
  evaluateOriginPolicy,
  jsonResponse,
  withSecurityHeaders,
} from './cors.mjs';
import { VesperRelayRoom } from './room-do.mjs';

export { VesperRelayRoom };

const THREAD_ID_REGEX = /^[A-Za-z0-9_-]{4,64}$/;

function getRegistryStub(env) {
  const id = env.VESPER_RELAY_ROOMS.idFromName('registry:global');
  return env.VESPER_RELAY_ROOMS.get(id);
}

function getThreadStub(env, threadId) {
  const id = env.VESPER_RELAY_ROOMS.idFromName(`thread:${threadId}`);
  return env.VESPER_RELAY_ROOMS.get(id);
}

async function authenticateBearer(request, env, routeAccess) {
  const token = extractBearerToken(request);
  if (!token) {
    return { ok: false, status: 401, error: 'Missing Authorization: Bearer token.' };
  }
  try {
    const session = await verifyBearerSessionToken(token, env.SESSION_TOKEN_SECRET);
    if (routeAccess === 'app-only' && session.scope === 'guest') {
      return { ok: false, status: 403, error: 'Guest tokens are forbidden on app-only routes.' };
    }
    return { ok: true, session };
  } catch (err) {
    return {
      ok: false,
      status: 401,
      error: err instanceof Error ? err.message : 'Invalid bearer session token.',
    };
  }
}

async function assertThreadMembership(env, threadId, deviceId) {
  const registry = getRegistryStub(env);
  const res = await registry.fetch('https://do.internal/internal/threads/check-member', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ threadId, deviceId }),
  });
  if (!res.ok) return false;
  const data = await res.json();
  return Boolean(data.allowed);
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const pathname = url.pathname;
    const method = request.method.toUpperCase();

    if (pathname === '/health' && method === 'GET') {
      return jsonResponse({
        ok: true,
        service: 'vesper-relay',
        pushEnabled: env.PUSH_ENABLED === 'true',
        accountRegistrationEnabled: env.ACCOUNT_REGISTRATION_ENABLED === 'true',
      });
    }

    const routeAccess = classifyRouteAccess(pathname, method);
    const cors = evaluateOriginPolicy(request, env, routeAccess);
    if (!cors.allowed) {
      return jsonResponse({ error: cors.error }, cors.status, cors.headers);
    }

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: cors.headers });
    }

    // Optional account registration flag (disabled by default)
    if (pathname.startsWith('/v1/accounts') && env.ACCOUNT_REGISTRATION_ENABLED !== 'true') {
      return jsonResponse(
        { error: 'Account registration is disabled on this relay.' },
        403,
        cors.headers
      );
    }

    // --- Public Auth Challenge & Verify ---
    if (pathname === '/v1/auth/challenge' && method === 'POST') {
      const res = await getRegistryStub(env).fetch(
        'https://do.internal/internal/auth/challenge',
        { method: 'POST', body: await request.text() }
      );
      return withSecurityHeaders(res, cors.headers);
    }

    if (pathname === '/v1/auth/verify' && method === 'POST') {
      const rawBody = await request.text();
      let parsedBody = {};
      try {
        parsedBody = rawBody ? JSON.parse(rawBody) : {};
      } catch {
        return jsonResponse({ error: 'Malformed JSON body.' }, 400, cors.headers);
      }
      // Enforce scope from verified Origin if present: guest origin can ONLY receive guest scope
      const effectiveScope = cors.originKind === 'guest' ? 'guest' : parsedBody.scope ?? 'app';
      const res = await getRegistryStub(env).fetch('https://do.internal/internal/auth/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...parsedBody, scope: effectiveScope }),
      });
      return withSecurityHeaders(res, cors.headers);
    }

    // --- WebSocket Upgrade (Single-Use Ticket Auth ONLY — NEVER Bearer Token in Query) ---
    if (pathname === '/v1/ws' && method === 'GET') {
      if (
        url.searchParams.has('token') ||
        url.searchParams.has('bearer') ||
        url.searchParams.has('authorization') ||
        url.searchParams.has('auth')
      ) {
        return jsonResponse(
          { error: 'Bearer tokens are strictly forbidden in WebSocket query strings. Use POST /v1/ws/ticket.' },
          400,
          cors.headers
        );
      }

      const threadId = url.searchParams.get('threadId') || '';
      const ticket = url.searchParams.get('ticket') || '';
      const after = url.searchParams.get('after') || '0';
      if (!THREAD_ID_REGEX.test(threadId) || !ticket) {
        return jsonResponse({ error: 'Valid threadId and single-use ticket are required.' }, 401, cors.headers);
      }

      const forwardUrl = new URL('https://do.internal/internal/room/ws-connect');
      forwardUrl.searchParams.set('threadId', threadId);
      forwardUrl.searchParams.set('ticket', ticket);
      forwardUrl.searchParams.set('after', after);
      return getThreadStub(env, threadId).fetch(
        new Request(forwardUrl.toString(), {
          method: 'GET',
          headers: request.headers,
        })
      );
    }

    // --- Authenticated Endpoints Below ---
    const auth = await authenticateBearer(request, env, routeAccess);
    if (!auth.ok) {
      return jsonResponse({ error: auth.error }, auth.status, cors.headers);
    }
    const { deviceId } = auth.session;

    // Invites
    if (pathname === '/v1/invites' && method === 'POST') {
      const body = await request.json().catch(() => null);
      if (!body) return jsonResponse({ error: 'Malformed JSON body.' }, 400, cors.headers);
      const res = await getRegistryStub(env).fetch('https://do.internal/internal/invites/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...body, deviceId }),
      });
      return withSecurityHeaders(res, cors.headers);
    }

    if (pathname === '/v1/invites/redeem' && method === 'POST') {
      const body = await request.json().catch(() => null);
      if (!body) return jsonResponse({ error: 'Malformed JSON body.' }, 400, cors.headers);
      const res = await getRegistryStub(env).fetch('https://do.internal/internal/invites/redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...body, deviceId }),
      });
      return withSecurityHeaders(res, cors.headers);
    }

    if (pathname === '/v1/invites/revoke' && method === 'POST') {
      const body = await request.json().catch(() => null);
      if (!body) return jsonResponse({ error: 'Malformed JSON body.' }, 400, cors.headers);
      const res = await getRegistryStub(env).fetch('https://do.internal/internal/invites/revoke', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...body, deviceId }),
      });
      return withSecurityHeaders(res, cors.headers);
    }

    // Thread listing (App-only)
    if (pathname === '/v1/threads' && method === 'GET') {
      const res = await getRegistryStub(env).fetch('https://do.internal/internal/threads/list', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId }),
      });
      return withSecurityHeaders(res, cors.headers);
    }

    // WebSocket Single-Use Ticket Issuance
    if (pathname === '/v1/ws/ticket' && method === 'POST') {
      const body = await request.json().catch(() => null);
      const threadId = typeof body?.threadId === 'string' ? body.threadId.trim() : '';
      if (!THREAD_ID_REGEX.test(threadId)) {
        return jsonResponse({ error: 'Valid threadId is required.' }, 400, cors.headers);
      }
      const allowed = await assertThreadMembership(env, threadId, deviceId);
      if (!allowed) {
        return jsonResponse({ error: 'Not a member of this encrypted thread.' }, 403, cors.headers);
      }
      const res = await getThreadStub(env, threadId).fetch(
        'https://do.internal/internal/room/ws-ticket',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId, threadId }),
        }
      );
      return withSecurityHeaders(res, cors.headers);
    }

    // Ratchet Prekeys (Curve25519/Ed25519 identity + atomic one-time prekey claim)
    if (pathname === '/v1/prekeys' && method === 'POST') {
      const body = await request.json().catch(() => null);
      if (!body) return jsonResponse({ error: 'Malformed JSON body.' }, 400, cors.headers);
      const res = await getRegistryStub(env).fetch('https://do.internal/internal/prekeys/upload', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...body, deviceId }),
      });
      return withSecurityHeaders(res, cors.headers);
    }

    if (pathname === '/v1/prekeys/claim' && method === 'POST') {
      const body = await request.json().catch(() => null);
      if (!body) return jsonResponse({ error: 'Malformed JSON body.' }, 400, cors.headers);
      const res = await getRegistryStub(env).fetch('https://do.internal/internal/prekeys/claim', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          callerDeviceId: deviceId,
          targetDeviceId: body.targetDeviceId,
        }),
      });
      return withSecurityHeaders(res, cors.headers);
    }

    // Push config / subscribe / unsubscribe (gated by PUSH_ENABLED)
    if (pathname === '/v1/push/config' && method === 'GET') {
      const enabled = env.PUSH_ENABLED === 'true' && Boolean(env.VAPID_PUBLIC_KEY);
      return jsonResponse(
        {
          enabled,
          vapidPublicKey: enabled ? env.VAPID_PUBLIC_KEY : null,
        },
        200,
        cors.headers
      );
    }

    if (pathname === '/v1/push/subscribe' && method === 'POST') {
      if (env.PUSH_ENABLED !== 'true') {
        return jsonResponse({ error: 'Web Push is disabled on this relay.' }, 503, cors.headers);
      }
      const body = await request.json().catch(() => null);
      if (!body) return jsonResponse({ error: 'Malformed JSON body.' }, 400, cors.headers);
      const res = await getRegistryStub(env).fetch('https://do.internal/internal/push/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId, subscription: body.subscription }),
      });
      return withSecurityHeaders(res, cors.headers);
    }

    if (pathname === '/v1/push/unsubscribe' && method === 'POST') {
      if (env.PUSH_ENABLED !== 'true') {
        return jsonResponse({ error: 'Web Push is disabled on this relay.' }, 503, cors.headers);
      }
      const body = await request.json().catch(() => ({}));
      const res = await getRegistryStub(env).fetch(
        'https://do.internal/internal/push/unsubscribe',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ deviceId, endpoint: body?.endpoint }),
        }
      );
      return withSecurityHeaders(res, cors.headers);
    }

    // --- Thread-Sharded Messages & Media Routes ---
    const msgMatch = pathname.match(/^\/v1\/threads\/([A-Za-z0-9_-]{4,64})\/messages$/);
    if (msgMatch) {
      const threadId = msgMatch[1];
      const allowed = await assertThreadMembership(env, threadId, deviceId);
      if (!allowed) {
        return jsonResponse({ error: 'Forbidden: caller is not authorized for this thread.' }, 403, cors.headers);
      }

      if (method === 'GET') {
        const target = new URL('https://do.internal/internal/room/messages');
        if (url.searchParams.has('after')) target.searchParams.set('after', url.searchParams.get('after'));
        if (url.searchParams.has('limit')) target.searchParams.set('limit', url.searchParams.get('limit'));
        const res = await getThreadStub(env, threadId).fetch(target.toString(), {
          method: 'GET',
          headers: { 'X-Vesper-Device-Id': deviceId, 'X-Vesper-Thread-Id': threadId },
        });
        return withSecurityHeaders(res, cors.headers);
      }

      if (method === 'POST') {
        const res = await getThreadStub(env, threadId).fetch(
          'https://do.internal/internal/room/messages',
          {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'X-Vesper-Device-Id': deviceId,
              'X-Vesper-Thread-Id': threadId,
            },
            body: await request.text(),
          }
        );

        // Trigger optional generic wake-only push to other thread members
        if (res.status === 201 && env.PUSH_ENABLED === 'true') {
          const wakePromise = (async () => {
            const membersRes = await getRegistryStub(env).fetch(
              'https://do.internal/internal/threads/members',
              {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ threadId }),
              }
            );
            if (!membersRes.ok) return;
            const { deviceIds } = await membersRes.json();
            const peers = (deviceIds || []).filter((id) => id !== deviceId);
            if (peers.length === 0) return;
            await getRegistryStub(env).fetch('https://do.internal/internal/push/wake-devices', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ deviceIds: peers }),
            });
          })();
          if (ctx && typeof ctx.waitUntil === 'function') {
            ctx.waitUntil(wakePromise);
          } else {
            await wakePromise;
          }
        }

        return withSecurityHeaders(res, cors.headers);
      }
    }

    const mediaPostMatch = pathname.match(/^\/v1\/threads\/([A-Za-z0-9_-]{4,64})\/media$/);
    if (mediaPostMatch && method === 'POST') {
      const threadId = mediaPostMatch[1];
      const allowed = await assertThreadMembership(env, threadId, deviceId);
      if (!allowed) {
        return jsonResponse({ error: 'Forbidden: caller is not authorized for this thread.' }, 403, cors.headers);
      }
      const res = await getThreadStub(env, threadId).fetch(
        'https://do.internal/internal/room/media',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Vesper-Device-Id': deviceId,
            'X-Vesper-Thread-Id': threadId,
          },
          body: await request.text(),
        }
      );
      return withSecurityHeaders(res, cors.headers);
    }

    const mediaGetMatch = pathname.match(
      /^\/v1\/threads\/([A-Za-z0-9_-]{4,64})\/media\/(m_[A-Za-z0-9_-]{12,64})$/
    );
    if (mediaGetMatch && method === 'GET') {
      const [, threadId, mediaId] = mediaGetMatch;
      const allowed = await assertThreadMembership(env, threadId, deviceId);
      if (!allowed) {
        return jsonResponse({ error: 'Forbidden: caller is not authorized for this thread.' }, 403, cors.headers);
      }
      const res = await getThreadStub(env, threadId).fetch(
        `https://do.internal/internal/room/media/${encodeURIComponent(mediaId)}`,
        {
          method: 'GET',
          headers: {
            'X-Vesper-Device-Id': deviceId,
            'X-Vesper-Thread-Id': threadId,
          },
        }
      );
      return withSecurityHeaders(res, cors.headers);
    }

    return jsonResponse({ error: 'Route not found.' }, 404, cors.headers);
  },
};

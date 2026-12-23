/**
 * Strict CORS & origin separation helper.
 *
 * IMPORTANT: CORS is defense-in-depth ONLY, NEVER authentication.
 * Every protected route MUST independently verify signed device bearer tokens and thread ACLs.
 */

export function normalizeOrigin(raw) {
  if (!raw || typeof raw !== 'string') return '';
  try {
    const u = new URL(raw.trim());
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return '';
    return u.origin;
  } catch {
    return '';
  }
}

export function classifyRouteAccess(pathname, method) {
  // App-only management endpoints (guests MUST NOT call these)
  if (pathname === '/v1/invites' && method === 'POST') return 'app-only';
  if (pathname === '/v1/invites/revoke' && method === 'POST') return 'app-only';
  if (pathname === '/v1/threads' && method === 'GET') return 'app-only';
  if (pathname.startsWith('/v1/push/')) return 'app-only';

  // Routes accessible by both APP_ORIGIN and GUEST_ORIGIN
  return 'app-or-guest';
}

export function evaluateOriginPolicy(request, env, routeAccess) {
  const appOrigin = normalizeOrigin(env.APP_ORIGIN);
  const guestOrigin = normalizeOrigin(env.GUEST_ORIGIN);

  if (appOrigin && guestOrigin && appOrigin === guestOrigin) {
    return {
      allowed: false,
      status: 500,
      error: 'Misconfigured relay: APP_ORIGIN and GUEST_ORIGIN must be strictly separated.',
      headers: {},
    };
  }

  const originHeader = request.headers.get('Origin');
  if (!originHeader) {
    // Non-browser or same-origin callers without Origin header: no CORS reflection needed.
    return { allowed: true, originKind: 'none', headers: {} };
  }

  const reqOrigin = normalizeOrigin(originHeader);
  if (!reqOrigin) {
    return {
      allowed: false,
      status: 403,
      error: 'Invalid Origin header.',
      headers: {},
    };
  }

  const isApp = Boolean(appOrigin) && reqOrigin === appOrigin;
  const isGuest = Boolean(guestOrigin) && reqOrigin === guestOrigin;

  if (routeAccess === 'app-only') {
    if (!isApp) {
      return {
        allowed: false,
        status: 403,
        error: 'Origin forbidden on app-only endpoint.',
        headers: { Vary: 'Origin' },
      };
    }
  } else {
    if (!isApp && !isGuest) {
      return {
        allowed: false,
        status: 403,
        error: 'Origin not allowed.',
        headers: { Vary: 'Origin' },
      };
    }
  }

  return {
    allowed: true,
    originKind: isApp ? 'app' : 'guest',
    headers: {
      'Access-Control-Allow-Origin': reqOrigin,
      'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Authorization, Content-Type',
      'Access-Control-Max-Age': '600',
      Vary: 'Origin',
    },
  };
}

export function withSecurityHeaders(response, corsHeaders = {}) {
  const headers = new Headers(response.headers);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Cache-Control', 'no-store');
  headers.set('Referrer-Policy', 'no-referrer');
  for (const [k, v] of Object.entries(corsHeaders)) {
    headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export function jsonResponse(body, status = 200, corsHeaders = {}, extraHeaders = {}) {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer',
    ...corsHeaders,
    ...extraHeaders,
  });
  return new Response(JSON.stringify(body), { status, headers });
}

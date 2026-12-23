/**
 * Vesper Relay Authentication — WebCrypto ECDSA P-256 device proof verification,
 * single-use 2-minute challenges, signed HMAC-SHA256 bearer session tokens bound to deviceId,
 * and single-use WebSocket tickets.
 */

export const DEVICE_FINGERPRINT_DOMAIN_TAG = 'VESPER_DEVICE_V1';
export const DEVICE_PROOF_DOMAIN_TAG = 'VESPER_DEVICE_PROOF_V1';
export const CHALLENGE_TTL_MS = 2 * 60 * 1000; // 2 minutes
export const SESSION_TOKEN_TTL_MS = 30 * 60 * 1000; // 30 minutes
export const WS_TICKET_TTL_MS = 30 * 1000; // 30 seconds

const TOKEN_PREFIX = 'vtok1.';

export function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(input) {
  if (typeof input !== 'string' || !input || !/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new Error('Invalid base64url encoding.');
  }
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + '='.repeat(padLen));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function randomBase64Url(byteLength = 32) {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  return bytesToBase64Url(buf);
}

function toArrayBuffer(view) {
  return view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength);
}

function bytesToHexUpper(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

function constantTimeEqual(a, b) {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Derive canonical device fingerprint & deterministic deviceId from raw SPKI ECDSA P-256 bytes.
 * Matches client `src/lib/identity/device-identity.ts` byte-for-byte.
 */
export async function deriveDeviceIdentityFromSpki(publicKeySpki) {
  if (!(publicKeySpki instanceof Uint8Array) || publicKeySpki.byteLength < 64 || publicKeySpki.byteLength > 256) {
    throw new Error('Invalid ECDSA P-256 SPKI public key.');
  }
  const tagBytes = new TextEncoder().encode(`${DEVICE_FINGERPRINT_DOMAIN_TAG}:`);
  const payload = new Uint8Array(tagBytes.byteLength + publicKeySpki.byteLength);
  payload.set(tagBytes, 0);
  payload.set(publicKeySpki, tagBytes.byteLength);

  const digest = await crypto.subtle.digest('SHA-256', toArrayBuffer(payload));
  const fingerprintHex = bytesToHexUpper(new Uint8Array(digest));
  const deviceId = `dev-${fingerprintHex.slice(0, 12).toLowerCase()}`;
  return { deviceId, fingerprintHex };
}

/**
 * Verify `VESPER_DEVICE_PROOF_V1:{fingerprintHex}:{challenge}` ECDSA P-256 SHA-256 signature.
 */
export async function verifyDeviceProofSignature({
  publicKeySpki,
  challenge,
  signature,
}) {
  const { deviceId, fingerprintHex } = await deriveDeviceIdentityFromSpki(publicKeySpki);
  const normalizedChallenge = typeof challenge === 'string' ? challenge.trim() : '';
  if (!normalizedChallenge) {
    throw new Error('Challenge cannot be empty.');
  }

  const pubKey = await crypto.subtle.importKey(
    'spki',
    toArrayBuffer(publicKeySpki),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );

  const proofPayload = new TextEncoder().encode(
    `${DEVICE_PROOF_DOMAIN_TAG}:${fingerprintHex}:${normalizedChallenge}`
  );

  const valid = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    pubKey,
    toArrayBuffer(signature),
    toArrayBuffer(proofPayload)
  );

  return { valid, deviceId, fingerprintHex };
}

async function importSessionHmacKey(secret) {
  if (typeof secret !== 'string' || secret.length < 24) {
    throw new Error('SESSION_TOKEN_SECRET must be configured with at least 24 characters.');
  }
  return crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

/**
 * Issue a signed bearer session token strictly bound to `deviceId`, `fingerprintHex`, and `scope`.
 */
export async function issueBearerSessionToken({
  secret,
  deviceId,
  fingerprintHex,
  scope = 'app',
  ttlMs = SESSION_TOKEN_TTL_MS,
  now = Date.now(),
}) {
  const payload = {
    v: 1,
    deviceId,
    fingerprintHex,
    scope: scope === 'guest' ? 'guest' : 'app',
    iat: now,
    exp: now + ttlMs,
    jti: randomBase64Url(12),
  };
  const payloadB64 = bytesToBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const hmacKey = await importSessionHmacKey(secret);
  const sigBuf = await crypto.subtle.sign(
    'HMAC',
    hmacKey,
    new TextEncoder().encode(`${TOKEN_PREFIX}${payloadB64}`)
  );
  const sigB64 = bytesToBase64Url(new Uint8Array(sigBuf));
  return {
    token: `${TOKEN_PREFIX}${payloadB64}.${sigB64}`,
    expiresAt: payload.exp,
    payload,
  };
}

/**
 * Verify a signed bearer token and enforce expiry + constant-time MAC check.
 */
export async function verifyBearerSessionToken(token, secret, now = Date.now()) {
  if (typeof token !== 'string' || !token.startsWith(TOKEN_PREFIX)) {
    throw new Error('Missing or malformed bearer token.');
  }
  const rest = token.slice(TOKEN_PREFIX.length);
  const dotIdx = rest.indexOf('.');
  if (dotIdx <= 0 || dotIdx === rest.length - 1 || rest.indexOf('.', dotIdx + 1) !== -1) {
    throw new Error('Malformed bearer token structure.');
  }

  const payloadB64 = rest.slice(0, dotIdx);
  const sigB64 = rest.slice(dotIdx + 1);

  const hmacKey = await importSessionHmacKey(secret);
  const expectedSigBuf = await crypto.subtle.sign(
    'HMAC',
    hmacKey,
    new TextEncoder().encode(`${TOKEN_PREFIX}${payloadB64}`)
  );
  const expectedSig = new Uint8Array(expectedSigBuf);
  const actualSig = base64UrlToBytes(sigB64);

  if (!constantTimeEqual(expectedSig, actualSig)) {
    throw new Error('Invalid bearer token signature.');
  }

  const parsed = JSON.parse(new TextDecoder().decode(base64UrlToBytes(payloadB64)));
  if (
    !parsed ||
    parsed.v !== 1 ||
    typeof parsed.deviceId !== 'string' ||
    typeof parsed.fingerprintHex !== 'string' ||
    typeof parsed.exp !== 'number'
  ) {
    throw new Error('Corrupted bearer token claims.');
  }
  if (now >= parsed.exp) {
    throw new Error('Bearer session token expired.');
  }

  return parsed;
}

export function extractBearerToken(request) {
  const auth = request.headers.get('Authorization') || '';
  if (!auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7).trim();
  return token.length > 0 ? token : null;
}

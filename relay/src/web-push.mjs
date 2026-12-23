/**
 * Pure WebCrypto RFC 8291 (aes128gcm) + RFC 8292 (VAPID ES256) Web Push sender.
 *
 * Security invariants:
 * 1. Strictly allowlisted push service hosts only (SSRF defense).
 * 2. Generic wake-only payload ONLY — NEVER contains message text, sender alias, threadId, or tokens.
 */

import { base64UrlToBytes, bytesToBase64Url } from './auth.mjs';

export const ALLOWED_PUSH_HOST_SUFFIXES = [
  'fcm.googleapis.com',
  'updates.push.services.mozilla.com',
  'web.push.apple.com',
  'notify.windows.com',
];

const FORBIDDEN_PUSH_FIELDS = [
  'text',
  'body',
  'plaintext',
  'message',
  'cipherEnvelope',
  'sender',
  'senderName',
  'alias',
  'threadId',
  'conversationId',
  'token',
  'cek',
  'key',
];

function toArrayBuffer(view) {
  return view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength);
}

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.byteLength;
  }
  return out;
}

/**
 * Validate push subscription endpoint against strict HTTPS + allowlisted push service hosts.
 * Blocks loopback, private IPs, HTTP, and arbitrary SSRF target domains.
 */
export function assertAllowedPushEndpoint(rawEndpoint) {
  let parsed;
  try {
    parsed = new URL(rawEndpoint);
  } catch {
    throw new Error('Invalid Web Push subscription endpoint URL.');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error('Web Push endpoint must use https://.');
  }
  if (parsed.username || parsed.password || parsed.port) {
    throw new Error('Web Push endpoint must not contain credentials or non-standard ports.');
  }

  const host = parsed.hostname.toLowerCase();
  const allowed = ALLOWED_PUSH_HOST_SUFFIXES.some(
    (suffix) => host === suffix || host.endsWith(`.${suffix}`)
  );
  if (!allowed) {
    throw new Error(`Push host "${host}" is not on the allowlisted Web Push provider list.`);
  }

  return parsed;
}

/**
 * Construct the strictly generic wake-only push notification payload.
 */
export function buildGenericWakePayload() {
  return JSON.stringify({ v: 1, type: 'vesper_wake' });
}

/**
 * Enforce that a push payload contains ONLY the generic wake-only shape with zero
 * message content, sender info, thread identifiers, or secret material.
 */
export function assertGenericWakePayload(payloadText) {
  if (typeof payloadText !== 'string' || payloadText.length > 64) {
    throw new Error('Push payload rejected: exceeds strict wake-only size bound.');
  }
  let parsed;
  try {
    parsed = JSON.parse(payloadText);
  } catch {
    throw new Error('Push payload rejected: must be valid JSON.');
  }
  const keys = Object.keys(parsed).sort();
  if (keys.length !== 2 || keys[0] !== 'type' || keys[1] !== 'v') {
    throw new Error('Push payload rejected: only { v: 1, type: "vesper_wake" } is allowed.');
  }
  if (parsed.v !== 1 || parsed.type !== 'vesper_wake') {
    throw new Error('Push payload rejected: non-generic wake payload forbidden.');
  }
  const lower = payloadText.toLowerCase();
  for (const field of FORBIDDEN_PUSH_FIELDS) {
    if (lower.includes(`"${field.toLowerCase()}"`)) {
      throw new Error(`Push payload rejected: forbidden metadata field "${field}" detected.`);
    }
  }
  return payloadText;
}

async function hkdfExtractAndExpand(salt, ikm, info, lengthBytes) {
  const hmacKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(salt),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const prk = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, toArrayBuffer(ikm)));

  const prkKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(prk),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const t1Input = concatBytes(info, new Uint8Array([0x01]));
  const okm = new Uint8Array(await crypto.subtle.sign('HMAC', prkKey, toArrayBuffer(t1Input)));
  return okm.slice(0, lengthBytes);
}

/**
 * RFC 8291 (`aes128gcm`) content encryption using pure WebCrypto ECDH P-256 + HKDF-SHA256 + AES-128-GCM.
 */
export async function encryptWebPushPayload({
  payloadText = buildGenericWakePayload(),
  p256dhBase64Url,
  authBase64Url,
}) {
  const validatedPayload = assertGenericWakePayload(payloadText);
  const userAgentPubBytes = base64UrlToBytes(p256dhBase64Url);
  const authSecret = base64UrlToBytes(authBase64Url);

  if (userAgentPubBytes.byteLength !== 65 || userAgentPubBytes[0] !== 0x04) {
    throw new Error('Subscription p256dh key must be a 65-byte uncompressed P-256 public key.');
  }
  if (authSecret.byteLength !== 16) {
    throw new Error('Subscription auth secret must be 16 bytes.');
  }

  const uaPublicKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(userAgentPubBytes),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  // Ephemeral ECDH P-256 keypair (non-extractable private key; public key exported raw for keyid header)
  const localKeyPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );
  const asPubBytes = new Uint8Array(await crypto.subtle.exportKey('raw', localKeyPair.publicKey));
  const sharedSecret = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'ECDH', public: uaPublicKey },
      localKeyPair.privateKey,
      256
    )
  );

  // RFC 8291 Section 3.3: IKM = HKDF(salt=auth_secret, ikm=ecdh_secret, info="WebPush: info\0" || ua_public || as_public, 32)
  const keyInfo = concatBytes(
    new TextEncoder().encode('WebPush: info\0'),
    userAgentPubBytes,
    asPubBytes
  );
  const ikm = await hkdfExtractAndExpand(authSecret, sharedSecret, keyInfo, 32);

  // RFC 8188 / 8291 content encryption key (16 bytes) and nonce (12 bytes)
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);

  const cekInfo = new TextEncoder().encode('Content-Encoding: aes128gcm\0');
  const nonceInfo = new TextEncoder().encode('Content-Encoding: nonce\0');
  const cekBytes = await hkdfExtractAndExpand(salt, ikm, cekInfo, 16);
  const nonceBytes = await hkdfExtractAndExpand(salt, ikm, nonceInfo, 12);

  const aesKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(cekBytes),
    { name: 'AES-GCM', length: 128 },
    false,
    ['encrypt']
  );

  // Single final record delimiter 0x02 per RFC 8188
  const plainWithDelimiter = concatBytes(
    new TextEncoder().encode(validatedPayload),
    new Uint8Array([0x02])
  );

  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(nonceBytes), tagLength: 128 },
      aesKey,
      toArrayBuffer(plainWithDelimiter)
    )
  );

  // RFC 8188 header: salt(16) || rs(4, big-endian 4096) || idlen(1, 65) || keyid(65)
  const header = new Uint8Array(16 + 4 + 1 + asPubBytes.byteLength);
  header.set(salt, 0);
  const dv = new DataView(header.buffer);
  dv.setUint32(16, 4096, false);
  header[20] = asPubBytes.byteLength;
  header.set(asPubBytes, 21);

  return concatBytes(header, ciphertext);
}

/**
 * Build RFC 8292 VAPID ES256 Authorization header (`vapid t=<jwt>, k=<pubKey>`).
 */
export async function buildVapidHeaders({
  endpoint,
  subject,
  vapidPublicKeyBase64Url,
  vapidPrivateKey,
  nowSec = Math.floor(Date.now() / 1000),
}) {
  const parsedUrl = assertAllowedPushEndpoint(endpoint);
  if (!subject || (!subject.startsWith('mailto:') && !subject.startsWith('https://'))) {
    throw new Error('VAPID_SUBJECT must start with mailto: or https://.');
  }

  let signingKey;
  if (vapidPrivateKey instanceof CryptoKey) {
    signingKey = vapidPrivateKey;
  } else if (typeof vapidPrivateKey === 'string') {
    const pkcs8 = base64UrlToBytes(vapidPrivateKey);
    signingKey = await crypto.subtle.importKey(
      'pkcs8',
      toArrayBuffer(pkcs8),
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign']
    );
  } else {
    throw new Error('VAPID_PRIVATE_KEY must be a base64url PKCS#8 string or CryptoKey.');
  }

  const headerB64 = bytesToBase64Url(
    new TextEncoder().encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' }))
  );
  const claimsB64 = bytesToBase64Url(
    new TextEncoder().encode(
      JSON.stringify({
        aud: parsedUrl.origin,
        exp: nowSec + 12 * 3600,
        sub: subject,
      })
    )
  );
  const signingInput = `${headerB64}.${claimsB64}`;
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    signingKey,
    new TextEncoder().encode(signingInput)
  );
  const jwt = `${signingInput}.${bytesToBase64Url(new Uint8Array(sigBuf))}`;

  return {
    Authorization: `vapid t=${jwt}, k=${vapidPublicKeyBase64Url}`,
    TTL: '60',
    'Content-Encoding': 'aes128gcm',
    'Content-Type': 'application/octet-stream',
    Urgency: 'normal',
  };
}

/**
 * Send a strictly generic wake-only encrypted Web Push notification to an allowlisted endpoint.
 */
export async function sendGenericWebPush({
  subscription,
  vapidPublicKey,
  vapidPrivateKey,
  vapidSubject,
  fetchImpl = fetch,
}) {
  const endpointUrl = assertAllowedPushEndpoint(subscription.endpoint);
  const body = await encryptWebPushPayload({
    payloadText: buildGenericWakePayload(),
    p256dhBase64Url: subscription.keys?.p256dh,
    authBase64Url: subscription.keys?.auth,
  });
  const headers = await buildVapidHeaders({
    endpoint: endpointUrl.toString(),
    subject: vapidSubject,
    vapidPublicKeyBase64Url: vapidPublicKey,
    vapidPrivateKey,
  });

  const response = await fetchImpl(endpointUrl.toString(), {
    method: 'POST',
    headers,
    body,
  });
  return { ok: response.ok, status: response.status };
}

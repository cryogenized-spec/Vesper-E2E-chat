import { base64UrlToBytes, bytesToBase64Url } from '../security/secret-codec';
import { STATIC_PROTOCOL_ID } from '../crypto/webcrypto-adapter';

export type PublicGuestInvitePayload = {
  protocolId: string;
  threadId: string;
  sessionKey: Uint8Array;
  senderName: string;
  senderFingerprint: string;
};

function assertSafeOriginUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid secret invite link URL.');
  }

  const isLocalDev =
    parsed.protocol === 'http:' &&
    (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');

  if (parsed.protocol !== 'https:' && !isLocalDev) {
    throw new Error(
      'Secret invite links require https:// (http:// is permitted only for localhost development).'
    );
  }

  return parsed;
}

function assertNoSecretInQueryOrPath(url: URL): void {
  const forbiddenParams = ['k', 'pair', 'key', 'secret', 'sk'];
  for (const name of forbiddenParams) {
    if (url.searchParams.has(name)) {
      throw new Error(
        `Unsafe invite URL rejected: parameter "${name}" must reside strictly in the #fragment hash.`
      );
    }
  }
  if (/(?:^|\/)(?:k|pair)=/i.test(url.pathname)) {
    throw new Error('Unsafe invite URL rejected: invite secret must never appear in the URL path.');
  }
}

/**
 * Create a fragment-only secret chat invite link (`#k=...&t=...&n=...&fp=...&p=...`).
 * The 32-byte symmetric invite key (`k=`) never enters query strings or paths.
 */
export function buildPublicGuestInviteLink(params: {
  originUrl: string;
  threadId: string;
  sessionKey: Uint8Array;
  senderName: string;
  senderFingerprint: string;
  protocolId?: string;
}): string {
  const base = assertSafeOriginUrl(params.originUrl);
  if (!(params.sessionKey instanceof Uint8Array) || params.sessionKey.byteLength !== 32) {
    throw new Error('Invite session key must be exactly 32 raw bytes.');
  }
  const threadId = params.threadId.trim();
  const senderName = params.senderName.trim().slice(0, 64);
  const cleanFp = params.senderFingerprint.replace(/[^A-Fa-f0-9]/g, '').toUpperCase();
  if (!threadId || !senderName || cleanFp.length < 16) {
    throw new Error('Valid threadId, senderName, and senderFingerprint are required for an invite link.');
  }

  const cleanBase = new URL(`${base.origin}${base.pathname}`);
  const fragment = new URLSearchParams();
  fragment.set('k', bytesToBase64Url(params.sessionKey));
  fragment.set('t', threadId);
  fragment.set('n', senderName);
  fragment.set('fp', cleanFp);
  fragment.set('p', params.protocolId ?? STATIC_PROTOCOL_ID);
  cleanBase.hash = fragment.toString();

  return cleanBase.toString();
}

/**
 * Parse and strictly validate a fragment-only secret chat invite link (`#k=...`).
 */
export function parsePublicGuestInviteLink(rawUrl: string): PublicGuestInvitePayload {
  const url = assertSafeOriginUrl(rawUrl.trim());
  assertNoSecretInQueryOrPath(url);

  const rawHash = url.hash.startsWith('#') ? url.hash.slice(1) : url.hash;
  if (!rawHash) {
    throw new Error('Invite URL is missing its #fragment hash.');
  }

  const fragment = new URLSearchParams(rawHash);
  const keyB64 = fragment.get('k');
  const threadId = (fragment.get('t') ?? '').trim();
  const senderName = (fragment.get('n') ?? '').trim();
  const senderFingerprint = (fragment.get('fp') ?? '').replace(/[^A-Fa-f0-9]/g, '').toUpperCase();
  const protocolId = (fragment.get('p') ?? STATIC_PROTOCOL_ID).trim();

  if (!keyB64) {
    throw new Error('Invite URL #fragment must include k= session key.');
  }
  const sessionKey = base64UrlToBytes(keyB64);
  if (sessionKey.byteLength !== 32) {
    throw new Error('Invite session key k= must decode to exactly 32 bytes.');
  }
  if (!threadId || !senderName || senderFingerprint.length < 16) {
    throw new Error('Invite URL #fragment is missing required thread, sender, or fingerprint fields.');
  }

  return {
    protocolId,
    threadId,
    sessionKey,
    senderName,
    senderFingerprint,
  };
}

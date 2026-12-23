import { base64UrlToBytes, bytesToBase64Url } from '../security/secret-codec';

export type PairingLinkPayload = {
  version: 1;
  token: string;
  deviceFingerprint: string;
  deviceLabel: string;
  issuedAt: number;
};

function assertSafeOriginUrl(baseUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new Error('Invalid pairing link URL.');
  }

  const isLocalDev =
    parsed.protocol === 'http:' &&
    (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');

  if (parsed.protocol !== 'https:' && !isLocalDev) {
    throw new Error(
      'Pairing links require https:// (http:// is permitted only for localhost development).'
    );
  }

  return parsed;
}

function assertNoLeakedSecretsInQueryOrPath(url: URL): void {
  const forbiddenParams = ['pair', 'k', 'key', 'secret', 'token'];
  for (const name of forbiddenParams) {
    if (url.searchParams.has(name)) {
      throw new Error(
        `Unsafe pairing URL rejected: secret parameter "${name}" must live only in the #fragment, never the query string.`
      );
    }
  }
  if (/(?:^|\/)(?:pair|k)=/i.test(url.pathname)) {
    throw new Error(
      'Unsafe pairing URL rejected: pairing tokens must never appear in the URL path.'
    );
  }
}

/**
 * Create a fragment-only companion device pairing URL (`#pair=...`).
 * Secrets stay exclusively inside the `#fragment` hash so they are never sent in HTTP requests.
 */
export function buildPairingLink(params: {
  originUrl: string;
  deviceFingerprint: string;
  deviceLabel: string;
  tokenBytes?: Uint8Array;
}): { url: string; payload: PairingLinkPayload } {
  const base = assertSafeOriginUrl(params.originUrl);
  const label = params.deviceLabel.trim().slice(0, 64);
  if (!label) {
    throw new Error('Device label is required to build a pairing link.');
  }

  const cleanFp = params.deviceFingerprint.replace(/[^A-Fa-f0-9]/g, '').toUpperCase();
  if (cleanFp.length < 16) {
    throw new Error('Valid device fingerprint is required for pairing link.');
  }

  const tokenBytes =
    params.tokenBytes ?? globalThis.crypto.getRandomValues(new Uint8Array(24));
  if (tokenBytes.byteLength < 16) {
    throw new Error('Pairing token must contain at least 16 random bytes.');
  }

  const payload: PairingLinkPayload = {
    version: 1,
    token: bytesToBase64Url(tokenBytes),
    deviceFingerprint: cleanFp,
    deviceLabel: label,
    issuedAt: Date.now(),
  };

  const encoded = bytesToBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const cleanBase = new URL(`${base.origin}${base.pathname}`);
  const hashParams = new URLSearchParams();
  hashParams.set('pair', encoded);
  cleanBase.hash = hashParams.toString();

  return { url: cleanBase.toString(), payload };
}

/**
 * Parse and strictly validate a fragment-only pairing link (`#pair=...`).
 * Rejects non-HTTPS URLs (except localhost) and rejects any secrets leaked in query or path.
 */
export function parsePairingLink(rawUrl: string): PairingLinkPayload {
  const url = assertSafeOriginUrl(rawUrl.trim());
  assertNoLeakedSecretsInQueryOrPath(url);

  const rawHash = url.hash.startsWith('#') ? url.hash.slice(1) : url.hash;
  if (!rawHash) {
    throw new Error('Pairing URL is missing its #fragment payload.');
  }

  const hashParams = new URLSearchParams(rawHash);
  const encoded = hashParams.get('pair');
  if (!encoded) {
    throw new Error('Pairing URL #fragment must include a pair= token.');
  }

  let parsed: PairingLinkPayload;
  try {
    const jsonStr = new TextDecoder('utf-8', { fatal: true }).decode(base64UrlToBytes(encoded));
    parsed = JSON.parse(jsonStr) as PairingLinkPayload;
  } catch {
    throw new Error('Malformed pairing payload inside #pair= fragment.');
  }

  if (
    !parsed ||
    parsed.version !== 1 ||
    typeof parsed.token !== 'string' ||
    base64UrlToBytes(parsed.token).byteLength < 16 ||
    typeof parsed.deviceFingerprint !== 'string' ||
    !/^[A-F0-9]{16,64}$/.test(parsed.deviceFingerprint) ||
    typeof parsed.deviceLabel !== 'string' ||
    parsed.deviceLabel.trim().length === 0
  ) {
    throw new Error('Invalid pairing payload fields.');
  }

  return parsed;
}

import test from 'node:test';
import assert from 'node:assert/strict';
import { buildPairingLink, parsePairingLink } from '../src/lib/identity/pairing-link';
import {
  buildPublicGuestInviteLink,
  parsePublicGuestInviteLink,
} from '../src/lib/network/public-guest-link';

const VALID_FP = '8F92A1B43C8E99014D2F7A18C3B9E0518F92A1B43C8E99014D2F7A18C3B9E051';

test('Pairing links keep #pair= strictly in the fragment and enforce HTTPS/localhost', () => {
  const { url, payload } = buildPairingLink({
    originUrl: 'https://vesper.example/app',
    deviceFingerprint: VALID_FP,
    deviceLabel: 'MacBook Pro — Safari',
  });

  const parsedUrl = new URL(url);
  assert.equal(parsedUrl.search, '', 'Query string must remain empty');
  assert.ok(parsedUrl.hash.startsWith('#pair='), 'Token must reside in #pair= fragment');

  const decoded = parsePairingLink(url);
  assert.equal(decoded.version, 1);
  assert.equal(decoded.deviceFingerprint, VALID_FP);
  assert.equal(decoded.deviceLabel, 'MacBook Pro — Safari');
  assert.equal(decoded.token, payload.token);

  // Localhost http:// is allowed for dev
  const localBuilt = buildPairingLink({
    originUrl: 'http://localhost:3000/',
    deviceFingerprint: VALID_FP,
    deviceLabel: 'Local Dev Browser',
  });
  assert.equal(parsePairingLink(localBuilt.url).deviceLabel, 'Local Dev Browser');

  // Non-localhost http:// is rejected
  assert.throws(
    () =>
      buildPairingLink({
        originUrl: 'http://insecure.example.com/',
        deviceFingerprint: VALID_FP,
        deviceLabel: 'Bad Origin',
      }),
    /require https:\/\//i
  );

  // Reject secrets leaked in query string
  assert.throws(
    () => parsePairingLink(`https://vesper.example/?pair=leaked${parsedUrl.hash}`),
    /must live only in the #fragment/i
  );

  // Reject secrets leaked in URL path
  assert.throws(
    () => parsePairingLink(`https://vesper.example/pair=leaked${parsedUrl.hash}`),
    /must never appear in the URL path/i
  );
});

test('Public guest invite links keep #k= strictly in the fragment and validate 32-byte keys', () => {
  const sessionKey = new Uint8Array(32);
  globalThis.crypto.getRandomValues(sessionKey);

  const link = buildPublicGuestInviteLink({
    originUrl: 'https://vesper.example/chat',
    threadId: 'conv-secret-42',
    sessionKey,
    senderName: 'Elena Vance',
    senderFingerprint: VALID_FP,
  });

  const parsedUrl = new URL(link);
  assert.equal(parsedUrl.search, '');
  assert.ok(parsedUrl.hash.startsWith('#k='));

  const decoded = parsePublicGuestInviteLink(link);
  assert.equal(decoded.threadId, 'conv-secret-42');
  assert.equal(decoded.senderName, 'Elena Vance');
  assert.equal(decoded.senderFingerprint, VALID_FP);
  assert.deepEqual(decoded.sessionKey, sessionKey);

  // Reject non-localhost http://
  assert.throws(
    () => parsePublicGuestInviteLink(link.replace('https://', 'http://')),
    /require https:\/\//i
  );

  // Reject query-string k= leakage
  assert.throws(
    () => parsePublicGuestInviteLink(`https://vesper.example/?k=leaked${parsedUrl.hash}`),
    /must reside strictly in the #fragment/i
  );

  // Reject path k= leakage
  assert.throws(
    () => parsePublicGuestInviteLink(`https://vesper.example/k=leaked${parsedUrl.hash}`),
    /must never appear in the URL path/i
  );

  // Reject wrong session key length
  assert.throws(
    () =>
      buildPublicGuestInviteLink({
        originUrl: 'https://vesper.example/',
        threadId: 't1',
        sessionKey: new Uint8Array(16),
        senderName: 'Elena',
        senderFingerprint: VALID_FP,
      }),
    /exactly 32 raw bytes/i
  );
});

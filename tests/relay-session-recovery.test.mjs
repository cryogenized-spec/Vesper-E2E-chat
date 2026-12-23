import test from 'node:test';
import assert from 'node:assert/strict';

import {
  RelayHttpError,
  SessionDeviceBindingError,
  SessionRecoveryManager,
} from '../src/lib/network/session-recovery.ts';

test('SessionRecoveryManager single-flights concurrent 401 renewals into one handshake', async () => {
  let authCalls = 0;
  let tokenVersion = 1;

  const manager = new SessionRecoveryManager({
    expectedDeviceId: 'dev-aabbccddeeff',
    initialSession: {
      token: 'vtok1.stale',
      deviceId: 'dev-aabbccddeeff',
      expiresAt: Date.now() + 60_000,
    },
    authenticateFn: async () => {
      authCalls += 1;
      await new Promise((r) => setTimeout(r, 25));
      tokenVersion += 1;
      return {
        token: `vtok1.fresh-${tokenVersion}`,
        deviceId: 'dev-aabbccddeeff',
        expiresAt: Date.now() + 300_000,
      };
    },
  });

  // Launch 5 concurrent operations that all fail with 401 on the stale token
  const results = await Promise.all(
    Array.from({ length: 5 }, (_, idx) =>
      manager.executeWithRecovery(async (session) => {
        if (session.token === 'vtok1.stale') {
          throw new RelayHttpError(401, 'Expired bearer session');
        }
        return { idx, token: session.token };
      })
    )
  );

  assert.equal(authCalls, 1, 'Expected single-flight renewal to run exactly once');
  for (const res of results) {
    assert.equal(res.token, 'vtok1.fresh-2');
  }
});

test('SessionRecoveryManager rejects renewed token bound to a different deviceId', async () => {
  const manager = new SessionRecoveryManager({
    expectedDeviceId: 'dev-112233445566',
    authenticateFn: async () => ({
      token: 'vtok1.wrong-device',
      deviceId: 'dev-999999999999',
      expiresAt: Date.now() + 300_000,
    }),
  });

  await assert.rejects(
    () => manager.executeWithRecovery(async () => 'should-not-run'),
    SessionDeviceBindingError
  );
  assert.equal(manager.currentSession, null);
});

test('SessionRecoveryManager does not swallow non-401 HTTP errors', async () => {
  let authCalls = 0;
  const manager = new SessionRecoveryManager({
    expectedDeviceId: 'dev-aabbccddeeff',
    initialSession: {
      token: 'vtok1.valid',
      deviceId: 'dev-aabbccddeeff',
      expiresAt: Date.now() + 300_000,
    },
    authenticateFn: async () => {
      authCalls += 1;
      return {
        token: 'vtok1.should-not-happen',
        deviceId: 'dev-aabbccddeeff',
        expiresAt: Date.now() + 300_000,
      };
    },
  });

  await assert.rejects(
    () =>
      manager.executeWithRecovery(async () => {
        throw new RelayHttpError(403, 'Forbidden thread');
      }),
    (err) => err instanceof RelayHttpError && err.status === 403
  );
  assert.equal(authCalls, 0);
});

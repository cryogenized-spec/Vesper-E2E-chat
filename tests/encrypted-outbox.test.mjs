import test from 'node:test';
import assert from 'node:assert/strict';

import {
  BLOCKING_HTTP_STATUSES,
  EncryptedContactOutbox,
  MAX_OUTBOX_ITEMS,
  MemoryOutboxStore,
  OutboxCapExceededError,
} from '../src/lib/network/contact-outbox.ts';
import { RelayHttpError } from '../src/lib/network/session-recovery.ts';

function validEnvelope(char = 'Q') {
  return `venc1.${char.repeat(64)}`;
}

test('EncryptedContactOutbox persists ciphertext to disk BEFORE calling relay sendFn', async () => {
  const store = new MemoryOutboxStore();
  const outbox = new EncryptedContactOutbox({ store });
  let persistedBeforeSend = false;

  const outcome = await outbox.enqueueAndDeliver(
    {
      clientMessageId: 'cmsg-disk-first-01',
      conversationId: 'thread-1',
      cipherEnvelope: validEnvelope('A'),
    },
    async (row) => {
      const onDisk = await store.get(row.id);
      persistedBeforeSend = Boolean(onDisk && onDisk.cipherEnvelope === row.cipherEnvelope);
      return { seq: 7 };
    }
  );

  assert.equal(persistedBeforeSend, true);
  assert.equal(outcome.delivered, true);
  assert.equal(outcome.seq, 7);
  assert.equal(await outbox.countPending(), 0);
});

test('EncryptedContactOutbox refuses plaintext payloads and enforces 32-item queue cap', async () => {
  const store = new MemoryOutboxStore();
  const outbox = new EncryptedContactOutbox({ store });

  await assert.rejects(
    () =>
      outbox.enqueue({
        clientMessageId: 'cmsg-plain',
        conversationId: 'thread-1',
        cipherEnvelope: 'not-encrypted-plaintext',
      }),
    /non-encrypted payload/i
  );

  for (let i = 0; i < MAX_OUTBOX_ITEMS; i++) {
    await outbox.enqueue({
      clientMessageId: `cmsg-cap-${String(i).padStart(2, '0')}`,
      conversationId: 'thread-1',
      cipherEnvelope: validEnvelope('B'),
    });
  }
  assert.equal(await outbox.countPending(), 32);

  await assert.rejects(
    () =>
      outbox.enqueue({
        clientMessageId: 'cmsg-cap-33',
        conversationId: 'thread-1',
        cipherEnvelope: validEnvelope('B'),
      }),
    OutboxCapExceededError
  );
});

test('EncryptedContactOutbox replays exact persisted ciphertext & clientMessageId without re-encrypting', async () => {
  const store = new MemoryOutboxStore();
  const outbox = new EncryptedContactOutbox({ store });
  const originalCipher = validEnvelope('R');

  const seenCalls = [];
  let attempt = 0;

  const first = await outbox.enqueueAndDeliver(
    {
      clientMessageId: 'cmsg-idem-01',
      conversationId: 'thread-9',
      cipherEnvelope: originalCipher,
    },
    async (row) => {
      attempt += 1;
      seenCalls.push({ id: row.clientMessageId, cipher: row.cipherEnvelope });
      if (attempt === 1) {
        throw new RelayHttpError(503, 'Temporary relay outage');
      }
      return { seq: 11 };
    }
  );

  assert.equal(first.delivered, false);
  assert.equal(first.row.status, 'queued');
  assert.equal(await outbox.countPending(), 1);

  const summary = await outbox.flushQueued(async (row) => {
    attempt += 1;
    seenCalls.push({ id: row.clientMessageId, cipher: row.cipherEnvelope });
    return { seq: 11 };
  });

  assert.equal(summary.sent.length, 1);
  assert.equal(seenCalls.length, 2);
  assert.equal(seenCalls[0].id, 'cmsg-idem-01');
  assert.equal(seenCalls[1].id, 'cmsg-idem-01');
  assert.equal(seenCalls[0].cipher, originalCipher);
  assert.equal(seenCalls[1].cipher, originalCipher);
  assert.equal(await outbox.countPending(), 0);
});

test('EncryptedContactOutbox marks HTTP 400/403/404/409/410/422 as blocked for manual retry or discard', async () => {
  for (const status of BLOCKING_HTTP_STATUSES) {
    const store = new MemoryOutboxStore();
    const outbox = new EncryptedContactOutbox({ store });

    const res = await outbox.enqueueAndDeliver(
      {
        clientMessageId: `cmsg-block-${status}`,
        conversationId: 'thread-err',
        cipherEnvelope: validEnvelope('E'),
      },
      async () => {
        throw new RelayHttpError(status, `Blocked with HTTP ${status}`);
      }
    );

    assert.equal(res.delivered, false);
    assert.equal(res.row.status, 'blocked');
    assert.equal(res.row.lastHttpStatus, status);

    // flushQueued must NOT auto-retry blocked items
    let flushCalled = false;
    await outbox.flushQueued(async () => {
      flushCalled = true;
      return { seq: 1 };
    });
    assert.equal(flushCalled, false);

    // Explicit manual retry succeeds and clears outbox
    const retried = await outbox.retryManual(res.row.id, async (row) => {
      assert.equal(row.cipherEnvelope, validEnvelope('E'));
      return { seq: 42 };
    });
    assert.equal(retried.delivered, true);
    assert.equal(await outbox.countPending(), 0);
  }

  // Discard removes blocked item permanently
  const store = new MemoryOutboxStore();
  const outbox = new EncryptedContactOutbox({ store });
  const blocked = await outbox.enqueueAndDeliver(
    {
      clientMessageId: 'cmsg-discard-409',
      conversationId: 'thread-err',
      cipherEnvelope: validEnvelope('F'),
    },
    async () => {
      throw new RelayHttpError(409, 'Ciphertext collision');
    }
  );
  assert.equal(blocked.row.status, 'blocked');
  await outbox.discard(blocked.row.id);
  assert.equal(await outbox.countPending(), 0);
});

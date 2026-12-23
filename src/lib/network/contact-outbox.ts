import { vesperDb, type StoredOutboxRow } from '../db/client';
import { RelayHttpError } from './session-recovery';

export const MAX_OUTBOX_ITEMS = 32;

/**
 * Permanent / policy HTTP status codes that must NOT be auto-retried blindly.
 * They transition the outbox item to `'blocked'` for explicit user retry or discard.
 */
export const BLOCKING_HTTP_STATUSES = new Set([400, 403, 404, 409, 410, 422]);

export const CIPHER_ENVELOPE_REGEX = /^venc1\.[A-Za-z0-9_-]{38,8192}$/;

export interface OutboxStoreAdapter {
  put(row: StoredOutboxRow): Promise<void>;
  get(id: string): Promise<StoredOutboxRow | undefined>;
  listAll(): Promise<StoredOutboxRow[]>;
  listByConversation(conversationId: string): Promise<StoredOutboxRow[]>;
  delete(id: string): Promise<void>;
}

export class DexieOutboxStore implements OutboxStoreAdapter {
  async put(row: StoredOutboxRow): Promise<void> {
    await vesperDb.contactOutbox.put(row);
  }

  async get(id: string): Promise<StoredOutboxRow | undefined> {
    return vesperDb.contactOutbox.get(id);
  }

  async listAll(): Promise<StoredOutboxRow[]> {
    return vesperDb.contactOutbox.orderBy('createdAt').toArray();
  }

  async listByConversation(conversationId: string): Promise<StoredOutboxRow[]> {
    const rows = await vesperDb.contactOutbox
      .where('conversationId')
      .equals(conversationId)
      .toArray();
    return rows.sort((a, b) => a.createdAt - b.createdAt);
  }

  async delete(id: string): Promise<void> {
    await vesperDb.contactOutbox.delete(id);
  }
}

export class MemoryOutboxStore implements OutboxStoreAdapter {
  private readonly items = new Map<string, StoredOutboxRow>();

  async put(row: StoredOutboxRow): Promise<void> {
    this.items.set(row.id, { ...row });
  }

  async get(id: string): Promise<StoredOutboxRow | undefined> {
    const row = this.items.get(id);
    return row ? { ...row } : undefined;
  }

  async listAll(): Promise<StoredOutboxRow[]> {
    return Array.from(this.items.values())
      .map((row) => ({ ...row }))
      .sort((a, b) => a.createdAt - b.createdAt);
  }

  async listByConversation(conversationId: string): Promise<StoredOutboxRow[]> {
    return (await this.listAll()).filter((row) => row.conversationId === conversationId);
  }

  async delete(id: string): Promise<void> {
    this.items.delete(id);
  }
}

export type OutboxDeliveryResult = {
  seq?: number;
  duplicate?: boolean;
};

export type OutboxSendFn = (row: StoredOutboxRow) => Promise<OutboxDeliveryResult>;

export type OutboxFlushSummary = {
  sent: StoredOutboxRow[];
  blocked: StoredOutboxRow[];
  deferred: StoredOutboxRow[];
};

export class OutboxCapExceededError extends Error {
  constructor(limit: number = MAX_OUTBOX_ITEMS) {
    super(
      `Encrypted outbox limit reached (${limit} queued messages). Wait for delivery or discard blocked items.`
    );
    this.name = 'OutboxCapExceededError';
  }
}

export function extractHttpStatus(err: unknown): number | undefined {
  if (err instanceof RelayHttpError) {
    return err.status;
  }
  if (typeof err === 'object' && err !== null && 'status' in err) {
    const status = (err as { status?: unknown }).status;
    if (typeof status === 'number' && Number.isInteger(status)) {
      return status;
    }
  }
  return undefined;
}

/**
 * Disk-first encrypted outbox:
 * 1. Persists the immutable `venc1.` ciphertext + `clientMessageId` to disk BEFORE any network call.
 * 2. Caps total pending items at 32 (`MAX_OUTBOX_ITEMS`).
 * 3. Replays the exact persisted `cipherEnvelope` + `clientMessageId` on every retry (never re-encrypts).
 * 4. Marks blocking 4xx statuses (`400/403/404/409/410/422`) as `'blocked'` for manual retry/discard.
 */
export class EncryptedContactOutbox {
  private readonly store: OutboxStoreAdapter;
  private readonly maxItems: number;
  private flushing = false;

  constructor(options?: { store?: OutboxStoreAdapter; maxItems?: number }) {
    this.store = options?.store ?? new DexieOutboxStore();
    this.maxItems = options?.maxItems ?? MAX_OUTBOX_ITEMS;
  }

  async listPending(): Promise<StoredOutboxRow[]> {
    const all = await this.store.listAll();
    return all.filter((row) => row.status !== 'sent');
  }

  async countPending(): Promise<number> {
    return (await this.listPending()).length;
  }

  async listByConversation(conversationId: string): Promise<StoredOutboxRow[]> {
    return this.store.listByConversation(conversationId);
  }

  /**
   * Persist encrypted envelope to disk BEFORE calling the relay.
   */
  async enqueue(params: {
    id?: string;
    clientMessageId: string;
    conversationId: string;
    cipherEnvelope: string;
    createdAt?: number;
  }): Promise<StoredOutboxRow> {
    if (!params.clientMessageId.trim() || !params.conversationId.trim()) {
      throw new Error('Outbox entry requires clientMessageId and conversationId.');
    }
    if (!CIPHER_ENVELOPE_REGEX.test(params.cipherEnvelope)) {
      throw new Error('Outbox refuses non-encrypted payload (expected venc1. ciphertext envelope).');
    }

    const rowId = params.id ?? params.clientMessageId;
    const existing = await this.store.get(rowId);
    if (existing) {
      return existing;
    }

    const pending = await this.listPending();
    if (pending.length >= this.maxItems) {
      throw new OutboxCapExceededError(this.maxItems);
    }

    const row: StoredOutboxRow = {
      id: rowId,
      clientMessageId: params.clientMessageId,
      conversationId: params.conversationId,
      createdAt: params.createdAt ?? Date.now(),
      status: 'queued',
      cipherEnvelope: params.cipherEnvelope,
      attempts: 0,
    };

    await this.store.put(row);
    return row;
  }

  /**
   * Attempt delivery of a single persisted outbox row using its immutable stored ciphertext.
   */
  async deliverOne(
    rowId: string,
    sendFn: OutboxSendFn
  ): Promise<{ row: StoredOutboxRow; delivered: boolean; seq?: number }> {
    const stored = await this.store.get(rowId);
    if (!stored) {
      throw new Error(`Outbox row not found: ${rowId}`);
    }
    if (stored.status === 'sent') {
      return { row: stored, delivered: true };
    }

    const sendingRow: StoredOutboxRow = {
      ...stored,
      status: 'sending',
      attempts: stored.attempts + 1,
      lastAttemptAt: Date.now(),
    };
    await this.store.put(sendingRow);

    try {
      const result = await sendFn({
        ...sendingRow,
        // Enforce verbatim ciphertext and idempotency key (never re-encrypted)
        cipherEnvelope: stored.cipherEnvelope,
        clientMessageId: stored.clientMessageId,
      });
      const { lastError: _le, lastHttpStatus: _lhs, ...cleanSending } = sendingRow;
      void _le;
      void _lhs;
      const sentRow: StoredOutboxRow = {
        ...cleanSending,
        status: 'sent',
      };
      await this.store.delete(rowId);
      return {
        row: sentRow,
        delivered: true,
        ...(result.seq !== undefined ? { seq: result.seq } : {}),
      };
    } catch (err) {
      const httpStatus = extractHttpStatus(err);
      const message = err instanceof Error ? err.message : 'Network delivery failed.';
      const isBlocking = httpStatus !== undefined && BLOCKING_HTTP_STATUSES.has(httpStatus);
      const { lastHttpStatus: _prevStatus, ...restSending } = sendingRow;
      void _prevStatus;
      const updatedRow: StoredOutboxRow = {
        ...restSending,
        status: isBlocking ? 'blocked' : 'queued',
        lastError: message,
        ...(httpStatus !== undefined ? { lastHttpStatus: httpStatus } : {}),
      };
      await this.store.put(updatedRow);
      return { row: updatedRow, delivered: false };
    }
  }

  /**
   * Persist disk-first, then immediately attempt delivery if a transport callback is provided.
   */
  async enqueueAndDeliver(
    params: {
      id?: string;
      clientMessageId: string;
      conversationId: string;
      cipherEnvelope: string;
      createdAt?: number;
    },
    sendFn?: OutboxSendFn | null
  ): Promise<{ row: StoredOutboxRow; delivered: boolean; seq?: number }> {
    const persisted = await this.enqueue(params);
    if (!sendFn) {
      return { row: persisted, delivered: false };
    }
    return this.deliverOne(persisted.id, sendFn);
  }

  /**
   * Flush all non-blocked queued items in FIFO order. Blocked items require manual retry/discard.
   */
  async flushQueued(sendFn: OutboxSendFn): Promise<OutboxFlushSummary> {
    if (this.flushing) {
      return { sent: [], blocked: [], deferred: [] };
    }
    this.flushing = true;
    const summary: OutboxFlushSummary = { sent: [], blocked: [], deferred: [] };

    try {
      const pending = await this.listPending();
      for (const item of pending) {
        if (item.status === 'blocked') {
          continue;
        }
        const outcome = await this.deliverOne(item.id, sendFn);
        if (outcome.delivered) {
          summary.sent.push(outcome.row);
        } else if (outcome.row.status === 'blocked') {
          summary.blocked.push(outcome.row);
        } else {
          summary.deferred.push(outcome.row);
          // Stop flushing remaining queued messages on transient network outage to preserve FIFO order
          break;
        }
      }
      return summary;
    } finally {
      this.flushing = false;
    }
  }

  /**
   * Explicitly retry a `'blocked'` or `'queued'` row verbatim without re-encrypting.
   */
  async retryManual(
    rowId: string,
    sendFn: OutboxSendFn
  ): Promise<{ row: StoredOutboxRow; delivered: boolean; seq?: number }> {
    const stored = await this.store.get(rowId);
    if (!stored) {
      throw new Error(`Outbox row not found: ${rowId}`);
    }
    if (stored.status === 'blocked' || stored.status === 'failed') {
      const { lastError: _le, ...restStored } = stored;
      void _le;
      await this.store.put({
        ...restStored,
        status: 'queued',
      });
    }
    return this.deliverOne(rowId, sendFn);
  }

  /**
   * Permanently discard a queued or blocked outbox entry.
   */
  async discard(rowId: string): Promise<void> {
    await this.store.delete(rowId);
  }
}

export const defaultContactOutbox = new EncryptedContactOutbox();

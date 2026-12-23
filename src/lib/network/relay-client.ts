import {
  getOrCreateDeviceIdentity,
  signDeviceProof,
  type StoredDeviceIdentityRecord,
} from '../identity/device-identity';
import { base64UrlToBytes, bytesToBase64Url } from '../security/secret-codec';
import type { EncryptedMediaBlobRecord, MediaStore } from '../crypto/media-crypto';
import {
  RelayHttpError,
  SessionRecoveryManager,
  type RelayAuthSession,
} from './session-recovery';

export type RelayThreadSummary = {
  threadId: string;
  role: string;
  joinedAt: number;
};

export type RelayWireMessage = {
  seq: number;
  clientMessageId: string;
  senderDeviceId: string;
  cipherEnvelope: string;
  createdAt: number;
};

export type RelayInviteRecord = {
  inviteId: string;
  threadId: string;
  expiresAt: number;
};

export type RelayWsTicket = {
  ticket: string;
  threadId: string;
  expiresAt: number;
};

export type RelayPushConfig = {
  enabled: boolean;
  vapidPublicKey: string | null;
};

/**
 * Read the configured relay base URL strictly from Vite environment variables.
 * Never hardcode production relay endpoints or VAPID keys.
 */
export function getConfiguredRelayUrl(): string | null {
  const raw =
    typeof import.meta !== 'undefined' && import.meta.env
      ? (import.meta.env.VITE_VESPER_RELAY_URL as string | undefined)
      : undefined;
  const trimmed = (raw ?? '').trim();
  if (!trimmed) return null;

  const parsed = new URL(trimmed);
  const isLocal =
    parsed.hostname === 'localhost' ||
    parsed.hostname === '127.0.0.1' ||
    parsed.hostname === '[::1]';
  if (parsed.protocol !== 'https:' && !isLocal) {
    throw new Error('VITE_VESPER_RELAY_URL must use https:// outside localhost.');
  }
  return parsed.toString().replace(/\/+$/, '');
}

async function parseErrorBody(response: Response): Promise<{ message: string; code?: string }> {
  try {
    const parsed = (await response.json()) as { error?: string; code?: string };
    return {
      message: parsed.error || `Relay request failed with HTTP ${response.status}.`,
      ...(parsed.code !== undefined ? { code: parsed.code } : {}),
    };
  } catch {
    return { message: `Relay request failed with HTTP ${response.status}.` };
  }
}

export class VesperRelayClient {
  readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly getIdentityFn: () => Promise<StoredDeviceIdentityRecord>;
  private recoveryManager: SessionRecoveryManager | null = null;
  private initPromise: Promise<SessionRecoveryManager> | null = null;

  constructor(options: {
    baseUrl: string;
    fetchImpl?: typeof fetch;
    getIdentityFn?: () => Promise<StoredDeviceIdentityRecord>;
  }) {
    const parsed = new URL(options.baseUrl);
    const isLocal =
      parsed.hostname === 'localhost' ||
      parsed.hostname === '127.0.0.1' ||
      parsed.hostname === '[::1]';
    if (parsed.protocol !== 'https:' && !isLocal) {
      throw new Error('VesperRelayClient requires an https:// relay URL.');
    }
    this.baseUrl = parsed.toString().replace(/\/+$/, '');
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.getIdentityFn = options.getIdentityFn ?? (() => getOrCreateDeviceIdentity());
  }

  private async getRecoveryManager(): Promise<SessionRecoveryManager> {
    if (this.recoveryManager) return this.recoveryManager;
    if (this.initPromise) return this.initPromise;

    this.initPromise = (async () => {
      const identity = await this.getIdentityFn();
      const mgr = new SessionRecoveryManager({
        expectedDeviceId: identity.id,
        authenticateFn: () => this.performDeviceChallengeAuth(identity),
      });
      this.recoveryManager = mgr;
      return mgr;
    })();

    try {
      return await this.initPromise;
    } finally {
      this.initPromise = null;
    }
  }

  /**
   * ECDSA P-256 challenge-response authentication (`VESPER_DEVICE_PROOF_V1`).
   */
  private async performDeviceChallengeAuth(
    identity: StoredDeviceIdentityRecord
  ): Promise<RelayAuthSession> {
    const publicKeySpkiBase64Url = bytesToBase64Url(identity.publicKeySpki);

    const challengeRes = await this.fetchImpl(`${this.baseUrl}/v1/auth/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        deviceId: identity.id,
        publicKeySpki: publicKeySpkiBase64Url,
      }),
    });

    if (!challengeRes.ok) {
      const err = await parseErrorBody(challengeRes);
      throw new RelayHttpError(
        challengeRes.status,
        err.message,
        err.code !== undefined ? { code: err.code } : undefined
      );
    }

    const challengeData = (await challengeRes.json()) as {
      challenge: string;
      expiresAt: number;
      ttlMs?: number;
    };

    const signatureBytes = await signDeviceProof(identity, challengeData.challenge);
    const signatureBase64Url = bytesToBase64Url(signatureBytes);

    const verifyRes = await this.fetchImpl(`${this.baseUrl}/v1/auth/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge: challengeData.challenge,
        publicKeySpki: publicKeySpkiBase64Url,
        signature: signatureBase64Url,
      }),
    });

    if (!verifyRes.ok) {
      const err = await parseErrorBody(verifyRes);
      throw new RelayHttpError(
        verifyRes.status,
        err.message,
        err.code !== undefined ? { code: err.code } : undefined
      );
    }

    const verified = (await verifyRes.json()) as {
      token: string;
      deviceId: string;
      fingerprintHex?: string;
      expiresAt: number;
    };

    return {
      token: verified.token,
      deviceId: verified.deviceId,
      ...(verified.fingerprintHex !== undefined ? { fingerprintHex: verified.fingerprintHex } : {}),
      expiresAt: verified.expiresAt,
    };
  }

  private async requestAuthedJson<T>(
    path: string,
    init: RequestInit = {}
  ): Promise<T> {
    const mgr = await this.getRecoveryManager();
    return mgr.executeWithRecovery(async (session) => {
      const headers = new Headers(init.headers);
      headers.set('Authorization', `Bearer ${session.token}`);
      if (init.body && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
      }

      const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
        ...init,
        headers,
      });

      if (!res.ok) {
        const err = await parseErrorBody(res);
        const retryAfterRaw = res.headers.get('Retry-After');
        const retryAfterSec = retryAfterRaw ? Number(retryAfterRaw) : undefined;
        throw new RelayHttpError(res.status, err.message, {
          ...(err.code !== undefined ? { code: err.code } : {}),
          ...(retryAfterSec !== undefined && Number.isFinite(retryAfterSec)
            ? { retryAfterSec }
            : {}),
        });
      }

      return (await res.json()) as T;
    });
  }

  clearSession(): void {
    this.recoveryManager?.clearSession();
  }

  async createInvite(threadId: string, ttlSeconds?: number): Promise<RelayInviteRecord> {
    return this.requestAuthedJson<RelayInviteRecord>('/v1/invites', {
      method: 'POST',
      body: JSON.stringify({ threadId, ...(ttlSeconds ? { ttlSeconds } : {}) }),
    });
  }

  async redeemInvite(inviteId: string): Promise<{ ok: boolean; threadId: string }> {
    return this.requestAuthedJson<{ ok: boolean; threadId: string }>('/v1/invites/redeem', {
      method: 'POST',
      body: JSON.stringify({ inviteId }),
    });
  }

  async revokeInvite(inviteId: string): Promise<{ ok: boolean }> {
    return this.requestAuthedJson<{ ok: boolean }>('/v1/invites/revoke', {
      method: 'POST',
      body: JSON.stringify({ inviteId }),
    });
  }

  async listThreads(): Promise<RelayThreadSummary[]> {
    const data = await this.requestAuthedJson<{ threads: RelayThreadSummary[] }>('/v1/threads', {
      method: 'GET',
    });
    return data.threads ?? [];
  }

  async getMessages(
    threadId: string,
    afterSeq: number = 0,
    limit: number = 100
  ): Promise<{ messages: RelayWireMessage[]; lastSeq: number }> {
    const qs = new URLSearchParams({
      after: String(Math.max(0, Math.floor(afterSeq))),
      limit: String(Math.min(100, Math.max(1, Math.floor(limit)))),
    });
    const data = await this.requestAuthedJson<{
      messages: RelayWireMessage[];
      latestSeq?: number;
      lastSeq?: number;
    }>(`/v1/threads/${encodeURIComponent(threadId)}/messages?${qs.toString()}`, {
      method: 'GET',
    });
    return {
      messages: data.messages ?? [],
      lastSeq: data.latestSeq ?? data.lastSeq ?? afterSeq,
    };
  }

  async postMessage(
    threadId: string,
    clientMessageId: string,
    cipherEnvelope: string
  ): Promise<{ seq: number; clientMessageId: string; createdAt: number; duplicate: boolean }> {
    const data = await this.requestAuthedJson<{
      seq: number;
      clientMessageId: string;
      createdAt: number;
      idempotentReplay?: boolean;
      duplicate?: boolean;
    }>(`/v1/threads/${encodeURIComponent(threadId)}/messages`, {
      method: 'POST',
      body: JSON.stringify({ clientMessageId, cipherEnvelope }),
    });
    return {
      seq: data.seq,
      clientMessageId: data.clientMessageId,
      createdAt: data.createdAt,
      duplicate: Boolean(data.idempotentReplay ?? data.duplicate),
    };
  }

  /**
   * Acquires a single-use, short-lived WebSocket upgrade ticket (never uses bearer token in WS URL).
   */
  async issueWsTicket(threadId: string): Promise<RelayWsTicket> {
    return this.requestAuthedJson<RelayWsTicket>('/v1/ws/ticket', {
      method: 'POST',
      body: JSON.stringify({ threadId }),
    });
  }

  /**
   * Upload an encrypted chunked media blob (ciphertext + manifest only; never CEK or filename).
   */
  async uploadMediaBlob(threadId: string, blob: EncryptedMediaBlobRecord): Promise<void> {
    await this.requestAuthedJson<{ mediaId: string }>(
      `/v1/threads/${encodeURIComponent(threadId)}/media`,
      {
        method: 'POST',
        body: JSON.stringify({
          mediaId: blob.mediaId,
          manifestSha256: blob.manifestSha256,
          totalChunks: blob.totalChunks,
          chunks: blob.chunks.map((c) => ({
            index: c.index,
            ivBase64Url: c.ivBase64Url,
            ciphertextBase64Url: bytesToBase64Url(c.ciphertext),
          })),
        }),
      }
    );
  }

  /**
   * Fetch an encrypted chunked media blob from the relay.
   */
  async fetchMediaBlob(
    threadId: string,
    mediaId: string
  ): Promise<EncryptedMediaBlobRecord | null> {
    try {
      const parsed = await this.requestAuthedJson<{
        mediaId: string;
        manifestSha256: string;
        totalChunks: number;
        chunks: Array<{ index: number; ivBase64Url: string; ciphertextBase64Url: string }>;
      }>(`/v1/threads/${encodeURIComponent(threadId)}/media/${encodeURIComponent(mediaId)}`, {
        method: 'GET',
      });

      const chunks = parsed.chunks.map((c) => ({
        index: c.index,
        ivBase64Url: c.ivBase64Url,
        ciphertext: base64UrlToBytes(c.ciphertextBase64Url),
      }));
      const totalCipherBytes = chunks.reduce((sum, c) => sum + c.ciphertext.byteLength, 0);

      return {
        mediaId: parsed.mediaId,
        threadId,
        totalChunks: parsed.totalChunks,
        totalCipherBytes,
        manifestSha256: parsed.manifestSha256,
        createdAt: Date.now(),
        chunks,
      };
    } catch (err) {
      if (err instanceof RelayHttpError && err.status === 404) {
        return null;
      }
      throw err;
    }
  }

  async getPushConfig(): Promise<RelayPushConfig> {
    return this.requestAuthedJson<RelayPushConfig>('/v1/push/config', { method: 'GET' });
  }

  async subscribePush(subscription: {
    endpoint: string;
    keys: { p256dh: string; auth: string };
  }): Promise<{ subscribed: boolean }> {
    return this.requestAuthedJson<{ subscribed: boolean }>('/v1/push/subscribe', {
      method: 'POST',
      body: JSON.stringify({ subscription }),
    });
  }

  async unsubscribePush(endpoint: string): Promise<{ unsubscribed: boolean }> {
    return this.requestAuthedJson<{ unsubscribed: boolean }>('/v1/push/unsubscribe', {
      method: 'POST',
      body: JSON.stringify({ endpoint }),
    });
  }

  async uploadPrekeys(payload: {
    curve25519Key: string;
    ed25519Key: string;
    oneTimePrekeys: Array<{ keyId: string; key: string }>;
    fallbackKey?: { keyId: string; key: string };
  }): Promise<{ uploaded: number; availableOneTimePrekeys: number }> {
    return this.requestAuthedJson<{ uploaded: number; availableOneTimePrekeys: number }>(
      '/v1/prekeys',
      {
        method: 'POST',
        body: JSON.stringify(payload),
      }
    );
  }

  async claimPrekeyBundle(targetDeviceId: string): Promise<{
    deviceId: string;
    curve25519Key: string;
    ed25519Key: string;
    oneTimePrekey: { keyId: string; key: string; isFallback: boolean } | null;
    remainingOneTimePrekeys: number;
  }> {
    return this.requestAuthedJson<{
      deviceId: string;
      curve25519Key: string;
      ed25519Key: string;
      oneTimePrekey: { keyId: string; key: string; isFallback: boolean } | null;
      remainingOneTimePrekeys: number;
    }>('/v1/prekeys/claim', {
      method: 'POST',
      body: JSON.stringify({ targetDeviceId }),
    });
  }
}

/**
 * Creates a `MediaStore` backed by the authenticated Vesper Relay for a specific thread,
 * falling back to local IndexedDB cache when present.
 */
export function createRelayMediaStore(
  relayClient: VesperRelayClient,
  threadId: string,
  localCache?: MediaStore
): MediaStore {
  return {
    async putCipherBlob(blob: EncryptedMediaBlobRecord): Promise<void> {
      if (localCache) {
        await localCache.putCipherBlob(blob);
      }
      await relayClient.uploadMediaBlob(threadId, blob);
    },
    async getCipherBlob(mediaId: string): Promise<EncryptedMediaBlobRecord | null> {
      if (localCache) {
        const cached = await localCache.getCipherBlob(mediaId);
        if (cached) return cached;
      }
      const remote = await relayClient.fetchMediaBlob(threadId, mediaId);
      if (remote && localCache) {
        await localCache.putCipherBlob(remote);
      }
      return remote;
    },
    async deleteCipherBlob(mediaId: string): Promise<void> {
      if (localCache) {
        await localCache.deleteCipherBlob(mediaId);
      }
    },
  };
}

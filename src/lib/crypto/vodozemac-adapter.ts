/**
 * Audited Rust/WASM Double Ratchet adapter backed by `@kinsh/vodozemac-wasm` (Apache-2.0,
 * Matrix Olm 1:1 Double Ratchet + Megolm group sessions).
 *
 * Security invariants:
 * - Zero custom ratchet cryptography: all DH ratcheting, message keys, skipped-key windows,
 *   out-of-order decryption, and Megolm group ratcheting are delegated exclusively to `vodozemac`.
 * - Lazy dynamic `import('@kinsh/vodozemac-wasm')`: keeps the WASM binary out of the initial JS bundle.
 * - Vault-sealed pickle persistence: Olm/Megolm pickles are ALWAYS encrypted by `SecretCodec`
 *   (PBKDF2-SHA256 + AES-256-GCM) before storage — raw unencrypted pickles are never persisted.
 * - Explicit TOFU + hard key-change warning on Curve25519/Ed25519 peer identity keys.
 * - No silent plaintext fallback or downgrade to static keys on decryption failure.
 */

import type {
  Account as VodozemacAccount,
  GroupSession as VodozemacGroupSession,
  InboundGroupSession as VodozemacInboundGroupSession,
  Session as VodozemacSession,
} from '@kinsh/vodozemac-wasm';
import {
  getOrCreateDeviceIdentity,
  toPublicDeviceIdentity,
  type DeviceIdentityPublic,
  type DeviceIdentityStoreAdapter,
} from '../identity/device-identity';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  secretCodec,
  type SecretCodec,
} from '../security/secret-codec';
import { vesperDb, type StoredRatchetPickleRow } from '../db/client';
import type {
  CryptoProvider,
  DecryptTextParams,
  EncryptedKeyBackupV1,
  EncryptTextParams,
} from './provider';
import {
  computeSafetyNumber,
  MAX_MESSAGE_LENGTH,
  MESSAGE_ENVELOPE_PREFIX,
  MIN_MESSAGE_LENGTH,
  WebCryptoStaticAdapter,
} from './webcrypto-adapter';

export const VODOZEMAC_PROTOCOL_ID = 'vesper-vodozemac-olm-v1';
export const VODOZEMAC_SECURITY_TIER = 'ratchet-audited-wasm' as const;
export const VODOZEMAC_SECURITY_SUMMARY =
  'Audited WASM Double Ratchet (vodozemac Olm/Megolm) — Forward secrecy & post-compromise security';

const ACCOUNT_RECORD_ID = 'account:primary';
const RATCHET_ENVELOPE_ALG = 'olm-v1' as const;

export type VodozemacModule = typeof import('@kinsh/vodozemac-wasm') & {
  default?: (moduleOrPath?: unknown) => Promise<unknown>;
};

let vodozemacPromise: Promise<VodozemacModule> | null = null;

/**
 * Lazily imports and initializes the audited vodozemac WASM binary on demand.
 * Safe in both browser (calls wasm-bindgen default init) and Node.js (uses pkg-node sync init).
 */
export async function loadVodozemac(): Promise<VodozemacModule> {
  if (!vodozemacPromise) {
    vodozemacPromise = (async () => {
      const mod = (await import('@kinsh/vodozemac-wasm')) as VodozemacModule;
      if (typeof mod.default === 'function') {
        await mod.default();
      }
      return mod;
    })().catch((err) => {
      vodozemacPromise = null;
      throw err;
    });
  }
  return vodozemacPromise;
}

export type RatchetIdentityKeys = {
  curve25519: string;
  ed25519: string;
  fingerprint: string;
};

export type PrekeyUploadBatch = {
  curve25519Key: string;
  ed25519Key: string;
  oneTimePrekeys: Array<{ keyId: string; key: string }>;
  fallbackKey?: { keyId: string; key: string };
};

export type ClaimedPeerPrekeyBundle = {
  deviceId?: string;
  curve25519Key: string;
  ed25519Key?: string;
  oneTimePrekey: {
    keyId: string;
    key: string;
    isFallback?: boolean;
  };
};

export type PeerIdentityVerificationResult =
  | { status: 'tofu-new'; newFingerprint: string }
  | { status: 'trusted'; newFingerprint: string }
  | {
      status: 'key-changed';
      previousFingerprint: string;
      newFingerprint: string;
      previousCurve25519: string;
      newCurve25519: string;
    };

export class PeerIdentityKeyChangedError extends Error {
  readonly previousFingerprint: string;
  readonly newFingerprint: string;
  readonly previousCurve25519: string;
  readonly newCurve25519: string;

  constructor(params: {
    previousFingerprint: string;
    newFingerprint: string;
    previousCurve25519: string;
    newCurve25519: string;
  }) {
    super(
      `Peer Curve25519/Ed25519 identity key changed (${params.previousFingerprint} -> ${params.newFingerprint}). Verify out-of-band before continuing.`
    );
    this.name = 'PeerIdentityKeyChangedError';
    this.previousFingerprint = params.previousFingerprint;
    this.newFingerprint = params.newFingerprint;
    this.previousCurve25519 = params.previousCurve25519;
    this.newCurve25519 = params.newCurve25519;
  }
}

export interface RatchetPickleStore {
  get(id: string): Promise<StoredRatchetPickleRow | undefined>;
  put(row: StoredRatchetPickleRow): Promise<void>;
  delete(id: string): Promise<void>;
  listAll(): Promise<StoredRatchetPickleRow[]>;
}

/**
 * Default Dexie-backed pickle store. All rows stored here MUST already be vault-sealed
 * via `SecretCodec` (`sealedPickle` starts with `vs1.`).
 */
export const dexieRatchetPickleStore: RatchetPickleStore = {
  async get(id: string): Promise<StoredRatchetPickleRow | undefined> {
    return vesperDb.ratchetState.get(id);
  },
  async put(row: StoredRatchetPickleRow): Promise<void> {
    if (!row.sealedPickle.startsWith('vlt1.')) {
      throw new Error(
        'Refused to store unencrypted vodozemac pickle: pickles must be sealed by SecretCodec.'
      );
    }
    await vesperDb.ratchetState.put(row);
  },
  async delete(id: string): Promise<void> {
    await vesperDb.ratchetState.delete(id);
  },
  async listAll(): Promise<StoredRatchetPickleRow[]> {
    return vesperDb.ratchetState.toArray();
  },
};

export function createMemoryRatchetPickleStore(): RatchetPickleStore {
  const map = new Map<string, StoredRatchetPickleRow>();
  return {
    async get(id: string): Promise<StoredRatchetPickleRow | undefined> {
      return map.get(id);
    },
    async put(row: StoredRatchetPickleRow): Promise<void> {
      if (!row.sealedPickle.startsWith('vlt1.')) {
        throw new Error(
          'Refused to store unencrypted vodozemac pickle: pickles must be sealed by SecretCodec.'
        );
      }
      map.set(row.id, { ...row });
    },
    async delete(id: string): Promise<void> {
      map.delete(id);
    },
    async listAll(): Promise<StoredRatchetPickleRow[]> {
      return Array.from(map.values());
    },
  };
}

type SealedAccountPayload = {
  pickle: string;
  createdAt: number;
};

type SealedOlmSessionPayload = {
  pickle: string;
  threadId: string;
  peerCurve25519: string;
  peerEd25519?: string;
  peerFingerprint: string;
  updatedAt: number;
};

type SealedMegolmPayload = {
  pickle: string;
  threadId: string;
  sessionId: string;
  updatedAt: number;
};

type OlmWireEnvelope = {
  alg: typeof RATCHET_ENVELOPE_ALG;
  t: 0 | 1;
  b: string;
  sid: string;
  ik: string;
  ed?: string;
};

type OlmInnerPlaintext = {
  v: 1;
  threadId: string;
  clientId: string;
  text: string;
};

function toArrayBuffer(view: Uint8Array): ArrayBuffer {
  return view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength) as ArrayBuffer;
}

/**
 * Formats a SHA-256 fingerprint of Curve25519 (+ optional Ed25519) identity keys
 * into Vesper's canonical `XXXX · XXXX · ...` hex representation.
 */
export async function computeRatchetIdentityFingerprint(
  curve25519Key: string,
  ed25519Key?: string
): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable.');
  }
  const cleanCurve = curve25519Key.trim();
  const cleanEd = (ed25519Key ?? '').trim();
  if (!cleanCurve) {
    throw new Error('Curve25519 identity key is required to compute fingerprint.');
  }
  const material = cleanEd
    ? `VESPER_VODOZEMAC_ID_V1:${cleanCurve}:${cleanEd}`
    : `VESPER_VODOZEMAC_CURVE_V1:${cleanCurve}`;
  const digest = await subtle.digest('SHA-256', toArrayBuffer(new TextEncoder().encode(material)));
  const hex = Array.from(new Uint8Array(digest))
    .slice(0, 16)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
  const groups = hex.match(/.{1,4}/g);
  return groups ? groups.join(' · ') : hex;
}

/**
 * Inspect whether a `venc1.` envelope carries a vodozemac `olm-v1` payload
 * (vs a legacy static AES-256-GCM envelope).
 */
export function parseOlmWireEnvelope(envelope: string): OlmWireEnvelope | null {
  if (typeof envelope !== 'string' || !envelope.startsWith(MESSAGE_ENVELOPE_PREFIX)) {
    return null;
  }
  try {
    const raw = base64UrlToBytes(envelope.slice(MESSAGE_ENVELOPE_PREFIX.length));
    // JSON objects always start with '{' (0x7b)
    if (raw.byteLength < 2 || raw[0] !== 0x7b) {
      return null;
    }
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(raw);
    const parsed = JSON.parse(decoded) as Partial<OlmWireEnvelope>;
    if (
      parsed.alg === RATCHET_ENVELOPE_ALG &&
      (parsed.t === 0 || parsed.t === 1) &&
      typeof parsed.b === 'string' &&
      parsed.b.length > 0 &&
      typeof parsed.ik === 'string' &&
      parsed.ik.length > 0 &&
      typeof parsed.sid === 'string'
    ) {
      return parsed as OlmWireEnvelope;
    }
    return null;
  } catch {
    return null;
  }
}

function encodeOlmWireEnvelope(payload: OlmWireEnvelope): string {
  const bytes = new TextEncoder().encode(JSON.stringify(payload));
  return `${MESSAGE_ENVELOPE_PREFIX}${bytesToBase64Url(bytes)}`;
}

function olmRecordId(threadId: string): string {
  return `olm:${threadId}`;
}

function megolmOutRecordId(threadId: string): string {
  return `megolm:out:${threadId}`;
}

function megolmInRecordId(threadId: string, sessionId: string): string {
  return `megolm:in:${threadId}:${sessionId}`;
}

export class VodozemacRatchetAdapter implements CryptoProvider {
  readonly protocolId = VODOZEMAC_PROTOCOL_ID;
  readonly securityTier = VODOZEMAC_SECURITY_TIER;
  readonly securitySummary = VODOZEMAC_SECURITY_SUMMARY;

  private readonly codec: SecretCodec;
  private readonly store: RatchetPickleStore;
  private readonly identityStore: DeviceIdentityStoreAdapter | undefined;
  private readonly backupDelegate: WebCryptoStaticAdapter;

  private account: VodozemacAccount | null = null;
  private readonly olmSessions = new Map<
    string,
    {
      session: VodozemacSession;
      peerCurve25519: string;
      peerEd25519?: string;
      peerFingerprint: string;
    }
  >();
  private readonly pinnedPeers = new Map<
    string,
    { curve25519: string; ed25519?: string; fingerprint: string }
  >();
  private readonly outboundGroupSessions = new Map<string, VodozemacGroupSession>();
  private readonly inboundGroupSessions = new Map<string, VodozemacInboundGroupSession>();

  constructor(options?: {
    codec?: SecretCodec;
    store?: RatchetPickleStore;
    identityStore?: DeviceIdentityStoreAdapter;
  }) {
    this.codec = options?.codec ?? secretCodec;
    this.store = options?.store ?? dexieRatchetPickleStore;
    this.identityStore = options?.identityStore;
    this.backupDelegate = new WebCryptoStaticAdapter(
      this.identityStore ? { identityStore: this.identityStore } : undefined
    );
  }

  private assertVaultUnlocked(): void {
    if (!this.codec.isUnlocked()) {
      throw new Error(
        'Cryptographic vault is locked. Unlock with your passphrase before accessing vodozemac ratchet state.'
      );
    }
  }

  async getDeviceIdentity(): Promise<DeviceIdentityPublic> {
    const record = await getOrCreateDeviceIdentity(this.identityStore);
    return toPublicDeviceIdentity(record);
  }

  async createSessionKey(): Promise<Uint8Array> {
    const raw = new Uint8Array(32);
    globalThis.crypto.getRandomValues(raw);
    return raw;
  }

  /**
   * Loads the persisted vault-sealed vodozemac Olm `Account` or creates a new one on first run.
   */
  async ensureAccount(): Promise<VodozemacAccount> {
    this.assertVaultUnlocked();
    if (this.account) return this.account;

    const mod = await loadVodozemac();
    const existing = await this.store.get(ACCOUNT_RECORD_ID);
    if (existing) {
      const unsealed = await this.codec.unsealJson<SealedAccountPayload>(
        existing.sealedPickle,
        `ratchet:${ACCOUNT_RECORD_ID}`
      );
      this.account = mod.Account.fromPickle(unsealed.pickle);
      return this.account;
    }

    const fresh = new mod.Account();
    this.account = fresh;
    await this.persistAccount(fresh);
    return fresh;
  }

  private async persistAccount(account: VodozemacAccount): Promise<void> {
    this.assertVaultUnlocked();
    const payload: SealedAccountPayload = { pickle: account.pickle(), createdAt: Date.now() };
    const sealedPickle = await this.codec.sealJson(payload, `ratchet:${ACCOUNT_RECORD_ID}`);
    await this.store.put({
      id: ACCOUNT_RECORD_ID,
      kind: 'account',
      updatedAt: Date.now(),
      sealedPickle,
    });
  }

  /**
   * Returns this device's Curve25519 + Ed25519 vodozemac identity keys and canonical fingerprint.
   */
  async getRatchetIdentityKeys(): Promise<RatchetIdentityKeys> {
    const account = await this.ensureAccount();
    const parsed = JSON.parse(account.identityKeys()) as {
      curve25519: string;
      ed25519: string;
    };
    const fingerprint = await computeRatchetIdentityFingerprint(parsed.curve25519, parsed.ed25519);
    return {
      curve25519: parsed.curve25519,
      ed25519: parsed.ed25519,
      fingerprint,
    };
  }

  /**
   * Generates a batch of one-time Curve25519 prekeys (and a fallback key) for relay upload.
   * Persists the updated account pickle sealed under the PBKDF2 vault key before returning.
   */
  async generatePrekeyBatch(count: number = 20): Promise<PrekeyUploadBatch> {
    const account = await this.ensureAccount();
    const bounded = Math.max(1, Math.min(account.maxNumberOfOneTimeKeys(), Math.floor(count)));
    account.generateOneTimeKeys(bounded);
    account.generateFallbackKey();
    await this.persistAccount(account);

    const ids = JSON.parse(account.identityKeys()) as {
      curve25519: string;
      ed25519: string;
    };
    const otks = JSON.parse(account.oneTimeKeys()) as {
      curve25519?: Record<string, string>;
    };
    const fallback = JSON.parse(account.fallbackKey()) as {
      curve25519?: Record<string, string>;
    };

    const oneTimePrekeys = Object.entries(otks.curve25519 ?? {}).map(([keyId, key]) => ({
      keyId,
      key,
    }));
    const fallbackEntry = Object.entries(fallback.curve25519 ?? {})[0];

    return {
      curve25519Key: ids.curve25519,
      ed25519Key: ids.ed25519,
      oneTimePrekeys,
      ...(fallbackEntry ? { fallbackKey: { keyId: fallbackEntry[0], key: fallbackEntry[1] } } : {}),
    };
  }

  /**
   * Marks previously generated prekeys as published on the relay and seals the updated account pickle.
   */
  async markPrekeysPublished(): Promise<void> {
    const account = await this.ensureAccount();
    account.markKeysAsPublished();
    await this.persistAccount(account);
  }

  /**
   * Explicit TOFU + hard key-change check for a peer's Curve25519/Ed25519 identity key.
   */
  async verifyPeerIdentityKey(
    threadId: string,
    incomingCurve25519: string,
    incomingEd25519?: string
  ): Promise<PeerIdentityVerificationResult> {
    const existing = this.pinnedPeers.get(threadId);
    const newFingerprint = await computeRatchetIdentityFingerprint(
      incomingCurve25519,
      incomingEd25519
    );

    if (!existing) {
      // Check persisted session record if not in memory yet
      const storedRow = await this.store.get(olmRecordId(threadId));
      if (storedRow && this.codec.isUnlocked()) {
        const meta = await this.codec.unsealJson<SealedOlmSessionPayload>(
          storedRow.sealedPickle,
          `ratchet:${olmRecordId(threadId)}`
        );
        this.pinnedPeers.set(threadId, {
          curve25519: meta.peerCurve25519,
          ...(meta.peerEd25519 ? { ed25519: meta.peerEd25519 } : {}),
          fingerprint: meta.peerFingerprint,
        });
        if (meta.peerCurve25519 !== incomingCurve25519) {
          return {
            status: 'key-changed',
            previousFingerprint: meta.peerFingerprint,
            newFingerprint,
            previousCurve25519: meta.peerCurve25519,
            newCurve25519: incomingCurve25519,
          };
        }
        return { status: 'trusted', newFingerprint };
      }

      this.pinnedPeers.set(threadId, {
        curve25519: incomingCurve25519,
        ...(incomingEd25519 ? { ed25519: incomingEd25519 } : {}),
        fingerprint: newFingerprint,
      });
      return { status: 'tofu-new', newFingerprint };
    }

    if (
      existing.curve25519 !== incomingCurve25519 ||
      (existing.ed25519 && incomingEd25519 && existing.ed25519 !== incomingEd25519)
    ) {
      return {
        status: 'key-changed',
        previousFingerprint: existing.fingerprint,
        newFingerprint,
        previousCurve25519: existing.curve25519,
        newCurve25519: incomingCurve25519,
      };
    }

    return { status: 'trusted', newFingerprint: existing.fingerprint };
  }

  /**
   * Explicitly accepts a newly verified peer identity key after an out-of-band QR or safety-number check.
   */
  async trustNewPeerIdentityKey(
    threadId: string,
    newCurve25519: string,
    newEd25519?: string
  ): Promise<string> {
    const newFingerprint = await computeRatchetIdentityFingerprint(newCurve25519, newEd25519);
    this.pinnedPeers.set(threadId, {
      curve25519: newCurve25519,
      ...(newEd25519 ? { ed25519: newEd25519 } : {}),
      fingerprint: newFingerprint,
    });
    return newFingerprint;
  }

  private async persistOlmSession(
    threadId: string,
    session: VodozemacSession,
    peerCurve25519: string,
    peerFingerprint: string,
    peerEd25519?: string
  ): Promise<void> {
    this.assertVaultUnlocked();
    const recordId = olmRecordId(threadId);
    const payload: SealedOlmSessionPayload = {
      pickle: session.pickle(),
      threadId,
      peerCurve25519,
      ...(peerEd25519 ? { peerEd25519 } : {}),
      peerFingerprint,
      updatedAt: Date.now(),
    };
    const sealedPickle = await this.codec.sealJson(payload, `ratchet:${recordId}`);
    await this.store.put({
      id: recordId,
      kind: 'olm-session',
      threadId,
      updatedAt: payload.updatedAt,
      sealedPickle,
    });
  }

  private async loadOlmSession(threadId: string): Promise<{
    session: VodozemacSession;
    peerCurve25519: string;
    peerEd25519?: string;
    peerFingerprint: string;
  } | null> {
    this.assertVaultUnlocked();
    const cached = this.olmSessions.get(threadId);
    if (cached) return cached;

    const row = await this.store.get(olmRecordId(threadId));
    if (!row) return null;

    const mod = await loadVodozemac();
    const unsealed = await this.codec.unsealJson<SealedOlmSessionPayload>(
      row.sealedPickle,
      `ratchet:${olmRecordId(threadId)}`
    );
    const session = mod.Session.fromPickle(unsealed.pickle);
    const entry = {
      session,
      peerCurve25519: unsealed.peerCurve25519,
      ...(unsealed.peerEd25519 ? { peerEd25519: unsealed.peerEd25519 } : {}),
      peerFingerprint: unsealed.peerFingerprint,
    };
    this.olmSessions.set(threadId, entry);
    this.pinnedPeers.set(threadId, {
      curve25519: unsealed.peerCurve25519,
      ...(unsealed.peerEd25519 ? { ed25519: unsealed.peerEd25519 } : {}),
      fingerprint: unsealed.peerFingerprint,
    });
    return entry;
  }

  async hasOlmSession(threadId: string): Promise<boolean> {
    if (this.olmSessions.has(threadId)) return true;
    const row = await this.store.get(olmRecordId(threadId));
    return Boolean(row);
  }

  /**
   * Establishes a new 1:1 Olm Double Ratchet outbound session from a peer's claimed prekey bundle.
   * Refuses silently accepting a changed Curve25519/Ed25519 identity key.
   */
  async startOutboundOlmSession(
    threadId: string,
    peerBundle: ClaimedPeerPrekeyBundle
  ): Promise<{ sessionId: string; peerFingerprint: string }> {
    const account = await this.ensureAccount();
    const check = await this.verifyPeerIdentityKey(
      threadId,
      peerBundle.curve25519Key,
      peerBundle.ed25519Key
    );
    if (check.status === 'key-changed') {
      throw new PeerIdentityKeyChangedError(check);
    }

    const prev = this.olmSessions.get(threadId);
    if (prev) {
      prev.session.free();
      this.olmSessions.delete(threadId);
    }

    const session = account.createOutboundSession(
      peerBundle.curve25519Key,
      peerBundle.oneTimePrekey.key
    );
    const entry = {
      session,
      peerCurve25519: peerBundle.curve25519Key,
      ...(peerBundle.ed25519Key ? { peerEd25519: peerBundle.ed25519Key } : {}),
      peerFingerprint: check.newFingerprint,
    };
    this.olmSessions.set(threadId, entry);
    await this.persistOlmSession(
      threadId,
      session,
      peerBundle.curve25519Key,
      check.newFingerprint,
      peerBundle.ed25519Key
    );

    return {
      sessionId: session.sessionId(),
      peerFingerprint: check.newFingerprint,
    };
  }

  /**
   * Encrypts a plaintext message using the active vodozemac Olm Double Ratchet session for `threadId`.
   * Produces a relay-compatible `venc1.` envelope and seals the advanced ratchet pickle to storage.
   */
  async encryptText(params: EncryptTextParams): Promise<string> {
    if (typeof params.plaintext !== 'string') {
      throw new Error('Message plaintext must be a string.');
    }
    if (
      params.plaintext.length < MIN_MESSAGE_LENGTH ||
      params.plaintext.length > MAX_MESSAGE_LENGTH
    ) {
      throw new Error(
        `Message length must be between ${MIN_MESSAGE_LENGTH} and ${MAX_MESSAGE_LENGTH} characters.`
      );
    }

    const entry = await this.loadOlmSession(params.threadId);
    if (!entry) {
      throw new Error(
        `No vodozemac Olm ratchet session initialized for thread "${params.threadId}". Claim peer prekeys first.`
      );
    }

    const localIds = await this.getRatchetIdentityKeys();
    const inner: OlmInnerPlaintext = {
      v: 1,
      threadId: params.threadId,
      clientId: params.clientId,
      text: params.plaintext,
    };
    const encryptedRaw = entry.session.encrypt(JSON.stringify(inner));
    const olmMsg = JSON.parse(encryptedRaw) as { type: 0 | 1; body: string };

    await this.persistOlmSession(
      params.threadId,
      entry.session,
      entry.peerCurve25519,
      entry.peerFingerprint,
      entry.peerEd25519
    );

    return encodeOlmWireEnvelope({
      alg: RATCHET_ENVELOPE_ALG,
      t: olmMsg.type,
      b: olmMsg.body,
      sid: entry.session.sessionId(),
      ik: localIds.curve25519,
      ed: localIds.ed25519,
    });
  }

  /**
   * Decrypts a vodozemac Olm `venc1.` envelope.
   * - Automatically creates an inbound Olm session on initial PreKey (type 0) messages.
   * - Handles out-of-order messages natively inside `vodozemac`.
   * - Enforces TOFU & raises `PeerIdentityKeyChangedError` on Curve25519/Ed25519 key changes.
   * - Seals the advanced ratchet pickle to storage after every successful decryption.
   */
  async decryptText(params: DecryptTextParams): Promise<string> {
    const wire = parseOlmWireEnvelope(params.envelope);
    if (!wire) {
      throw new Error(
        'Envelope is not a valid vodozemac olm-v1 ciphertext. Refusing silent fallback.'
      );
    }

    const identityCheck = await this.verifyPeerIdentityKey(params.threadId, wire.ik, wire.ed);
    if (identityCheck.status === 'key-changed') {
      throw new PeerIdentityKeyChangedError(identityCheck);
    }

    let entry = await this.loadOlmSession(params.threadId);
    let innerJson: string;

    if (!entry) {
      if (wire.t !== 0) {
        throw new Error(
          `Cannot decrypt non-prekey Olm message for thread "${params.threadId}" without an established session.`
        );
      }
      const account = await this.ensureAccount();
      const inbound = account.createInboundSession(wire.b);
      try {
        const extractedCurve = inbound.senderIdentityKey;
        if (extractedCurve !== wire.ik) {
          throw new Error(
            'Olm prekey sender identity key does not match wire envelope identity key.'
          );
        }
        const extractedCheck = await this.verifyPeerIdentityKey(
          params.threadId,
          extractedCurve,
          wire.ed
        );
        if (extractedCheck.status === 'key-changed') {
          throw new PeerIdentityKeyChangedError(extractedCheck);
        }

        innerJson = inbound.plaintext;
        const session = inbound.takeSession();
        entry = {
          session,
          peerCurve25519: extractedCurve,
          ...(wire.ed ? { peerEd25519: wire.ed } : {}),
          peerFingerprint: extractedCheck.newFingerprint,
        };
        this.olmSessions.set(params.threadId, entry);
        await this.persistAccount(account);
        await this.persistOlmSession(
          params.threadId,
          session,
          extractedCurve,
          extractedCheck.newFingerprint,
          wire.ed
        );
      } finally {
        inbound.free();
      }
    } else {
      try {
        innerJson = entry.session.decrypt(wire.t, wire.b);
      } catch (primaryErr) {
        // If peer re-initialized with a PreKey message under the SAME verified identity key
        if (wire.t === 0) {
          const account = await this.ensureAccount();
          const inbound = account.createInboundSession(wire.b);
          try {
            if (inbound.senderIdentityKey !== entry.peerCurve25519) {
              throw new PeerIdentityKeyChangedError({
                previousFingerprint: entry.peerFingerprint,
                newFingerprint: await computeRatchetIdentityFingerprint(
                  inbound.senderIdentityKey,
                  wire.ed
                ),
                previousCurve25519: entry.peerCurve25519,
                newCurve25519: inbound.senderIdentityKey,
              });
            }
            innerJson = inbound.plaintext;
            const replacement = inbound.takeSession();
            entry.session.free();
            entry = {
              ...entry,
              session: replacement,
            };
            this.olmSessions.set(params.threadId, entry);
            await this.persistAccount(account);
          } finally {
            inbound.free();
          }
        } else {
          throw new Error(
            `Vodozemac Olm decryption failed (tampered ciphertext, replay, or invalid ratchet key): ${
              primaryErr instanceof Error ? primaryErr.message : String(primaryErr)
            }`
          );
        }
      }

      await this.persistOlmSession(
        params.threadId,
        entry.session,
        entry.peerCurve25519,
        entry.peerFingerprint,
        entry.peerEd25519
      );
    }

    let inner: Partial<OlmInnerPlaintext>;
    try {
      inner = JSON.parse(innerJson) as Partial<OlmInnerPlaintext>;
    } catch {
      throw new Error('Decrypted Olm payload is malformed.');
    }

    if (
      inner.v !== 1 ||
      inner.threadId !== params.threadId ||
      typeof inner.text !== 'string' ||
      inner.text.length < MIN_MESSAGE_LENGTH ||
      inner.text.length > MAX_MESSAGE_LENGTH
    ) {
      throw new Error(
        'Decrypted Olm payload failed thread context binding or length validation.'
      );
    }

    return inner.text;
  }

  // ==================== MEGOLM GROUP SESSIONS ====================

  /**
   * Creates (or loads) an outbound Megolm group session for a group thread.
   * Returns `sessionKey` to be shared with verified group members strictly over 1:1 Olm channels.
   */
  async createOutboundGroupSession(
    threadId: string
  ): Promise<{ sessionId: string; sessionKey: string }> {
    this.assertVaultUnlocked();
    const mod = await loadVodozemac();
    let gs = this.outboundGroupSessions.get(threadId);
    if (!gs) {
      const existing = await this.store.get(megolmOutRecordId(threadId));
      if (existing) {
        const unsealed = await this.codec.unsealJson<SealedMegolmPayload>(
          existing.sealedPickle,
          `ratchet:${megolmOutRecordId(threadId)}`
        );
        gs = mod.GroupSession.fromPickle(unsealed.pickle);
      } else {
        gs = new mod.GroupSession();
      }
      this.outboundGroupSessions.set(threadId, gs);
    }

    await this.persistMegolmOutbound(threadId, gs);
    return {
      sessionId: gs.sessionId(),
      sessionKey: gs.sessionKey(),
    };
  }

  private async persistMegolmOutbound(
    threadId: string,
    gs: VodozemacGroupSession
  ): Promise<void> {
    this.assertVaultUnlocked();
    const id = megolmOutRecordId(threadId);
    const payload: SealedMegolmPayload = {
      pickle: gs.pickle(),
      threadId,
      sessionId: gs.sessionId(),
      updatedAt: Date.now(),
    };
    const sealedPickle = await this.codec.sealJson(payload, `ratchet:${id}`);
    await this.store.put({
      id,
      kind: 'megolm-outbound',
      threadId,
      updatedAt: payload.updatedAt,
      sealedPickle,
    });
  }

  async encryptGroupText(
    threadId: string,
    plaintext: string
  ): Promise<{ sessionId: string; ciphertext: string; messageIndex: number }> {
    this.assertVaultUnlocked();
    let gs = this.outboundGroupSessions.get(threadId);
    if (!gs) {
      const row = await this.store.get(megolmOutRecordId(threadId));
      if (!row) {
        throw new Error(`No Megolm outbound group session exists for thread "${threadId}".`);
      }
      const mod = await loadVodozemac();
      const unsealed = await this.codec.unsealJson<SealedMegolmPayload>(
        row.sealedPickle,
        `ratchet:${megolmOutRecordId(threadId)}`
      );
      gs = mod.GroupSession.fromPickle(unsealed.pickle);
      this.outboundGroupSessions.set(threadId, gs);
    }
    const messageIndex = gs.messageIndex();
    const ciphertext = gs.encrypt(plaintext);
    await this.persistMegolmOutbound(threadId, gs);
    return {
      sessionId: gs.sessionId(),
      ciphertext,
      messageIndex,
    };
  }

  async importInboundGroupSession(threadId: string, sessionKey: string): Promise<string> {
    this.assertVaultUnlocked();
    const mod = await loadVodozemac();
    const inbound = new mod.InboundGroupSession(sessionKey);
    const sessionId = inbound.sessionId();
    const recordId = megolmInRecordId(threadId, sessionId);
    this.inboundGroupSessions.set(recordId, inbound);
    const payload: SealedMegolmPayload = {
      pickle: inbound.pickle(),
      threadId,
      sessionId,
      updatedAt: Date.now(),
    };
    const sealedPickle = await this.codec.sealJson(payload, `ratchet:${recordId}`);
    await this.store.put({
      id: recordId,
      kind: 'megolm-inbound',
      threadId,
      updatedAt: payload.updatedAt,
      sealedPickle,
    });
    return sessionId;
  }

  async decryptGroupText(
    threadId: string,
    sessionId: string,
    ciphertext: string
  ): Promise<{ plaintext: string; messageIndex: number }> {
    this.assertVaultUnlocked();
    const recordId = megolmInRecordId(threadId, sessionId);
    let inbound = this.inboundGroupSessions.get(recordId);
    if (!inbound) {
      const row = await this.store.get(recordId);
      if (!row) {
        throw new Error(
          `No Megolm inbound session "${sessionId}" found for thread "${threadId}".`
        );
      }
      const mod = await loadVodozemac();
      const unsealed = await this.codec.unsealJson<SealedMegolmPayload>(
        row.sealedPickle,
        `ratchet:${recordId}`
      );
      inbound = mod.InboundGroupSession.fromPickle(unsealed.pickle);
      this.inboundGroupSessions.set(recordId, inbound);
    }
    const result = JSON.parse(inbound.decrypt(ciphertext)) as {
      plaintext: string;
      messageIndex: number;
    };
    return result;
  }

  // ==================== VERIFICATION & BACKUP ====================

  async getSafetyNumber(
    localFingerprint: string,
    peerFingerprint: string
  ): Promise<string[]> {
    return computeSafetyNumber(localFingerprint, peerFingerprint);
  }

  async exportBackup(
    payload: unknown,
    passphrase: string,
    iterations?: number
  ): Promise<EncryptedKeyBackupV1> {
    return this.backupDelegate.exportBackup(payload, passphrase, iterations);
  }

  async importBackup<T = unknown>(
    backupInput: string | EncryptedKeyBackupV1,
    passphrase: string
  ): Promise<T> {
    return this.backupDelegate.importBackup<T>(backupInput, passphrase);
  }

  /**
   * Releases all live WASM memory handles and clears in-memory session maps (call on vault lock/wipe).
   */
  disposeMemory(): void {
    if (this.account) {
      this.account.free();
      this.account = null;
    }
    for (const entry of this.olmSessions.values()) {
      entry.session.free();
    }
    this.olmSessions.clear();
    for (const gs of this.outboundGroupSessions.values()) {
      gs.free();
    }
    this.outboundGroupSessions.clear();
    for (const igs of this.inboundGroupSessions.values()) {
      igs.free();
    }
    this.inboundGroupSessions.clear();
    this.pinnedPeers.clear();
  }
}

export const vodozemacRatchetProvider = new VodozemacRatchetAdapter();

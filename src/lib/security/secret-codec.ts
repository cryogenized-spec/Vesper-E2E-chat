import { vesperDb } from '../db/client';
import { cryptoWorkerClient } from '../crypto/worker-client';
import { DEFAULT_KDF_ITERATIONS, MIN_KDF_ITERATIONS } from '../crypto/worker-core';

export const VAULT_INIT_LOCK_NAME = 'vesper-vault-init-v1';
export const VAULT_METADATA_DB_KEY = 'vault-meta-v1';
export const VAULT_METADATA_VERSION = 1;
export const MIN_VAULT_PASSPHRASE_LENGTH = 12;
export const STANDARD_KDF_ITERATIONS = 310_000;
export const HIGH_KDF_ITERATIONS = 600_000;

const VAULT_CANARY_PLAINTEXT = 'VESPER_VAULT_VERIFIER_V1';
const VAULT_META_AAD = 'VESPER_VAULT_META_AAD_V1';
const VAULT_RECORD_PREFIX = 'vlt1.';

export type VaultMetadataV1 = {
  version: 1;
  kdf: 'PBKDF2-SHA256';
  iterations: number;
  saltBase64: string;
  verifierIvBase64: string;
  verifierCiphertextBase64: string;
  createdAt: number;
  updatedAt: number;
};

export interface VaultMetadataStore {
  get(): Promise<VaultMetadataV1 | null>;
  set(meta: VaultMetadataV1): Promise<void>;
  delete(): Promise<void>;
}

export class VaultLockedError extends Error {
  constructor(message = 'Vault is locked. Unlock with your passphrase first.') {
    super(message);
    this.name = 'VaultLockedError';
  }
}

export class VaultAuthError extends Error {
  constructor(message = 'Incorrect vault passphrase or corrupted vault metadata.') {
    super(message);
    this.name = 'VaultAuthError';
  }
}

export class StaleUnlockError extends Error {
  constructor(message = 'Vault unlock superseded by a newer lock or unlock request.') {
    super(message);
    this.name = 'StaleUnlockError';
  }
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(input: string): Uint8Array {
  if (!input || !/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new Error('Invalid base64url encoding.');
  }
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  const binary = atob(padded + '='.repeat(padLen));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable.');
  }
  return subtle;
}

function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

function toArrayBuffer(view: Uint8Array): ArrayBuffer {
  return view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength) as ArrayBuffer;
}

/**
 * Serialize async critical sections using Web Locks (`navigator.locks`) when available,
 * with a deterministic in-process promise queue mutex for headless/Node test runtimes.
 */
let fallbackLockTail: Promise<void> = Promise.resolve();

async function withVaultInitLock<T>(fn: () => Promise<T>): Promise<T> {
  const locks = (globalThis as { navigator?: { locks?: LockManager } }).navigator?.locks;
  if (locks && typeof locks.request === 'function') {
    return locks.request(VAULT_INIT_LOCK_NAME, { mode: 'exclusive' }, () => fn());
  }

  let release!: () => void;
  const prev = fallbackLockTail;
  fallbackLockTail = new Promise<void>((resolve) => {
    release = resolve;
  });
  await prev;
  try {
    return await fn();
  } finally {
    release();
  }
}

export class DexieVaultMetadataStore implements VaultMetadataStore {
  async get(): Promise<VaultMetadataV1 | null> {
    const row = await vesperDb.settings.get(VAULT_METADATA_DB_KEY);
    if (!row) return null;
    const parsed = JSON.parse(row.value) as VaultMetadataV1;
    if (parsed.version !== VAULT_METADATA_VERSION || parsed.kdf !== 'PBKDF2-SHA256') {
      throw new Error('Unsupported or corrupted vault metadata format.');
    }
    return parsed;
  }

  async set(meta: VaultMetadataV1): Promise<void> {
    await vesperDb.settings.put({
      key: VAULT_METADATA_DB_KEY,
      value: JSON.stringify(meta),
      updatedAt: Date.now(),
    });
  }

  async delete(): Promise<void> {
    await vesperDb.settings.delete(VAULT_METADATA_DB_KEY);
  }
}

export class MemoryVaultMetadataStore implements VaultMetadataStore {
  private meta: VaultMetadataV1 | null = null;
  async get(): Promise<VaultMetadataV1 | null> {
    return this.meta ? { ...this.meta } : null;
  }
  async set(meta: VaultMetadataV1): Promise<void> {
    this.meta = { ...meta };
  }
  async delete(): Promise<void> {
    this.meta = null;
  }
}

export type KeyDeriverFn = (
  passphrase: string,
  salt: Uint8Array,
  iterations: number
) => Promise<CryptoKey>;

export class SecretCodec {
  private activeKey: CryptoKey | null = null;
  private activeMeta: VaultMetadataV1 | null = null;
  private unlockGeneration = 0;
  private readonly store: VaultMetadataStore;
  private readonly deriveKeyFn: KeyDeriverFn;

  constructor(
    store: VaultMetadataStore = new DexieVaultMetadataStore(),
    deriveKeyFn: KeyDeriverFn = (pass, salt, iters) =>
      cryptoWorkerClient.deriveVaultKey(pass, salt, iters)
  ) {
    this.store = store;
    this.deriveKeyFn = deriveKeyFn;
  }

  isUnlocked(): boolean {
    return this.activeKey !== null;
  }

  getGeneration(): number {
    return this.unlockGeneration;
  }

  getActiveMetadata(): VaultMetadataV1 | null {
    return this.activeMeta ? { ...this.activeMeta } : null;
  }

  async hasVault(): Promise<boolean> {
    const meta = await this.store.get();
    return meta !== null;
  }

  async getMetadata(): Promise<VaultMetadataV1 | null> {
    return this.store.get();
  }

  lock(): void {
    this.unlockGeneration += 1;
    this.activeKey = null;
  }

  private validatePassphrase(passphrase: string): void {
    if (typeof passphrase !== 'string' || passphrase.length < MIN_VAULT_PASSPHRASE_LENGTH) {
      throw new Error(
        `Vault passphrase must be at least ${MIN_VAULT_PASSPHRASE_LENGTH} characters.`
      );
    }
  }

  private validateIterations(iterations: number): void {
    if (!Number.isInteger(iterations) || iterations < MIN_KDF_ITERATIONS) {
      throw new Error(
        `PBKDF2 iterations must be at least ${MIN_KDF_ITERATIONS}; received ${iterations}.`
      );
    }
  }

  /**
   * Initialize a new encrypted vault. Serialized via Web Locks (`vesper-vault-init-v1`).
   * Refuses to overwrite an existing vault metadata record.
   */
  async initializeVault(
    passphrase: string,
    iterations: number = DEFAULT_KDF_ITERATIONS
  ): Promise<VaultMetadataV1> {
    this.validatePassphrase(passphrase);
    this.validateIterations(iterations);

    const myGeneration = ++this.unlockGeneration;

    return withVaultInitLock(async () => {
      const existing = await this.store.get();
      if (existing) {
        throw new Error(
          'An encrypted vault already exists. Unlock it or wipe local data before initializing a new vault.'
        );
      }

      const salt = randomBytes(32);
      const key = await this.deriveKeyFn(passphrase, salt, iterations);

      if (key.extractable) {
        throw new Error('Vault AES-256-GCM key must be non-extractable.');
      }

      if (myGeneration !== this.unlockGeneration) {
        throw new StaleUnlockError();
      }

      const verifierIv = randomBytes(12);
      const verifierCipher = await getSubtle().encrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(verifierIv),
          tagLength: 128,
          additionalData: toArrayBuffer(new TextEncoder().encode(VAULT_META_AAD)),
        },
        key,
        toArrayBuffer(new TextEncoder().encode(VAULT_CANARY_PLAINTEXT))
      );

      if (myGeneration !== this.unlockGeneration) {
        throw new StaleUnlockError();
      }

      const now = Date.now();
      const meta: VaultMetadataV1 = {
        version: VAULT_METADATA_VERSION,
        kdf: 'PBKDF2-SHA256',
        iterations,
        saltBase64: bytesToBase64Url(salt),
        verifierIvBase64: bytesToBase64Url(verifierIv),
        verifierCiphertextBase64: bytesToBase64Url(new Uint8Array(verifierCipher)),
        createdAt: now,
        updatedAt: now,
      };

      await this.store.set(meta);
      this.activeKey = key;
      this.activeMeta = meta;
      return meta;
    });
  }

  /**
   * Unlock an existing encrypted vault with passphrase verification.
   * Invalidates any superseded in-flight unlocks via `unlockGeneration`.
   * Never overwrites stored vault metadata on failure.
   */
  async unlockVault(passphrase: string): Promise<VaultMetadataV1> {
    if (typeof passphrase !== 'string' || passphrase.length === 0) {
      throw new VaultAuthError('Enter your vault passphrase to unlock.');
    }

    const myGeneration = ++this.unlockGeneration;

    const meta = await this.store.get();
    if (!meta) {
      throw new Error('No encrypted vault found. Create a vault passphrase first.');
    }
    this.validateIterations(meta.iterations);

    const salt = base64UrlToBytes(meta.saltBase64);
    const verifierIv = base64UrlToBytes(meta.verifierIvBase64);
    const verifierCiphertext = base64UrlToBytes(meta.verifierCiphertextBase64);

    const key = await this.deriveKeyFn(passphrase, salt, meta.iterations);

    if (myGeneration !== this.unlockGeneration) {
      throw new StaleUnlockError();
    }

    let decryptedBytes: ArrayBuffer;
    try {
      decryptedBytes = await getSubtle().decrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(verifierIv),
          tagLength: 128,
          additionalData: toArrayBuffer(new TextEncoder().encode(VAULT_META_AAD)),
        },
        key,
        toArrayBuffer(verifierCiphertext)
      );
    } catch {
      throw new VaultAuthError('Incorrect vault passphrase.');
    }

    const canary = new TextDecoder().decode(decryptedBytes);
    if (canary !== VAULT_CANARY_PLAINTEXT) {
      throw new VaultAuthError('Vault verifier mismatch.');
    }

    if (myGeneration !== this.unlockGeneration) {
      throw new StaleUnlockError();
    }

    this.activeKey = key;
    this.activeMeta = meta;
    return meta;
  }

  /**
   * Rotate the PBKDF2 iteration count using a fresh salt after verifying the current passphrase.
   * Invokes `reencryptRecords` with the new key before committing new metadata.
   */
  async updateKdfIterations(
    currentPassphrase: string,
    newIterations: number,
    reencryptRecords: (sealWithNewKey: (value: unknown, context: string) => Promise<string>) => Promise<void>
  ): Promise<VaultMetadataV1> {
    this.validatePassphrase(currentPassphrase);
    this.validateIterations(newIterations);

    return withVaultInitLock(async () => {
      // Verify current passphrase first without mutating anything
      await this.unlockVault(currentPassphrase);

      const salt = randomBytes(32);
      const newKey = await this.deriveKeyFn(currentPassphrase, salt, newIterations);
      const verifierIv = randomBytes(12);
      const verifierCipher = await getSubtle().encrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(verifierIv),
          tagLength: 128,
          additionalData: toArrayBuffer(new TextEncoder().encode(VAULT_META_AAD)),
        },
        newKey,
        toArrayBuffer(new TextEncoder().encode(VAULT_CANARY_PLAINTEXT))
      );

      const sealWithNewKey = (value: unknown, context: string) =>
        this.sealJsonWithKey(newKey, value, context);

      await reencryptRecords(sealWithNewKey);

      const prevMeta = await this.store.get();
      const nextMeta: VaultMetadataV1 = {
        version: VAULT_METADATA_VERSION,
        kdf: 'PBKDF2-SHA256',
        iterations: newIterations,
        saltBase64: bytesToBase64Url(salt),
        verifierIvBase64: bytesToBase64Url(verifierIv),
        verifierCiphertextBase64: bytesToBase64Url(new Uint8Array(verifierCipher)),
        createdAt: prevMeta?.createdAt ?? Date.now(),
        updatedAt: Date.now(),
      };

      await this.store.set(nextMeta);
      this.activeKey = newKey;
      this.activeMeta = nextMeta;
      return nextMeta;
    });
  }

  private async sealJsonWithKey(
    key: CryptoKey,
    value: unknown,
    context: string
  ): Promise<string> {
    if (!context.trim()) {
      throw new Error('Vault seal context is required.');
    }
    const iv = randomBytes(12);
    const plaintext = new TextEncoder().encode(JSON.stringify(value));
    const aad = new TextEncoder().encode(`VESPER_VAULT_RECORD_V1:${context}`);
    const cipherBuf = await getSubtle().encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        tagLength: 128,
        additionalData: toArrayBuffer(aad),
      },
      key,
      toArrayBuffer(plaintext)
    );

    const combined = new Uint8Array(12 + cipherBuf.byteLength);
    combined.set(iv, 0);
    combined.set(new Uint8Array(cipherBuf), 12);
    return `${VAULT_RECORD_PREFIX}${bytesToBase64Url(combined)}`;
  }

  async sealJson(value: unknown, context: string): Promise<string> {
    if (!this.activeKey) {
      throw new VaultLockedError();
    }
    return this.sealJsonWithKey(this.activeKey, value, context);
  }

  async unsealJson<T>(envelope: string, context: string): Promise<T> {
    if (!this.activeKey) {
      throw new VaultLockedError();
    }
    if (typeof envelope !== 'string' || !envelope.startsWith(VAULT_RECORD_PREFIX)) {
      throw new Error(`Invalid vault record envelope for context "${context}".`);
    }
    const combined = base64UrlToBytes(envelope.slice(VAULT_RECORD_PREFIX.length));
    if (combined.byteLength < 28) {
      throw new Error(`Truncated vault record envelope for context "${context}".`);
    }
    const iv = combined.slice(0, 12);
    const ciphertext = combined.slice(12);
    const aad = new TextEncoder().encode(`VESPER_VAULT_RECORD_V1:${context}`);

    let plainBuf: ArrayBuffer;
    try {
      plainBuf = await getSubtle().decrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(iv),
          tagLength: 128,
          additionalData: toArrayBuffer(aad),
        },
        this.activeKey,
        toArrayBuffer(ciphertext)
      );
    } catch {
      throw new Error(`Failed to authenticate or decrypt vault record "${context}".`);
    }
    return JSON.parse(new TextDecoder().decode(plainBuf)) as T;
  }

  async sealBytes(bytes: Uint8Array, context: string): Promise<string> {
    return this.sealJson({ b64: bytesToBase64Url(bytes) }, context);
  }

  async unsealBytes(envelope: string, context: string): Promise<Uint8Array> {
    const parsed = await this.unsealJson<{ b64: string }>(envelope, context);
    if (!parsed || typeof parsed.b64 !== 'string') {
      throw new Error(`Corrupted sealed binary payload for "${context}".`);
    }
    return base64UrlToBytes(parsed.b64);
  }

  async resetMetadata(): Promise<void> {
    this.lock();
    this.activeMeta = null;
    await this.store.delete();
  }
}

/**
 * Non-cryptographic UI Privacy Lock PIN helper.
 * Stores a salted SHA-256 hash solely to avoid keeping a 4-digit UI cover PIN in plaintext.
 * This NEVER protects cryptographic keys or encrypted IndexedDB data.
 */
export async function hashUiPrivacyPin(pin: string): Promise<string> {
  if (!/^\d{4}$/.test(pin)) {
    throw new Error('Quick UI lock PIN must be exactly 4 digits.');
  }
  const salt = randomBytes(16);
  const input = new TextEncoder().encode(`VESPER_UI_COVER_PIN_V1:${bytesToBase64Url(salt)}:${pin}`);
  const digest = await getSubtle().digest('SHA-256', toArrayBuffer(input));
  return `${bytesToBase64Url(salt)}.${bytesToBase64Url(new Uint8Array(digest))}`;
}

export async function verifyUiPrivacyPin(pin: string, storedHash: string): Promise<boolean> {
  if (!/^\d{4}$/.test(pin) || !storedHash.includes('.')) return false;
  const [saltPart, expectedDigest] = storedHash.split('.');
  if (!saltPart || !expectedDigest) return false;
  const input = new TextEncoder().encode(`VESPER_UI_COVER_PIN_V1:${saltPart}:${pin}`);
  const digest = await getSubtle().digest('SHA-256', toArrayBuffer(input));
  const actual = bytesToBase64Url(new Uint8Array(digest));
  if (actual.length !== expectedDigest.length) return false;
  let diff = 0;
  for (let i = 0; i < actual.length; i++) {
    diff |= actual.charCodeAt(i) ^ expectedDigest.charCodeAt(i);
  }
  return diff === 0;
}

export const secretCodec = new SecretCodec();

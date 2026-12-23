import {
  getOrCreateDeviceIdentity,
  toPublicDeviceIdentity,
  type DeviceIdentityPublic,
  type DeviceIdentityStoreAdapter,
} from '../identity/device-identity';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  MIN_VAULT_PASSPHRASE_LENGTH,
} from '../security/secret-codec';
import { cryptoWorkerClient } from './worker-client';
import { DEFAULT_KDF_ITERATIONS, MIN_KDF_ITERATIONS } from './worker-core';
import type {
  CryptoProvider,
  DecryptTextParams,
  EncryptedKeyBackupV1,
  EncryptTextParams,
} from './provider';

export const STATIC_PROTOCOL_ID = 'vesper-static-hkdf-aesgcm-v1';
export const STATIC_SECURITY_TIER = 'static-invite-key' as const;
export const STATIC_SECURITY_SUMMARY =
  'Static AES-256-GCM — Forward secrecy pending audited ratchet upgrade';

export const MESSAGE_ENVELOPE_PREFIX = 'venc1.';
export const MESSAGE_AAD_DOMAIN = 'VESPER_V1';
export const MIN_MESSAGE_LENGTH = 1;
export const MAX_MESSAGE_LENGTH = 3000;

const HKDF_SALT_BYTES = new TextEncoder().encode('VESPER_HKDF_SALT_V1');
const BACKUP_AAD_BYTES = new TextEncoder().encode('VESPER_KEY_BACKUP_V1');

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable.');
  }
  return subtle;
}

function toArrayBuffer(view: Uint8Array): ArrayBuffer {
  return view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength) as ArrayBuffer;
}

function assertSessionKey(sessionKey: Uint8Array): void {
  if (!(sessionKey instanceof Uint8Array) || sessionKey.byteLength !== 32) {
    throw new Error('Session key must be a 32-byte Uint8Array.');
  }
}

function assertContextId(value: string, label: string): void {
  if (typeof value !== 'string' || value.trim().length === 0 || value.length > 256) {
    throw new Error(`Invalid ${label} for authenticated encryption context.`);
  }
}

/**
 * Canonical length-prefixed AAD encoding of `["VESPER_V1", threadId, clientId]`.
 * Prevents ambiguity or field-boundary collisions across AAD fields.
 */
export function buildMessageAad(threadId: string, clientId: string): Uint8Array {
  assertContextId(threadId, 'threadId');
  assertContextId(clientId, 'clientId');
  const fields = [MESSAGE_AAD_DOMAIN, threadId, clientId];
  const encoded = fields.map((f) => new TextEncoder().encode(f));
  const totalBytes = encoded.reduce((sum, arr) => sum + 4 + arr.byteLength, 0);
  const out = new Uint8Array(totalBytes);
  const view = new DataView(out.buffer);
  let offset = 0;
  for (const field of encoded) {
    view.setUint32(offset, field.byteLength, false);
    offset += 4;
    out.set(field, offset);
    offset += field.byteLength;
  }
  return out;
}

async function deriveThreadAesKey(
  sessionKey: Uint8Array,
  threadId: string
): Promise<CryptoKey> {
  assertSessionKey(sessionKey);
  assertContextId(threadId, 'threadId');

  const subtle = getSubtle();
  const baseKey = await subtle.importKey(
    'raw',
    toArrayBuffer(sessionKey),
    { name: 'HKDF' },
    false,
    ['deriveKey']
  );
  const info = new TextEncoder().encode(`${STATIC_PROTOCOL_ID}:${threadId}`);

  return subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toArrayBuffer(HKDF_SALT_BYTES),
      info: toArrayBuffer(info),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Compute deterministic SHA-256 12x5-digit (60-digit) safety number from both peers'
 * sorted canonical identity fingerprints.
 */
export async function computeSafetyNumber(
  localFingerprint: string,
  peerFingerprint: string
): Promise<string[]> {
  const cleanA = localFingerprint.replace(/[^A-Fa-f0-9]/g, '').toUpperCase();
  const cleanB = peerFingerprint.replace(/[^A-Fa-f0-9]/g, '').toUpperCase();
  if (cleanA.length < 16 || cleanB.length < 16) {
    throw new Error('Both identity fingerprints must contain at least 16 hex characters.');
  }

  // Canonical order so both peers always derive the exact same 60-digit safety number
  const sorted = [cleanA, cleanB].sort();
  const subtle = getSubtle();

  // Derive 64 bytes via two domain-separated SHA-256 rounds for unbiased 12 x 5-digit blocks
  const seedA = new TextEncoder().encode(`VESPER_SAFETY_NUMBER_V1:0:${sorted[0]}:${sorted[1]}`);
  const seedB = new TextEncoder().encode(`VESPER_SAFETY_NUMBER_V1:1:${sorted[0]}:${sorted[1]}`);
  const [hashA, hashB] = await Promise.all([
    subtle.digest('SHA-256', toArrayBuffer(seedA)),
    subtle.digest('SHA-256', toArrayBuffer(seedB)),
  ]);

  const bytes = new Uint8Array(64);
  bytes.set(new Uint8Array(hashA), 0);
  bytes.set(new Uint8Array(hashB), 32);

  const view = new DataView(bytes.buffer);
  const blocks: string[] = [];
  for (let i = 0; i < 12; i++) {
    const val = view.getUint32(i * 4, false) % 100000;
    blocks.push(String(val).padStart(5, '0'));
  }
  return blocks;
}

async function computeBackupIntegrityHash(
  backup: Omit<EncryptedKeyBackupV1, 'sha256'>
): Promise<string> {
  const canonical = JSON.stringify({
    format: backup.format,
    version: backup.version,
    protocolId: backup.protocolId,
    exportedAt: backup.exportedAt,
    kdf: backup.kdf,
    cipher: backup.cipher,
    ciphertext: backup.ciphertext,
  });
  const digest = await getSubtle().digest(
    'SHA-256',
    toArrayBuffer(new TextEncoder().encode(canonical))
  );
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

export class WebCryptoStaticAdapter implements CryptoProvider {
  readonly protocolId = STATIC_PROTOCOL_ID;
  readonly securityTier = STATIC_SECURITY_TIER;
  readonly securitySummary = STATIC_SECURITY_SUMMARY;

  private readonly identityStore: DeviceIdentityStoreAdapter | undefined;

  constructor(options?: { identityStore?: DeviceIdentityStoreAdapter }) {
    this.identityStore = options?.identityStore;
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

    const aesKey = await deriveThreadAesKey(params.sessionKey, params.threadId);
    const aad = buildMessageAad(params.threadId, params.clientId);
    const iv = new Uint8Array(12);
    globalThis.crypto.getRandomValues(iv);

    const plaintextBytes = new TextEncoder().encode(params.plaintext);
    const cipherBuf = await getSubtle().encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        tagLength: 128,
        additionalData: toArrayBuffer(aad),
      },
      aesKey,
      toArrayBuffer(plaintextBytes)
    );

    const combined = new Uint8Array(12 + cipherBuf.byteLength);
    combined.set(iv, 0);
    combined.set(new Uint8Array(cipherBuf), 12);
    return `${MESSAGE_ENVELOPE_PREFIX}${bytesToBase64Url(combined)}`;
  }

  async decryptText(params: DecryptTextParams): Promise<string> {
    if (
      typeof params.envelope !== 'string' ||
      !params.envelope.startsWith(MESSAGE_ENVELOPE_PREFIX)
    ) {
      throw new Error('Invalid ciphertext envelope prefix; expected venc1.');
    }

    const encodedBody = params.envelope.slice(MESSAGE_ENVELOPE_PREFIX.length);
    const combined = base64UrlToBytes(encodedBody);
    // 12-byte IV + 16-byte GCM tag minimum
    if (combined.byteLength < 28) {
      throw new Error('Truncated venc1 ciphertext envelope.');
    }

    const iv = combined.slice(0, 12);
    const ciphertext = combined.slice(12);
    const aesKey = await deriveThreadAesKey(params.sessionKey, params.threadId);
    const aad = buildMessageAad(params.threadId, params.clientId);

    let plainBuf: ArrayBuffer;
    try {
      plainBuf = await getSubtle().decrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(iv),
          tagLength: 128,
          additionalData: toArrayBuffer(aad),
        },
        aesKey,
        toArrayBuffer(ciphertext)
      );
    } catch {
      throw new Error(
        'Message decryption failed: invalid session key, tampered ciphertext, or AAD mismatch.'
      );
    }

    const plaintext = new TextDecoder('utf-8', { fatal: true }).decode(plainBuf);
    if (
      plaintext.length < MIN_MESSAGE_LENGTH ||
      plaintext.length > MAX_MESSAGE_LENGTH
    ) {
      throw new Error('Decrypted message violated allowed length bounds (1–3000 chars).');
    }
    return plaintext;
  }

  async getSafetyNumber(
    localFingerprint: string,
    peerFingerprint: string
  ): Promise<string[]> {
    return computeSafetyNumber(localFingerprint, peerFingerprint);
  }

  async exportBackup(
    payload: unknown,
    passphrase: string,
    iterations: number = DEFAULT_KDF_ITERATIONS
  ): Promise<EncryptedKeyBackupV1> {
    if (typeof passphrase !== 'string' || passphrase.length < MIN_VAULT_PASSPHRASE_LENGTH) {
      throw new Error(
        `Backup passphrase must be at least ${MIN_VAULT_PASSPHRASE_LENGTH} characters.`
      );
    }
    if (!Number.isInteger(iterations) || iterations < MIN_KDF_ITERATIONS) {
      throw new Error(`Backup KDF iterations must be >= ${MIN_KDF_ITERATIONS}.`);
    }

    const salt = new Uint8Array(32);
    const iv = new Uint8Array(12);
    globalThis.crypto.getRandomValues(salt);
    globalThis.crypto.getRandomValues(iv);

    const plaintext = new TextEncoder().encode(JSON.stringify(payload));
    const ciphertextBytes = await cryptoWorkerClient.pbkdf2Encrypt({
      passphrase,
      salt,
      iterations,
      iv,
      plaintext,
      aad: BACKUP_AAD_BYTES,
    });

    const partial: Omit<EncryptedKeyBackupV1, 'sha256'> = {
      format: 'vesper-encrypted-keybackup',
      version: 1,
      protocolId: this.protocolId,
      exportedAt: new Date().toISOString(),
      kdf: {
        algorithm: 'PBKDF2-SHA256',
        iterations,
        salt: bytesToBase64Url(salt),
      },
      cipher: {
        algorithm: 'AES-256-GCM',
        iv: bytesToBase64Url(iv),
        tagBits: 128,
      },
      ciphertext: bytesToBase64Url(ciphertextBytes),
    };

    const sha256 = await computeBackupIntegrityHash(partial);
    return { ...partial, sha256 };
  }

  async importBackup<T = unknown>(
    backupInput: string | EncryptedKeyBackupV1,
    passphrase: string
  ): Promise<T> {
    if (typeof passphrase !== 'string' || passphrase.length < MIN_VAULT_PASSPHRASE_LENGTH) {
      throw new Error(
        `Backup passphrase must be at least ${MIN_VAULT_PASSPHRASE_LENGTH} characters.`
      );
    }

    let parsed: EncryptedKeyBackupV1;
    if (typeof backupInput === 'string') {
      try {
        parsed = JSON.parse(backupInput) as EncryptedKeyBackupV1;
      } catch {
        throw new Error('Invalid .vesperkey file: malformed JSON envelope.');
      }
    } else {
      parsed = backupInput;
    }

    if (
      !parsed ||
      parsed.format !== 'vesper-encrypted-keybackup' ||
      parsed.version !== 1 ||
      parsed.kdf?.algorithm !== 'PBKDF2-SHA256' ||
      parsed.cipher?.algorithm !== 'AES-256-GCM' ||
      parsed.cipher?.tagBits !== 128 ||
      typeof parsed.ciphertext !== 'string' ||
      typeof parsed.sha256 !== 'string'
    ) {
      throw new Error(
        'Rejected backup file: only encrypted vesper-encrypted-keybackup v1 archives are supported.'
      );
    }

    if (
      !Number.isInteger(parsed.kdf.iterations) ||
      parsed.kdf.iterations < MIN_KDF_ITERATIONS
    ) {
      throw new Error(
        `Rejected backup file: KDF iterations below minimum (${MIN_KDF_ITERATIONS}).`
      );
    }

    const { sha256, ...rest } = parsed;
    const expectedHash = await computeBackupIntegrityHash(rest);
    if (expectedHash !== sha256.toUpperCase()) {
      throw new Error('Rejected backup file: SHA-256 integrity checksum mismatch.');
    }

    const salt = base64UrlToBytes(parsed.kdf.salt);
    const iv = base64UrlToBytes(parsed.cipher.iv);
    const ciphertext = base64UrlToBytes(parsed.ciphertext);

    let plainBytes: Uint8Array;
    try {
      plainBytes = await cryptoWorkerClient.pbkdf2Decrypt({
        passphrase,
        salt,
        iterations: parsed.kdf.iterations,
        iv,
        ciphertext,
        aad: BACKUP_AAD_BYTES,
      });
    } catch {
      throw new Error('Failed to decrypt backup: incorrect passphrase or tampered ciphertext.');
    }

    try {
      return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plainBytes)) as T;
    } catch {
      throw new Error('Decrypted backup payload is corrupted.');
    }
  }
}

export const defaultCryptoProvider: CryptoProvider = new WebCryptoStaticAdapter();

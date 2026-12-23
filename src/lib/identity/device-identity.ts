export const DEVICE_IDENTITY_DB_NAME = 'vesper-device-id-v1';
export const DEVICE_IDENTITY_STORE_NAME = 'identity';
export const DEVICE_IDENTITY_PRIMARY_KEY = 'primary';

export const DEVICE_FINGERPRINT_DOMAIN_TAG = 'VESPER_DEVICE_V1';
export const DEVICE_PROOF_DOMAIN_TAG = 'VESPER_DEVICE_PROOF_V1';

export type StoredDeviceIdentityRecord = {
  id: string;
  keyPair: CryptoKeyPair;
  publicKeySpki: Uint8Array;
  fingerprintHex: string;
  fingerprintFormatted: string;
  createdAt: number;
};

export type DeviceIdentityPublic = {
  deviceId: string;
  publicKeySpki: Uint8Array;
  fingerprintHex: string;
  fingerprintFormatted: string;
  createdAt: number;
};

export interface DeviceIdentityStoreAdapter {
  getPrimary(): Promise<StoredDeviceIdentityRecord | undefined>;
  storeOnce(record: StoredDeviceIdentityRecord): Promise<StoredDeviceIdentityRecord>;
  wipe(): Promise<void>;
}

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable in this environment.');
  }
  return subtle;
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, a) => sum + a.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.byteLength;
  }
  return out;
}

function bytesToHexUpper(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

export function formatDeviceFingerprint(hex64: string): string {
  const clean = hex64.replace(/[^A-Fa-f0-9]/g, '').toUpperCase();
  if (clean.length < 16) {
    throw new Error('Device fingerprint hex must contain at least 16 hex characters.');
  }
  return clean.slice(0, 16).match(/.{1,4}/g)!.join(' · ');
}

/**
 * Compute SHA-256 fingerprint over domain tag `VESPER_DEVICE_V1` + raw SPKI public key bytes.
 */
export async function computeDeviceFingerprint(publicKeySpki: Uint8Array): Promise<{
  hex: string;
  formatted: string;
}> {
  if (!(publicKeySpki instanceof Uint8Array) || publicKeySpki.byteLength < 32) {
    throw new Error('Invalid SPKI public key bytes for device fingerprint computation.');
  }
  const tagBytes = new TextEncoder().encode(`${DEVICE_FINGERPRINT_DOMAIN_TAG}:`);
  const payload = concatBytes(tagBytes, publicKeySpki);
  const digest = await getSubtle().digest('SHA-256', payload.buffer as ArrayBuffer);
  const hex = bytesToHexUpper(new Uint8Array(digest));
  return {
    hex,
    formatted: formatDeviceFingerprint(hex),
  };
}

/**
 * Generate a non-extractable ECDSA P-256 device signing keypair.
 */
export async function generateNonExtractableDeviceKeyPair(): Promise<StoredDeviceIdentityRecord> {
  const subtle = getSubtle();
  const keyPair = await subtle.generateKey(
    {
      name: 'ECDSA',
      namedCurve: 'P-256',
    },
    false, // Non-extractable private key
    ['sign', 'verify']
  );

  if (keyPair.privateKey.extractable) {
    throw new Error('Security invariant violated: device private key must be non-extractable.');
  }

  const spkiBuffer = await subtle.exportKey('spki', keyPair.publicKey);
  const publicKeySpki = new Uint8Array(spkiBuffer);
  const { hex, formatted } = await computeDeviceFingerprint(publicKeySpki);

  return {
    id: `dev-${hex.slice(0, 12).toLowerCase()}`,
    keyPair,
    publicKeySpki,
    fingerprintHex: hex,
    fingerprintFormatted: formatted,
    createdAt: Date.now(),
  };
}

function buildProofPayload(challenge: string, fingerprintHex: string): Uint8Array {
  const normalizedChallenge = challenge.trim();
  if (!normalizedChallenge) {
    throw new Error('Device proof challenge cannot be empty.');
  }
  return new TextEncoder().encode(
    `${DEVICE_PROOF_DOMAIN_TAG}:${fingerprintHex}:${normalizedChallenge}`
  );
}

/**
 * Sign a domain-separated challenge using the non-extractable ECDSA P-256 device key.
 */
export async function signDeviceProof(
  record: StoredDeviceIdentityRecord,
  challenge: string
): Promise<Uint8Array> {
  const payload = buildProofPayload(challenge, record.fingerprintHex);
  const sig = await getSubtle().sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    record.keyPair.privateKey,
    payload.buffer as ArrayBuffer
  );
  return new Uint8Array(sig);
}

/**
 * Verify a domain-separated device proof signature against exported SPKI public key bytes.
 */
export async function verifyDeviceProof(
  publicKeySpki: Uint8Array,
  challenge: string,
  signature: Uint8Array
): Promise<boolean> {
  const { hex } = await computeDeviceFingerprint(publicKeySpki);
  const payload = buildProofPayload(challenge, hex);
  const pubKey = await getSubtle().importKey(
    'spki',
    publicKeySpki.buffer.slice(
      publicKeySpki.byteOffset,
      publicKeySpki.byteOffset + publicKeySpki.byteLength
    ) as ArrayBuffer,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify']
  );
  return getSubtle().verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    pubKey,
    signature.buffer.slice(
      signature.byteOffset,
      signature.byteOffset + signature.byteLength
    ) as ArrayBuffer,
    payload.buffer as ArrayBuffer
  );
}

function openDeviceIdentityDb(): Promise<IDBDatabase> {
  if (typeof indexedDB === 'undefined') {
    return Promise.reject(new Error('IndexedDB is unavailable in this environment.'));
  }
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DEVICE_IDENTITY_DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(DEVICE_IDENTITY_STORE_NAME)) {
        db.createObjectStore(DEVICE_IDENTITY_STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () =>
      reject(req.error ?? new Error('Failed to open vesper-device-id-v1 IndexedDB.'));
  });
}

export class IndexedDbDeviceIdentityStore implements DeviceIdentityStoreAdapter {
  async getPrimary(): Promise<StoredDeviceIdentityRecord | undefined> {
    const db = await openDeviceIdentityDb();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(DEVICE_IDENTITY_STORE_NAME, 'readonly');
        const store = tx.objectStore(DEVICE_IDENTITY_STORE_NAME);
        const req = store.get(DEVICE_IDENTITY_PRIMARY_KEY);
        req.onsuccess = () => resolve(req.result as StoredDeviceIdentityRecord | undefined);
        req.onerror = () => reject(req.error ?? new Error('Failed to read device identity.'));
      });
    } finally {
      db.close();
    }
  }

  /**
   * Atomic write-once storage: uses IDB `add` inside a single readwrite transaction
   * and returns the pre-existing record on key collision instead of overwriting.
   */
  async storeOnce(record: StoredDeviceIdentityRecord): Promise<StoredDeviceIdentityRecord> {
    const db = await openDeviceIdentityDb();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(DEVICE_IDENTITY_STORE_NAME, 'readwrite');
        const store = tx.objectStore(DEVICE_IDENTITY_STORE_NAME);
        const getReq = store.get(DEVICE_IDENTITY_PRIMARY_KEY);

        getReq.onsuccess = () => {
          const existing = getReq.result as StoredDeviceIdentityRecord | undefined;
          if (existing) {
            resolve(existing);
            return;
          }
          const addReq = store.add(record, DEVICE_IDENTITY_PRIMARY_KEY);
          addReq.onsuccess = () => resolve(record);
          addReq.onerror = () => {
            if (addReq.error?.name === 'ConstraintError') {
              const fallbackReq = store.get(DEVICE_IDENTITY_PRIMARY_KEY);
              fallbackReq.onsuccess = () => {
                if (fallbackReq.result) {
                  resolve(fallbackReq.result as StoredDeviceIdentityRecord);
                } else {
                  reject(new Error('Device identity storeOnce constraint race failed.'));
                }
              };
              fallbackReq.onerror = () => reject(fallbackReq.error);
            } else {
              reject(addReq.error ?? new Error('Failed to persist device identity.'));
            }
          };
        };
        getReq.onerror = () => reject(getReq.error ?? new Error('Failed to query device identity.'));
      });
    } finally {
      db.close();
    }
  }

  async wipe(): Promise<void> {
    if (typeof indexedDB === 'undefined') return;
    await new Promise<void>((resolve, reject) => {
      const req = indexedDB.deleteDatabase(DEVICE_IDENTITY_DB_NAME);
      req.onsuccess = () => resolve();
      req.onerror = () =>
        reject(req.error ?? new Error('Failed to wipe vesper-device-id-v1 database.'));
      req.onblocked = () => resolve();
    });
  }
}

export class MemoryDeviceIdentityStore implements DeviceIdentityStoreAdapter {
  private record: StoredDeviceIdentityRecord | undefined;

  async getPrimary(): Promise<StoredDeviceIdentityRecord | undefined> {
    return this.record;
  }

  async storeOnce(record: StoredDeviceIdentityRecord): Promise<StoredDeviceIdentityRecord> {
    if (this.record) return this.record;
    this.record = record;
    return this.record;
  }

  async wipe(): Promise<void> {
    this.record = undefined;
  }
}

let cachedRecord: StoredDeviceIdentityRecord | null = null;
const defaultBrowserStore = new IndexedDbDeviceIdentityStore();

export async function getOrCreateDeviceIdentity(
  store: DeviceIdentityStoreAdapter = defaultBrowserStore
): Promise<StoredDeviceIdentityRecord> {
  if (store === defaultBrowserStore && cachedRecord) {
    return cachedRecord;
  }

  const existing = await store.getPrimary();
  if (existing) {
    // Verify stored fingerprint matches SPKI public key integrity
    const recomputed = await computeDeviceFingerprint(new Uint8Array(existing.publicKeySpki));
    if (recomputed.hex !== existing.fingerprintHex) {
      throw new Error(
        'Stored device identity fingerprint mismatch; refusing to overwrite corrupted key store.'
      );
    }
    if (store === defaultBrowserStore) {
      cachedRecord = existing;
    }
    return existing;
  }

  const fresh = await generateNonExtractableDeviceKeyPair();
  const committed = await store.storeOnce(fresh);
  if (store === defaultBrowserStore) {
    cachedRecord = committed;
  }
  return committed;
}

export function toPublicDeviceIdentity(
  record: StoredDeviceIdentityRecord
): DeviceIdentityPublic {
  return {
    deviceId: record.id,
    publicKeySpki: new Uint8Array(record.publicKeySpki),
    fingerprintHex: record.fingerprintHex,
    fingerprintFormatted: record.fingerprintFormatted,
    createdAt: record.createdAt,
  };
}

export async function wipeDeviceIdentityStore(
  store: DeviceIdentityStoreAdapter = defaultBrowserStore
): Promise<void> {
  cachedRecord = null;
  await store.wipe();
}

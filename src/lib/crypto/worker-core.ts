export const MIN_KDF_ITERATIONS = 310_000;
export const DEFAULT_KDF_ITERATIONS = 600_000;

export type BatchAesItem = {
  id: string;
  iv: ArrayBuffer;
  data: ArrayBuffer;
  aad?: ArrayBuffer;
};

export type BatchAesResult = {
  id: string;
  data: ArrayBuffer;
};

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable.');
  }
  return subtle;
}

function assertSaltBytes(salt: ArrayBuffer | Uint8Array): Uint8Array {
  const bytes = salt instanceof Uint8Array ? salt : new Uint8Array(salt);
  if (bytes.byteLength < 16) {
    throw new Error('Salt must be at least 16 raw random bytes.');
  }
  return bytes;
}

function assertIterations(iterations: number): void {
  if (!Number.isInteger(iterations) || iterations < MIN_KDF_ITERATIONS) {
    throw new Error(
      `PBKDF2 iterations must be an integer >= ${MIN_KDF_ITERATIONS}; received ${iterations}.`
    );
  }
}

function toArrayBuffer(view: Uint8Array): ArrayBuffer {
  return view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength) as ArrayBuffer;
}

/**
 * Derive a non-extractable AES-256-GCM CryptoKey from a passphrase and raw binary salt.
 * Note: `salt` is passed strictly as raw binary bytes (never encoded via TextEncoder).
 */
export async function derivePbkdf2AesGcmKey(
  passphrase: string,
  salt: ArrayBuffer | Uint8Array,
  iterations: number
): Promise<CryptoKey> {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new Error('Passphrase is required for PBKDF2 key derivation.');
  }
  assertIterations(iterations);
  const saltBytes = assertSaltBytes(salt);
  const subtle = getSubtle();

  const keyMaterial = await subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: toArrayBuffer(saltBytes),
      iterations,
      hash: 'SHA-256',
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false, // Non-extractable
    ['encrypt', 'decrypt']
  );
}

export async function pbkdf2AesGcmEncrypt(params: {
  passphrase: string;
  salt: ArrayBuffer;
  iterations: number;
  iv: ArrayBuffer;
  plaintext: ArrayBuffer;
  aad?: ArrayBuffer;
}): Promise<ArrayBuffer> {
  const ivBytes = new Uint8Array(params.iv);
  if (ivBytes.byteLength !== 12) {
    throw new Error('AES-256-GCM IV must be exactly 12 bytes.');
  }
  const key = await derivePbkdf2AesGcmKey(params.passphrase, params.salt, params.iterations);
  return getSubtle().encrypt(
    {
      name: 'AES-GCM',
      iv: params.iv,
      tagLength: 128,
      ...(params.aad ? { additionalData: params.aad } : {}),
    },
    key,
    params.plaintext
  );
}

export async function pbkdf2AesGcmDecrypt(params: {
  passphrase: string;
  salt: ArrayBuffer;
  iterations: number;
  iv: ArrayBuffer;
  ciphertext: ArrayBuffer;
  aad?: ArrayBuffer;
}): Promise<ArrayBuffer> {
  const ivBytes = new Uint8Array(params.iv);
  if (ivBytes.byteLength !== 12) {
    throw new Error('AES-256-GCM IV must be exactly 12 bytes.');
  }
  const key = await derivePbkdf2AesGcmKey(params.passphrase, params.salt, params.iterations);
  return getSubtle().decrypt(
    {
      name: 'AES-GCM',
      iv: params.iv,
      tagLength: 128,
      ...(params.aad ? { additionalData: params.aad } : {}),
    },
    key,
    params.ciphertext
  );
}

export async function batchAesGcmEncrypt(
  key: CryptoKey,
  items: BatchAesItem[]
): Promise<BatchAesResult[]> {
  const subtle = getSubtle();
  const results: BatchAesResult[] = [];
  for (const item of items) {
    if (item.iv.byteLength !== 12) {
      throw new Error(`Invalid IV length for batch item ${item.id}.`);
    }
    const encrypted = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: item.iv,
        tagLength: 128,
        ...(item.aad ? { additionalData: item.aad } : {}),
      },
      key,
      item.data
    );
    results.push({ id: item.id, data: encrypted });
  }
  return results;
}

export async function batchAesGcmDecrypt(
  key: CryptoKey,
  items: BatchAesItem[]
): Promise<BatchAesResult[]> {
  const subtle = getSubtle();
  const results: BatchAesResult[] = [];
  for (const item of items) {
    if (item.iv.byteLength !== 12) {
      throw new Error(`Invalid IV length for batch item ${item.id}.`);
    }
    const decrypted = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: item.iv,
        tagLength: 128,
        ...(item.aad ? { additionalData: item.aad } : {}),
      },
      key,
      item.data
    );
    results.push({ id: item.id, data: decrypted });
  }
  return results;
}

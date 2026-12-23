import { vesperDb, type StoredMediaBlobRow, type StoredMediaChunk } from '../db/client';
import { base64UrlToBytes, bytesToBase64Url } from '../security/secret-codec';
import type { MediaAttachmentDescriptor } from '../../types/vesper';

export const MEDIA_AAD_DOMAIN = 'VESPER_MEDIA_V1';
export const MEDIA_CHUNK_SIZE = 256 * 1024; // 256 KiB
export const MAX_MEDIA_FILE_BYTES = 25 * 1024 * 1024; // 25 MiB local cap
export const MEDIA_POINTER_PREFIX = 'vmedia1:';

export type MediaKind = 'voice' | 'file';

export type EncryptedMediaBlobRecord = StoredMediaBlobRow;

export type MediaPointerEnvelopeV1 = {
  v: 1;
  kind: MediaKind;
  mediaId: string;
  cek: string;
  mimeType: string;
  fileName: string;
  size: number;
  chunkCount: number;
  manifestSha256: string;
  durationSec?: number;
  waveform?: number[];
};

export interface MediaStore {
  putCipherBlob(blob: EncryptedMediaBlobRecord): Promise<void>;
  getCipherBlob(mediaId: string): Promise<EncryptedMediaBlobRecord | null>;
  deleteCipherBlob(mediaId: string): Promise<void>;
}

const ACTIVE_OR_UNSAFE_DOWNLOAD_MIMES = new Set([
  'text/html',
  'application/xhtml+xml',
  'image/svg+xml',
  'text/javascript',
  'application/javascript',
  'application/x-javascript',
  'text/xml',
  'application/xml',
  'text/xsl',
]);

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

function bytesToHexUpper(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

async function sha256BytesHex(data: Uint8Array): Promise<string> {
  const digest = await getSubtle().digest('SHA-256', toArrayBuffer(data));
  return bytesToHexUpper(new Uint8Array(digest));
}

/**
 * Sanitize untrusted attachment filenames to block path traversal, control characters,
 * bidirectional spoofing characters, and malformed extensions before rendering or downloading.
 */
export function sanitizeFileName(rawName: string, fallbackName: string = 'attachment.bin'): string {
  if (typeof rawName !== 'string') return fallbackName;

  // Strip BiDi override/isolate control chars and ASCII control characters
  let cleaned = rawName
    .replace(/[\u0000-\u001F\u007F]/g, '')
    .replace(/[\u202A-\u202E\u2066-\u2069\u200E\u200F]/g, '')
    .trim();

  // Take only the terminal path segment across both POSIX and Windows separators
  const parts = cleaned.split(/[\\/]+/).filter(Boolean);
  cleaned = parts.length > 0 ? (parts[parts.length - 1] ?? '') : '';

  // Remove traversal sequences and forbidden filesystem characters
  cleaned = cleaned
    .replace(/\.\.+/g, '.')
    .replace(/[<>:"|?*]/g, '_')
    .replace(/^\.+/, '')
    .replace(/\.+$/, '')
    .replace(/\s+/g, ' ')
    .trim();

  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return fallbackName;
  }

  // Enforce bounded length while preserving file extension if present
  const MAX_LEN = 120;
  if (cleaned.length > MAX_LEN) {
    const dotIdx = cleaned.lastIndexOf('.');
    if (dotIdx > 0 && cleaned.length - dotIdx <= 16) {
      const ext = cleaned.slice(dotIdx);
      cleaned = `${cleaned.slice(0, MAX_LEN - ext.length)}${ext}`;
    } else {
      cleaned = cleaned.slice(0, MAX_LEN);
    }
  }

  return cleaned;
}

/**
 * Normalize MIME type for safe download/storage; forces octet-stream on executable
 * HTML/SVG/XML/JS types so browsers cannot execute active content.
 */
export function getSafeDownloadMimeType(rawMimeType: string): string {
  const normalized = ((rawMimeType || '').split(';')[0] ?? '').trim().toLowerCase();
  if (!normalized || ACTIVE_OR_UNSAFE_DOWNLOAD_MIMES.has(normalized)) {
    return 'application/octet-stream';
  }
  if (!/^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(normalized)) {
    return 'application/octet-stream';
  }
  return normalized;
}

/**
 * Canonical length-prefixed AAD for each encrypted media chunk:
 * `["VESPER_MEDIA_V1", threadId, mediaId, chunkIndex, totalChunks, isFinal]`.
 */
export function buildMediaChunkAad(params: {
  threadId: string;
  mediaId: string;
  chunkIndex: number;
  totalChunks: number;
  isFinal: boolean;
}): Uint8Array {
  if (!params.threadId.trim() || !params.mediaId.trim()) {
    throw new Error('threadId and mediaId are required for media chunk AAD.');
  }
  if (
    !Number.isInteger(params.chunkIndex) ||
    params.chunkIndex < 0 ||
    !Number.isInteger(params.totalChunks) ||
    params.totalChunks < 1 ||
    params.chunkIndex >= params.totalChunks
  ) {
    throw new Error('Invalid chunkIndex / totalChunks bounds for media AAD.');
  }

  const fields = [
    MEDIA_AAD_DOMAIN,
    params.threadId,
    params.mediaId,
    String(params.chunkIndex),
    String(params.totalChunks),
    params.isFinal ? '1' : '0',
  ];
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

async function computeEncryptedManifestSha256(params: {
  mediaId: string;
  totalChunks: number;
  chunks: StoredMediaChunk[];
}): Promise<string> {
  const chunkEntries = await Promise.all(
    params.chunks.map(async (chunk) => ({
      index: chunk.index,
      iv: chunk.ivBase64Url,
      cipherBytes: chunk.ciphertext.byteLength,
      cipherSha256: await sha256BytesHex(chunk.ciphertext),
    }))
  );

  const canonical = JSON.stringify({
    domain: MEDIA_AAD_DOMAIN,
    version: 1,
    mediaId: params.mediaId,
    totalChunks: params.totalChunks,
    chunks: chunkEntries,
  });

  return sha256BytesHex(new TextEncoder().encode(canonical));
}

async function importNonExtractableCek(rawKey: Uint8Array): Promise<CryptoKey> {
  if (!(rawKey instanceof Uint8Array) || rawKey.byteLength !== 32) {
    throw new Error('Media CEK must be exactly 32 raw bytes (256-bit AES-GCM).');
  }
  return getSubtle().importKey(
    'raw',
    toArrayBuffer(rawKey),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt a binary media payload (voice note or file attachment) into fixed-size AES-256-GCM chunks
 * with a fresh random 256-bit CEK, fresh random mediaId, per-chunk 12-byte IV + strict AAD,
 * and a SHA-256 manifest integrity digest.
 */
export async function encryptMediaBlob(params: {
  threadId: string;
  kind: MediaKind;
  bytes: Uint8Array;
  fileName: string;
  mimeType: string;
  chunkSize?: number;
}): Promise<{
  blobRecord: EncryptedMediaBlobRecord;
  descriptor: MediaAttachmentDescriptor;
}> {
  if (!params.threadId.trim()) {
    throw new Error('threadId is required to encrypt media.');
  }
  if (!(params.bytes instanceof Uint8Array)) {
    throw new Error('Media payload must be a Uint8Array.');
  }
  if (params.bytes.byteLength === 0) {
    throw new Error('Cannot encrypt an empty file or audio recording.');
  }
  if (params.bytes.byteLength > MAX_MEDIA_FILE_BYTES) {
    throw new Error(
      `File exceeds the ${Math.round(MAX_MEDIA_FILE_BYTES / (1024 * 1024))} MiB local encrypted attachment limit.`
    );
  }

  const chunkSize = params.chunkSize ?? MEDIA_CHUNK_SIZE;
  if (!Number.isInteger(chunkSize) || chunkSize < 1024) {
    throw new Error('Media chunk size must be at least 1024 bytes.');
  }

  const rawCek = new Uint8Array(32);
  const rawMediaId = new Uint8Array(16);
  globalThis.crypto.getRandomValues(rawCek);
  globalThis.crypto.getRandomValues(rawMediaId);

  const mediaId = `m_${bytesToBase64Url(rawMediaId)}`;
  const cekKey = await importNonExtractableCek(rawCek);
  const subtle = getSubtle();

  const totalChunks = Math.ceil(params.bytes.byteLength / chunkSize);
  const encryptedChunks: StoredMediaChunk[] = [];
  let totalCipherBytes = 0;

  for (let i = 0; i < totalChunks; i++) {
    const start = i * chunkSize;
    const end = Math.min(start + chunkSize, params.bytes.byteLength);
    const plainSlice = params.bytes.subarray(start, end);
    const isFinal = i === totalChunks - 1;

    const iv = new Uint8Array(12);
    globalThis.crypto.getRandomValues(iv);

    const aad = buildMediaChunkAad({
      threadId: params.threadId,
      mediaId,
      chunkIndex: i,
      totalChunks,
      isFinal,
    });

    const cipherBuf = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        tagLength: 128,
        additionalData: toArrayBuffer(aad),
      },
      cekKey,
      toArrayBuffer(plainSlice)
    );

    const cipherBytes = new Uint8Array(cipherBuf);
    totalCipherBytes += cipherBytes.byteLength;
    encryptedChunks.push({
      index: i,
      ivBase64Url: bytesToBase64Url(iv),
      ciphertext: cipherBytes,
    });
  }

  const manifestSha256 = await computeEncryptedManifestSha256({
    mediaId,
    totalChunks,
    chunks: encryptedChunks,
  });

  const defaultName = params.kind === 'voice' ? 'voice-note.webm' : 'attachment.bin';
  const safeFileName = sanitizeFileName(params.fileName, defaultName);
  const safeMime =
    params.kind === 'voice'
      ? (params.mimeType || 'audio/webm').slice(0, 80)
      : getSafeDownloadMimeType(params.mimeType);

  const blobRecord: EncryptedMediaBlobRecord = {
    mediaId,
    threadId: params.threadId,
    totalChunks,
    totalCipherBytes,
    manifestSha256,
    chunks: encryptedChunks,
    createdAt: Date.now(),
  };

  const descriptor: MediaAttachmentDescriptor = {
    mediaId,
    cek: bytesToBase64Url(rawCek),
    mimeType: safeMime,
    fileName: safeFileName,
    size: params.bytes.byteLength,
    chunkCount: totalChunks,
    manifestSha256,
  };

  return { blobRecord, descriptor };
}

/**
 * Verify manifest SHA-256 and decrypt all AES-256-GCM chunks with strict AAD binding.
 * Fails closed on any missing chunk, reordered chunk, truncated ciphertext, wrong threadId,
 * wrong CEK, or manifest digest mismatch.
 */
export async function decryptMediaBlob(params: {
  threadId: string;
  descriptor: MediaAttachmentDescriptor;
  blobRecord: EncryptedMediaBlobRecord;
}): Promise<Uint8Array> {
  const { threadId, descriptor, blobRecord } = params;

  if (!blobRecord || blobRecord.mediaId !== descriptor.mediaId) {
    throw new Error('Encrypted media blob ID mismatch.');
  }
  if (!Array.isArray(blobRecord.chunks) || blobRecord.chunks.length !== descriptor.chunkCount) {
    throw new Error(
      `Encrypted media truncated or incomplete: expected ${descriptor.chunkCount} chunk(s), got ${blobRecord.chunks?.length ?? 0}.`
    );
  }
  if (blobRecord.totalChunks !== descriptor.chunkCount) {
    throw new Error('Encrypted media chunk count header mismatch.');
  }

  // Enforce strict sequential chunk indexing (0..N-1) before manifest check
  for (let i = 0; i < descriptor.chunkCount; i++) {
    const chunk = blobRecord.chunks[i];
    if (!chunk || chunk.index !== i) {
      throw new Error(
        `Encrypted media chunk ordering tampered at index ${i} (found ${chunk?.index}).`
      );
    }
    if (!(chunk.ciphertext instanceof Uint8Array) || chunk.ciphertext.byteLength < 17) {
      throw new Error(`Encrypted media chunk ${i} is truncated or malformed.`);
    }
  }

  // Verify full SHA-256 integrity manifest BEFORE decrypting
  const recomputedManifest = await computeEncryptedManifestSha256({
    mediaId: descriptor.mediaId,
    totalChunks: descriptor.chunkCount,
    chunks: blobRecord.chunks,
  });
  if (recomputedManifest !== descriptor.manifestSha256.toUpperCase()) {
    throw new Error(
      'Media integrity check failed: SHA-256 manifest digest mismatch (tamper detected).'
    );
  }

  const rawCek = base64UrlToBytes(descriptor.cek);
  const cekKey = await importNonExtractableCek(rawCek);
  const subtle = getSubtle();

  const plainChunks: Uint8Array[] = [];
  let totalPlainBytes = 0;

  for (let i = 0; i < descriptor.chunkCount; i++) {
    const chunk = blobRecord.chunks[i];
    if (!chunk) {
      throw new Error(`Missing encrypted media chunk at index ${i}.`);
    }
    const iv = base64UrlToBytes(chunk.ivBase64Url);
    if (iv.byteLength !== 12) {
      throw new Error(`Invalid 12-byte IV on media chunk ${i}.`);
    }

    const aad = buildMediaChunkAad({
      threadId,
      mediaId: descriptor.mediaId,
      chunkIndex: i,
      totalChunks: descriptor.chunkCount,
      isFinal: i === descriptor.chunkCount - 1,
    });

    let plainBuf: ArrayBuffer;
    try {
      plainBuf = await subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: toArrayBuffer(iv),
          tagLength: 128,
          additionalData: toArrayBuffer(aad),
        },
        cekKey,
        toArrayBuffer(chunk.ciphertext)
      );
    } catch {
      throw new Error(
        `Media chunk ${i} AES-256-GCM authentication failed (wrong thread context, key, or tampered bytes).`
      );
    }

    const plainBytes = new Uint8Array(plainBuf);
    plainChunks.push(plainBytes);
    totalPlainBytes += plainBytes.byteLength;
  }

  if (totalPlainBytes !== descriptor.size) {
    throw new Error(
      `Decrypted media size mismatch: expected ${descriptor.size} bytes, got ${totalPlainBytes}.`
    );
  }

  const assembled = new Uint8Array(totalPlainBytes);
  let offset = 0;
  for (const part of plainChunks) {
    assembled.set(part, offset);
    offset += part.byteLength;
  }
  return assembled;
}

/**
 * Serialize a media pointer envelope so it can be encrypted inside `CryptoProvider.encryptText()`.
 */
export function encodeMediaPointerPayload(params: {
  kind: MediaKind;
  descriptor: MediaAttachmentDescriptor;
  durationSec?: number;
  waveform?: number[];
}): string {
  const envelope: MediaPointerEnvelopeV1 = {
    v: 1,
    kind: params.kind,
    mediaId: params.descriptor.mediaId,
    cek: params.descriptor.cek,
    mimeType: params.descriptor.mimeType,
    fileName: sanitizeFileName(params.descriptor.fileName),
    size: params.descriptor.size,
    chunkCount: params.descriptor.chunkCount,
    manifestSha256: params.descriptor.manifestSha256,
    ...(typeof params.durationSec === 'number' ? { durationSec: params.durationSec } : {}),
    ...(Array.isArray(params.waveform) ? { waveform: params.waveform.slice(0, 32) } : {}),
  };
  return `${MEDIA_POINTER_PREFIX}${JSON.stringify(envelope)}`;
}

/**
 * Parse a decrypted media pointer envelope recovered from `CryptoProvider.decryptText()`.
 */
export function decodeMediaPointerPayload(plaintext: string): MediaPointerEnvelopeV1 {
  if (!plaintext.startsWith(MEDIA_POINTER_PREFIX)) {
    throw new Error('Invalid media pointer envelope prefix.');
  }
  const parsed = JSON.parse(plaintext.slice(MEDIA_POINTER_PREFIX.length)) as MediaPointerEnvelopeV1;
  if (
    !parsed ||
    parsed.v !== 1 ||
    (parsed.kind !== 'voice' && parsed.kind !== 'file') ||
    typeof parsed.mediaId !== 'string' ||
    typeof parsed.cek !== 'string' ||
    typeof parsed.manifestSha256 !== 'string' ||
    !Number.isInteger(parsed.chunkCount) ||
    parsed.chunkCount < 1
  ) {
    throw new Error('Corrupted encrypted media pointer metadata.');
  }
  return {
    ...parsed,
    fileName: sanitizeFileName(parsed.fileName),
  };
}

/**
 * Local Dexie/IndexedDB implementation of `MediaStore` backed by the `vesper-media` table.
 */
export class IndexedDbMediaStore implements MediaStore {
  async putCipherBlob(blob: EncryptedMediaBlobRecord): Promise<void> {
    await vesperDb.vesperMedia.put(blob);
  }

  async getCipherBlob(mediaId: string): Promise<EncryptedMediaBlobRecord | null> {
    const row = await vesperDb.vesperMedia.get(mediaId);
    return row ?? null;
  }

  async deleteCipherBlob(mediaId: string): Promise<void> {
    await vesperDb.vesperMedia.delete(mediaId);
  }
}

/**
 * In-memory `MediaStore` for deterministic Node unit testing.
 */
export class MemoryMediaStore implements MediaStore {
  private readonly map = new Map<string, EncryptedMediaBlobRecord>();

  async putCipherBlob(blob: EncryptedMediaBlobRecord): Promise<void> {
    this.map.set(blob.mediaId, {
      ...blob,
      chunks: blob.chunks.map((c) => ({
        ...c,
        ciphertext: new Uint8Array(c.ciphertext),
      })),
    });
  }

  async getCipherBlob(mediaId: string): Promise<EncryptedMediaBlobRecord | null> {
    const found = this.map.get(mediaId);
    if (!found) return null;
    return {
      ...found,
      chunks: found.chunks.map((c) => ({
        ...c,
        ciphertext: new Uint8Array(c.ciphertext),
      })),
    };
  }

  async deleteCipherBlob(mediaId: string): Promise<void> {
    this.map.delete(mediaId);
  }
}

/**
 * Remote Cloudflare R2 / Worker encrypted blob store stub for Prompt 3.
 * Never transmits plaintext filenames or CEKs—only opaque encrypted blob chunks keyed by `mediaId`.
 */
export class RemoteR2MediaStoreStub implements MediaStore {
  readonly endpointBaseUrl: string;

  constructor(endpointBaseUrl: string) {
    const parsed = new URL(endpointBaseUrl);
    if (parsed.protocol !== 'https:' && parsed.hostname !== 'localhost') {
      throw new Error('Remote R2 media relay endpoint must use https://.');
    }
    this.endpointBaseUrl = parsed.toString().replace(/\/+$/, '');
  }

  async putCipherBlob(_blob: EncryptedMediaBlobRecord): Promise<void> {
    throw new Error(
      `Remote R2/Worker media upload to ${this.endpointBaseUrl} is not yet enabled (Prompt 3 transport relay).`
    );
  }

  async getCipherBlob(_mediaId: string): Promise<EncryptedMediaBlobRecord | null> {
    throw new Error(
      `Remote R2/Worker media fetch from ${this.endpointBaseUrl} is not yet enabled (Prompt 3 transport relay).`
    );
  }

  async deleteCipherBlob(_mediaId: string): Promise<void> {
    throw new Error(
      `Remote R2/Worker media delete on ${this.endpointBaseUrl} is not yet enabled (Prompt 3 transport relay).`
    );
  }
}

export const localMediaStore = new IndexedDbMediaStore();

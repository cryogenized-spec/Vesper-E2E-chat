import { Ecc, QrCode } from '../lib/qr/qrcodegen';
import {
  computeSafetyNumber,
  defaultCryptoProvider,
} from '../lib/crypto/webcrypto-adapter';
import type { EncryptedKeyBackupV1 } from '../lib/crypto/provider';
import { DEFAULT_KDF_ITERATIONS } from '../lib/crypto/worker-core';
import type { VesperState } from '../types/vesper';

/**
 * Compute real SHA-256 hex digest using the WebCrypto API.
 * Throws if WebCrypto is unavailable (no non-cryptographic fallback).
 */
export async function sha256Hex(input: string | ArrayBuffer | Uint8Array): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('WebCrypto SubtleCrypto is unavailable.');
  }
  let buffer: ArrayBuffer;
  if (typeof input === 'string') {
    const encoded = new TextEncoder().encode(input);
    buffer = encoded.buffer.slice(encoded.byteOffset, encoded.byteOffset + encoded.byteLength) as ArrayBuffer;
  } else if (input instanceof Uint8Array) {
    buffer = input.buffer.slice(input.byteOffset, input.byteOffset + input.byteLength) as ArrayBuffer;
  } else {
    buffer = input;
  }
  const digest = await subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

/**
 * Format a hex fingerprint as `XXXX · XXXX · XXXX · XXXX`.
 */
export function formatFingerprint(hex: string): string {
  const clean = hex.replace(/[^A-Fa-f0-9]/g, '').toUpperCase();
  if (clean.length < 16) {
    throw new Error('Fingerprint must contain at least 16 hex characters.');
  }
  return clean.slice(0, 16).match(/.{1,4}/g)!.join(' · ');
}

/**
 * Generate a deterministic SHA-256-derived 12x5-digit (60-digit) safety number
 * from both peers' sorted identity fingerprints.
 */
export async function generateSafetyNumber(
  localFingerprint: string,
  peerFingerprint: string
): Promise<string[]> {
  return computeSafetyNumber(localFingerprint, peerFingerprint);
}

export type QrSvgModel = {
  moduleCount: number;
  border: number;
  viewBoxSize: number;
  pathData: string;
};

/**
 * Generate a genuinely scannable ISO/IEC 18004 QR code SVG path using Nayuki's MIT qrcodegen.
 */
export function buildQrSvgModel(text: string, border: number = 3): QrSvgModel {
  const qr = QrCode.encodeText(text, Ecc.MEDIUM);
  return {
    moduleCount: qr.size,
    border,
    viewBoxSize: qr.size + border * 2,
    pathData: qr.toSvgPath(border),
  };
}

export type BackupArchivePayload = {
  exportedAt: string;
  identity: VesperState['identity'];
  contacts: VesperState['contacts'];
  devices: VesperState['devices'];
  conversations: Array<Omit<VesperState['conversations'][number], 'draft'>>;
  settings: Pick<
    VesperState['settings'],
    'screenshotBlocking' | 'autoLockTimeout' | 'kdfIterations'
  >;
  sessionKeysBase64?: Record<string, string>;
};

/**
 * Export a genuinely PBKDF2-SHA256 + AES-256-GCM encrypted `.vesperkey` backup file.
 * Never exports unencrypted plaintext JSON or raw unwrapped keys.
 */
export async function exportLocalKeyBackup(
  payload: BackupArchivePayload,
  passphrase: string,
  iterations: number = DEFAULT_KDF_ITERATIONS
): Promise<{ filename: string; checksum: string; archive: EncryptedKeyBackupV1 }> {
  const archive = await defaultCryptoProvider.exportBackup(payload, passphrase, iterations);
  const handleSlug = payload.identity.handle.replace(/^@/, '').replace(/[^a-zA-Z0-9_-]/g, '') || 'vault';
  const filename = `vesper-backup-${handleSlug}-${archive.sha256.slice(0, 6).toLowerCase()}.vesperkey`;

  if (typeof document !== 'undefined' && typeof URL !== 'undefined') {
    const json = JSON.stringify(archive, null, 2);
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
  }

  return {
    filename,
    checksum: archive.sha256,
    archive,
  };
}

/**
 * Verify and decrypt an encrypted `.vesperkey` archive using the user's passphrase.
 * Throws explicit errors on malformed files, SHA-256 mismatch, or wrong passphrase.
 */
export async function importLocalKeyBackup(
  rawFileText: string,
  passphrase: string
): Promise<BackupArchivePayload> {
  const decrypted = await defaultCryptoProvider.importBackup<BackupArchivePayload>(
    rawFileText,
    passphrase
  );

  if (
    !decrypted ||
    !decrypted.identity ||
    !Array.isArray(decrypted.conversations) ||
    !Array.isArray(decrypted.contacts) ||
    !Array.isArray(decrypted.devices)
  ) {
    throw new Error('Decrypted backup is missing required Vesper workspace structures.');
  }

  return decrypted;
}

export function formatTimeNow(): string {
  const now = new Date();
  const hh = String(now.getHours()).padStart(2, '0');
  const mm = String(now.getMinutes()).padStart(2, '0');
  return `${hh}:${mm}`;
}

export function formatDuration(seconds: number): string {
  const m = Math.floor(seconds / 60);
  const s = Math.floor(seconds % 60);
  return `${m}:${String(s).padStart(2, '0')}`;
}

export function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function getTimerLabel(timer: string): string {
  switch (timer) {
    case '5m':
      return '5m disappearing timer';
    case '1h':
      return '1h disappearing timer';
    case '24h':
      return '24h disappearing timer';
    default:
      return 'Timer off';
  }
}

export function getTimerShortMs(timer: string): number | null {
  switch (timer) {
    case '5m':
      return 5 * 60 * 1000;
    case '1h':
      return 60 * 60 * 1000;
    case '24h':
      return 24 * 60 * 60 * 1000;
    default:
      return null;
  }
}

export function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return '??';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}

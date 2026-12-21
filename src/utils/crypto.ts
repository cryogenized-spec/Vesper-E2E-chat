import type { VesperState } from '../types/vesper';

/**
 * Deterministic simple hash used for generating unique QR matrices
 * and fallback fingerprints synchronously.
 */
export function hashString(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

/**
 * Compute real SHA-256 hex digest using the browser Web Crypto API.
 */
export async function sha256Hex(input: string | ArrayBuffer): Promise<string> {
  const data =
    typeof input === 'string' ? new TextEncoder().encode(input) : input;
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const digest = await crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
      .toUpperCase();
  }
  // Minimal deterministic fallback if Web Crypto is unavailable
  const fallback = hashString(
    typeof input === 'string' ? input : new TextDecoder().decode(new Uint8Array(data))
  );
  return fallback.toString(16).padStart(8, '0').toUpperCase().repeat(8);
}

/**
 * Format a 16-char hex string as `XXXX · XXXX · XXXX · XXXX`.
 */
export function formatFingerprint(hex: string): string {
  const clean = hex.replace(/[^A-Fa-f0-9]/g, '').toUpperCase().padEnd(16, '0').slice(0, 16);
  return clean.match(/.{1,4}/g)?.join(' · ') ?? clean;
}

/**
 * Generate a 12 x 5-digit safety number from a seed string.
 */
export function generateSafetyNumber(seed: string): string[] {
  const blocks: string[] = [];
  for (let i = 0; i < 12; i++) {
    const h = hashString(`${seed}::block::${i}`);
    blocks.push(String(h % 100000).padStart(5, '0'));
  }
  return blocks;
}

/**
 * Generate a deterministic 11x11 binary QR data matrix inside a 24x24 viewport
 * with authentic finder patterns in three corners and an accent brass center.
 */
export function buildQrCells(seed: string): Array<{ x: number; y: number; size: number }> {
  const cells: Array<{ x: number; y: number; size: number }> = [];
  const step = 1.5;
  for (let row = 0; row < 12; row++) {
    for (let col = 0; col < 12; col++) {
      // Skip the three 7x7 finder corners & center brass seal
      const inTopLeft = row < 4 && col < 4;
      const inTopRight = row < 4 && col >= 8;
      const inBottomLeft = row >= 8 && col < 4;
      const inCenter = row >= 4 && row <= 7 && col >= 4 && col <= 7;
      if (inTopLeft || inTopRight || inBottomLeft || inCenter) continue;

      const bit = hashString(`${seed}:${row}:${col}`) % 100;
      if (bit > 46) {
        cells.push({
          x: 2 + col * 1.66,
          y: 2 + row * 1.66,
          size: step,
        });
      }
    }
  }
  return cells;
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

/**
 * Trigger a local browser download of an encrypted-style Vesper keyfile JSON archive.
 */
export async function exportLocalKeyBackup(
  state: VesperState,
  passphrase?: string
): Promise<{ filename: string; checksum: string }> {
  const salt = passphrase ? await sha256Hex(`vesper-kdf:${passphrase}`) : 'LOCAL_HARDWARE_SEAL';
  const payload = {
    format: 'vesper-local-keyfile',
    schema: 2,
    exportedAt: new Date().toISOString(),
    identity: state.identity,
    kdf: passphrase ? 'SHA-256/PBKDF-Local' : 'Unwrapped-Device-Attestation',
    saltPreview: salt.slice(0, 16),
    trustedContacts: state.contacts.map((c) => ({
      name: c.name,
      fingerprint: c.keyFingerprint,
      verified: c.verified,
    })),
    linkedDevices: state.devices
      .filter((d) => !d.revoked)
      .map((d) => ({ name: d.name, kind: d.kind, lastSeen: d.lastSeen })),
  };
  const json = JSON.stringify(payload, null, 2);
  const checksum = (await sha256Hex(json)).slice(0, 16);
  const filename = `vesper-keybackup-${state.identity.handle.replace(/^@/, '')}-${checksum.slice(0, 6).toLowerCase()}.vesperkey`;

  const blob = new Blob([json], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);

  return { filename, checksum };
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

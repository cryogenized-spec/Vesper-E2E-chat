import type { DeviceIdentityPublic } from '../identity/device-identity';
import type { SecurityTier } from '../../types/vesper';

export type EncryptTextParams = {
  sessionKey: Uint8Array;
  plaintext: string;
  threadId: string;
  clientId: string;
};

export type DecryptTextParams = {
  sessionKey: Uint8Array;
  envelope: string;
  threadId: string;
  clientId: string;
};

export type EncryptedKeyBackupV1 = {
  format: 'vesper-encrypted-keybackup';
  version: 1;
  protocolId: string;
  exportedAt: string;
  kdf: {
    algorithm: 'PBKDF2-SHA256';
    iterations: number;
    salt: string;
  };
  cipher: {
    algorithm: 'AES-256-GCM';
    iv: string;
    tagBits: 128;
  };
  ciphertext: string;
  sha256: string;
};

/**
 * Swappable cryptographic boundary for Vesper.
 * v1 ships `WebCryptoStaticAdapter` (HKDF-SHA256 + AES-256-GCM).
 * Future phases can swap in an audited WASM Double Ratchet / Olm / MLS engine
 * (e.g. vodozemac) implementing this exact interface without rewriting UI code.
 */
export interface CryptoProvider {
  readonly protocolId: string;
  readonly securityTier: SecurityTier;
  readonly securitySummary: string;

  getDeviceIdentity(): Promise<DeviceIdentityPublic>;
  createSessionKey(): Promise<Uint8Array>;
  encryptText(params: EncryptTextParams): Promise<string>;
  decryptText(params: DecryptTextParams): Promise<string>;
  getSafetyNumber(localFingerprint: string, peerFingerprint: string): Promise<string[]>;
  exportBackup(
    payload: unknown,
    passphrase: string,
    iterations?: number
  ): Promise<EncryptedKeyBackupV1>;
  importBackup<T = unknown>(
    backupInput: string | EncryptedKeyBackupV1,
    passphrase: string
  ): Promise<T>;
}

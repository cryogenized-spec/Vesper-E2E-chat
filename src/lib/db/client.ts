import Dexie, { type Table } from 'dexie';

export const VESPER_DB_NAME = 'vesper-db';

export type SealedRecord = {
  id: string;
  /** AES-256-GCM sealed JSON payload protected by the PBKDF2 vault key */
  sealed: string;
  updatedAt: number;
};

export type StoredConversationRow = {
  id: string;
  category: 'encrypted' | 'groups';
  pinned: number;
  updatedAt: number;
  sealed: string;
};

export type StoredMessageRow = {
  id: string;
  conversationId: string;
  createdAt: number;
  /** Message payload encrypted via CryptoProvider (`venc1....`) for text and media pointers */
  cipherEnvelope?: string;
  /** Associated encrypted media blob ID (if kind is voice or file) for deterministic purge */
  mediaId?: string;
  /** Non-secret display fields & metadata sealed under the vault key */
  sealedMeta: string;
};

export type StoredContactKeyRow = {
  conversationId: string;
  protocolId: string;
  updatedAt: number;
  /** Raw 32-byte session key sealed under the PBKDF2 vault AES-256-GCM key */
  sealedKeyMaterial: string;
};

export type StoredOutboxRow = {
  id: string;
  /** Idempotent message identifier sent verbatim to the relay on retries */
  clientMessageId: string;
  conversationId: string;
  createdAt: number;
  status: 'queued' | 'sending' | 'sent' | 'failed' | 'blocked';
  /** Immutable `venc1.` ciphertext persisted before any network request */
  cipherEnvelope: string;
  attempts: number;
  lastAttemptAt?: number;
  lastError?: string;
  lastHttpStatus?: number;
};

export type StoredSettingsRow = {
  key: string;
  value: string;
  updatedAt: number;
};

export type StoredMediaChunk = {
  index: number;
  ivBase64Url: string;
  ciphertext: Uint8Array;
};

export type StoredMediaBlobRow = {
  mediaId: string;
  threadId: string;
  totalChunks: number;
  totalCipherBytes: number;
  manifestSha256: string;
  chunks: StoredMediaChunk[];
  createdAt: number;
};

export type StoredRatchetPickleRow = {
  id: string;
  kind: 'account' | 'olm-session' | 'megolm-outbound' | 'megolm-inbound';
  threadId?: string;
  updatedAt: number;
  /** Vault-sealed JSON pickle encrypted via PBKDF2 SecretCodec — never unencrypted */
  sealedPickle: string;
};

export class VesperDatabase extends Dexie {
  conversations!: Table<StoredConversationRow, string>;
  messages!: Table<StoredMessageRow, string>;
  contacts!: Table<SealedRecord, string>;
  devices!: Table<SealedRecord, string>;
  contactKeys!: Table<StoredContactKeyRow, string>;
  contactOutbox!: Table<StoredOutboxRow, string>;
  settings!: Table<StoredSettingsRow, string>;
  ratchetState!: Table<StoredRatchetPickleRow, string>;

  constructor(name: string = VESPER_DB_NAME) {
    super(name);
    this.version(1).stores({
      conversations: 'id, pinned, category, updatedAt',
      messages: 'id, conversationId, createdAt, [conversationId+createdAt]',
      contacts: 'id, updatedAt',
      devices: 'id, updatedAt',
      contactKeys: 'conversationId, protocolId, updatedAt',
      contactOutbox: 'id, conversationId, status, createdAt',
      settings: 'key, updatedAt',
    });
    this.version(2).stores({
      conversations: 'id, pinned, category, updatedAt',
      messages: 'id, conversationId, createdAt, mediaId, [conversationId+createdAt]',
      contacts: 'id, updatedAt',
      devices: 'id, updatedAt',
      contactKeys: 'conversationId, protocolId, updatedAt',
      contactOutbox: 'id, conversationId, status, createdAt',
      settings: 'key, updatedAt',
      'vesper-media': 'mediaId, threadId, createdAt',
    });
    this.version(3).stores({
      conversations: 'id, pinned, category, updatedAt',
      messages: 'id, conversationId, createdAt, mediaId, [conversationId+createdAt]',
      contacts: 'id, updatedAt',
      devices: 'id, updatedAt',
      contactKeys: 'conversationId, protocolId, updatedAt',
      contactOutbox: 'id, clientMessageId, conversationId, status, createdAt',
      settings: 'key, updatedAt',
      'vesper-media': 'mediaId, threadId, createdAt',
    });
    this.version(4).stores({
      conversations: 'id, pinned, category, updatedAt',
      messages: 'id, conversationId, createdAt, mediaId, [conversationId+createdAt]',
      contacts: 'id, updatedAt',
      devices: 'id, updatedAt',
      contactKeys: 'conversationId, protocolId, updatedAt',
      contactOutbox: 'id, clientMessageId, conversationId, status, createdAt',
      settings: 'key, updatedAt',
      'vesper-media': 'mediaId, threadId, createdAt',
      ratchetState: 'id, kind, threadId, updatedAt',
    });
  }

  get vesperMedia(): Table<StoredMediaBlobRow, string> {
    return this.table<StoredMediaBlobRow, string>('vesper-media');
  }
}

export const vesperDb = new VesperDatabase();

export async function wipeVesperDatabase(): Promise<void> {
  vesperDb.close();
  await Dexie.delete(VESPER_DB_NAME);
  await vesperDb.open();
}

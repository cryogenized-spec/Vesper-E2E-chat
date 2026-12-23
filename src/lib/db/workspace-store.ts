import { vesperDb, wipeVesperDatabase } from './client';
import {
  defaultCryptoProvider,
  STATIC_PROTOCOL_ID,
} from '../crypto/webcrypto-adapter';
import { vodozemacRatchetProvider } from '../crypto/vodozemac-adapter';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  secretCodec,
} from '../security/secret-codec';
import { wipeDeviceIdentityStore } from '../identity/device-identity';
import type {
  ChatMessage,
  Contact,
  Conversation,
  LinkedDevice,
  SecuritySettings,
  UserIdentity,
  VesperState,
} from '../../types/vesper';
import {
  decodeMediaPointerPayload,
  encodeMediaPointerPayload,
  localMediaStore,
  sanitizeFileName,
} from '../crypto/media-crypto';
import type { BackupArchivePayload } from '../../utils/crypto';

const SETTINGS_WORKSPACE_KEY = 'workspace-settings';
const SETTINGS_IDENTITY_KEY = 'user-identity';

type StoredConversationMeta = Omit<Conversation, 'messages' | 'draft'>;
type StoredMessageMeta = Omit<
  ChatMessage,
  'text' | 'decryptionError' | 'mediaDescriptor' | 'mediaVerification'
>;

const sessionKeyCache = new Map<string, Uint8Array>();

export function clearWorkspaceMemoryCaches(): void {
  sessionKeyCache.clear();
  vodozemacRatchetProvider.disposeMemory();
}

export async function getOrCreateConversationSessionKey(
  conversationId: string,
  explicitKey?: Uint8Array
): Promise<Uint8Array> {
  if (explicitKey) {
    if (explicitKey.byteLength !== 32) {
      throw new Error('Explicit session key must be 32 raw bytes.');
    }
    const sealedKeyMaterial = await secretCodec.sealBytes(
      explicitKey,
      `contactKey:${conversationId}`
    );
    await vesperDb.contactKeys.put({
      conversationId,
      protocolId: defaultCryptoProvider.protocolId,
      updatedAt: Date.now(),
      sealedKeyMaterial,
    });
    sessionKeyCache.set(conversationId, explicitKey);
    return explicitKey;
  }

  const cached = sessionKeyCache.get(conversationId);
  if (cached) return cached;

  const row = await vesperDb.contactKeys.get(conversationId);
  if (row) {
    const raw = await secretCodec.unsealBytes(
      row.sealedKeyMaterial,
      `contactKey:${conversationId}`
    );
    if (raw.byteLength !== 32) {
      throw new Error(`Corrupted session key length for conversation ${conversationId}.`);
    }
    sessionKeyCache.set(conversationId, raw);
    return raw;
  }

  const fresh = await defaultCryptoProvider.createSessionKey();
  const sealedKeyMaterial = await secretCodec.sealBytes(
    fresh,
    `contactKey:${conversationId}`
  );
  await vesperDb.contactKeys.put({
    conversationId,
    protocolId: defaultCryptoProvider.protocolId,
    updatedAt: Date.now(),
    sealedKeyMaterial,
  });
  sessionKeyCache.set(conversationId, fresh);
  return fresh;
}

export async function saveConversationMeta(conv: Conversation): Promise<void> {
  const { messages: _messages, draft: _draft, ...meta } = conv;
  void _messages;
  void _draft;
  const sealed = await secretCodec.sealJson(meta, `conversation:${conv.id}`);
  await vesperDb.conversations.put({
    id: conv.id,
    category: conv.category,
    pinned: conv.pinned ? 1 : 0,
    updatedAt: Date.now(),
    sealed,
  });
}

export async function saveEncryptedMessage(
  conversationId: string,
  clientId: string,
  msg: ChatMessage,
  queueOutbox: boolean = false,
  existingCipherEnvelope?: string
): Promise<string | undefined> {
  const sessionKey = await getOrCreateConversationSessionKey(conversationId);
  let cipherEnvelope: string | undefined = existingCipherEnvelope;

  if (!cipherEnvelope) {
    if (msg.kind === 'text' && typeof msg.text === 'string') {
      cipherEnvelope = await defaultCryptoProvider.encryptText({
        sessionKey,
        plaintext: msg.text,
        threadId: conversationId,
        clientId,
      });
    } else if ((msg.kind === 'voice' || msg.kind === 'file') && msg.mediaDescriptor) {
      // Carry mediaId, base64url CEK, sanitized filename, MIME, chunk count, and manifest SHA-256
      // strictly inside the CryptoProvider-encrypted envelope.
      const pointerPayload = encodeMediaPointerPayload({
        kind: msg.kind,
        descriptor: msg.mediaDescriptor,
        durationSec: msg.durationSec,
        waveform: msg.waveform,
      });
      cipherEnvelope = await defaultCryptoProvider.encryptText({
        sessionKey,
        plaintext: pointerPayload,
        threadId: conversationId,
        clientId,
      });
    }
  }

  const {
    text: _text,
    decryptionError: _err,
    mediaDescriptor: _desc,
    mediaVerification: _verif,
    ...meta
  } = msg;
  void _text;
  void _err;
  void _desc;
  void _verif;

  const sanitizedMeta: StoredMessageMeta = {
    ...meta,
    ...(meta.fileName ? { fileName: sanitizeFileName(meta.fileName) } : {}),
    mediaId: msg.mediaDescriptor?.mediaId ?? msg.mediaId,
  };

  const sealedMeta = await secretCodec.sealJson(sanitizedMeta, `message:${msg.id}`);
  await vesperDb.messages.put({
    id: msg.id,
    conversationId,
    createdAt: msg.createdAt,
    cipherEnvelope,
    mediaId: sanitizedMeta.mediaId,
    sealedMeta,
  });

  if (queueOutbox && cipherEnvelope) {
    const outboxStatus =
      msg.status === 'queued' ||
      msg.status === 'sending' ||
      msg.status === 'failed' ||
      msg.status === 'blocked'
        ? msg.status
        : 'sent';
    await vesperDb.contactOutbox.put({
      id: msg.clientMessageId ?? msg.id,
      clientMessageId: msg.clientMessageId ?? msg.id,
      conversationId,
      createdAt: msg.createdAt,
      status: outboxStatus,
      cipherEnvelope,
      attempts: 0,
    });
  }

  return cipherEnvelope;
}

/**
 * Decrypt an incoming `venc1.` relay wire message into a `ChatMessage` (fail-closed on AAD/GCM error).
 */
export async function decryptIncomingRelayMessage(params: {
  conversationId: string;
  localDeviceId: string;
  senderDeviceId: string;
  clientMessageId: string;
  cipherEnvelope: string;
  seq: number;
  createdAt: number;
  timestamp: string;
}): Promise<ChatMessage> {
  const isMe = params.senderDeviceId === params.localDeviceId;
  const base: ChatMessage = {
    id: params.clientMessageId,
    clientMessageId: params.clientMessageId,
    relaySeq: params.seq,
    sender: isMe ? 'me' : 'them',
    kind: 'text',
    timestamp: params.timestamp,
    createdAt: params.createdAt,
    status: isMe ? 'delivered' : undefined,
  };

  try {
    const sessionKey = await getOrCreateConversationSessionKey(params.conversationId);
    const plaintext = await defaultCryptoProvider.decryptText({
      sessionKey,
      envelope: params.cipherEnvelope,
      threadId: params.conversationId,
      clientId: params.senderDeviceId,
    });

    if (plaintext.startsWith('vmedia1:')) {
      const pointer = decodeMediaPointerPayload(plaintext);
      return {
        ...base,
        kind: pointer.kind,
        fileName: pointer.fileName,
        durationSec: pointer.durationSec,
        waveform: pointer.waveform,
        mediaId: pointer.mediaId,
        mediaDescriptor: {
          mediaId: pointer.mediaId,
          cek: pointer.cek,
          mimeType: pointer.mimeType,
          fileName: pointer.fileName,
          size: pointer.size,
          chunkCount: pointer.chunkCount,
          manifestSha256: pointer.manifestSha256,
        },
        mediaVerification: 'unverified',
      };
    }

    return {
      ...base,
      kind: 'text',
      text: plaintext,
    };
  } catch (err) {
    return {
      ...base,
      decryptionError:
        err instanceof Error
          ? err.message
          : 'AES-256-GCM authentication or AAD verification failed.',
    };
  }
}

export async function deleteEncryptedMessage(
  messageId: string,
  explicitMediaId?: string
): Promise<void> {
  let mediaIdToDelete = explicitMediaId;
  if (!mediaIdToDelete) {
    const row = await vesperDb.messages.get(messageId);
    if (row?.mediaId) {
      mediaIdToDelete = row.mediaId;
    }
  }
  await vesperDb.messages.delete(messageId);
  await vesperDb.contactOutbox.delete(messageId);
  await vesperDb.contactOutbox.delete(`out-${messageId}`);
  if (mediaIdToDelete) {
    await localMediaStore.deleteCipherBlob(mediaIdToDelete);
  }
}

export async function saveContactRecord(contact: Contact): Promise<void> {
  const sealed = await secretCodec.sealJson(contact, `contact:${contact.id}`);
  await vesperDb.contacts.put({
    id: contact.id,
    sealed,
    updatedAt: Date.now(),
  });
}

export async function saveDeviceRecord(device: LinkedDevice): Promise<void> {
  const sealed = await secretCodec.sealJson(device, `device:${device.id}`);
  await vesperDb.devices.put({
    id: device.id,
    sealed,
    updatedAt: Date.now(),
  });
}

export async function saveSettingsRecord(settings: SecuritySettings): Promise<void> {
  const sealed = await secretCodec.sealJson(settings, `settings:${SETTINGS_WORKSPACE_KEY}`);
  await vesperDb.settings.put({
    key: SETTINGS_WORKSPACE_KEY,
    value: sealed,
    updatedAt: Date.now(),
  });
}

export async function saveIdentityRecord(identity: UserIdentity): Promise<void> {
  const sealed = await secretCodec.sealJson(identity, `settings:${SETTINGS_IDENTITY_KEY}`);
  await vesperDb.settings.put({
    key: SETTINGS_IDENTITY_KEY,
    value: sealed,
    updatedAt: Date.now(),
  });
}

/**
 * Persist an entire VesperState into encrypted Dexie tables.
 */
export async function persistFullWorkspace(
  state: VesperState,
  clientId: string,
  explicitSessionKeys?: Record<string, Uint8Array>
): Promise<void> {
  await saveIdentityRecord(state.identity);
  await saveSettingsRecord(state.settings);

  for (const contact of state.contacts) {
    await saveContactRecord(contact);
  }
  for (const device of state.devices) {
    await saveDeviceRecord(device);
  }
  for (const conv of state.conversations) {
    await getOrCreateConversationSessionKey(conv.id, explicitSessionKeys?.[conv.id]);
    await saveConversationMeta(conv);
    for (const msg of conv.messages) {
      await saveEncryptedMessage(conv.id, clientId, msg, false);
    }
  }
}

/**
 * Load and decrypt the entire workspace from Dexie using the active unlocked vault key
 * and per-conversation HKDF/AES-256-GCM session keys.
 * Never falls back to plaintext if any record fails authentication.
 */
export async function loadEncryptedWorkspace(
  fallbackIdentity: UserIdentity,
  fallbackSettings: SecuritySettings,
  clientId: string
): Promise<VesperState> {
  const identityRow = await vesperDb.settings.get(SETTINGS_IDENTITY_KEY);
  const identity = identityRow
    ? await secretCodec.unsealJson<UserIdentity>(
        identityRow.value,
        `settings:${SETTINGS_IDENTITY_KEY}`
      )
    : fallbackIdentity;

  // Always reflect the real non-extractable device identity fingerprint
  const reconciledIdentity: UserIdentity = {
    ...identity,
    keyFingerprint: fallbackIdentity.keyFingerprint,
    deviceId: fallbackIdentity.deviceId,
  };

  const settingsRow = await vesperDb.settings.get(SETTINGS_WORKSPACE_KEY);
  const settings = settingsRow
    ? await secretCodec.unsealJson<SecuritySettings>(
        settingsRow.value,
        `settings:${SETTINGS_WORKSPACE_KEY}`
      )
    : fallbackSettings;

  const [convRows, contactRows, deviceRows, allMessageRows] = await Promise.all([
    vesperDb.conversations.toArray(),
    vesperDb.contacts.toArray(),
    vesperDb.devices.toArray(),
    vesperDb.messages.orderBy('createdAt').toArray(),
  ]);

  const contacts: Contact[] = [];
  for (const row of contactRows) {
    contacts.push(await secretCodec.unsealJson<Contact>(row.sealed, `contact:${row.id}`));
  }

  const devices: LinkedDevice[] = [];
  for (const row of deviceRows) {
    devices.push(await secretCodec.unsealJson<LinkedDevice>(row.sealed, `device:${row.id}`));
  }

  // Group message rows by conversationId
  const messagesByConv = new Map<string, typeof allMessageRows>();
  for (const mRow of allMessageRows) {
    const list = messagesByConv.get(mRow.conversationId) ?? [];
    list.push(mRow);
    messagesByConv.set(mRow.conversationId, list);
  }

  const conversations: Conversation[] = [];
  for (const row of convRows) {
    const meta = await secretCodec.unsealJson<StoredConversationMeta>(
      row.sealed,
      `conversation:${row.id}`
    );

    let sessionKey: Uint8Array | null = null;
    try {
      sessionKey = await getOrCreateConversationSessionKey(row.id);
    } catch {
      sessionKey = null;
    }

    const msgRows = messagesByConv.get(row.id) ?? [];
    const decryptedMessages: ChatMessage[] = [];
    for (const mRow of msgRows) {
      const mMeta = await secretCodec.unsealJson<StoredMessageMeta>(
        mRow.sealedMeta,
        `message:${mRow.id}`
      );
      if (mRow.cipherEnvelope) {
        if (!sessionKey) {
          decryptedMessages.push({
            ...mMeta,
            decryptionError: 'Missing or unverified session key for this conversation.',
          });
        } else {
          try {
            const plaintext = await defaultCryptoProvider.decryptText({
              sessionKey,
              envelope: mRow.cipherEnvelope,
              threadId: row.id,
              clientId,
            });
            if (mMeta.kind === 'text') {
              decryptedMessages.push({ ...mMeta, text: plaintext });
            } else {
              const pointer = decodeMediaPointerPayload(plaintext);
              decryptedMessages.push({
                ...mMeta,
                fileName: pointer.fileName,
                durationSec: pointer.durationSec ?? mMeta.durationSec,
                waveform: pointer.waveform ?? mMeta.waveform,
                mediaId: pointer.mediaId,
                mediaDescriptor: {
                  mediaId: pointer.mediaId,
                  cek: pointer.cek,
                  mimeType: pointer.mimeType,
                  fileName: pointer.fileName,
                  size: pointer.size,
                  chunkCount: pointer.chunkCount,
                  manifestSha256: pointer.manifestSha256,
                },
                mediaVerification: 'unverified',
              });
            }
          } catch (err) {
            decryptedMessages.push({
              ...mMeta,
              decryptionError:
                err instanceof Error
                  ? err.message
                  : 'AES-256-GCM authentication or AAD check failed.',
            });
          }
        }
      } else {
        decryptedMessages.push(mMeta);
      }
    }

    conversations.push({
      ...meta,
      protocolId: meta.protocolId ?? STATIC_PROTOCOL_ID,
      messages: decryptedMessages,
    });
  }

  // Sort pinned first, then most recently updated
  conversations.sort((a, b) => {
    if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
    const aLast = a.messages[a.messages.length - 1]?.createdAt ?? 0;
    const bLast = b.messages[b.messages.length - 1]?.createdAt ?? 0;
    return bLast - aLast;
  });

  return {
    identity: reconciledIdentity,
    conversations,
    contacts,
    devices,
    settings,
    activeConversationId: conversations[0]?.id ?? '',
  };
}

/**
 * Re-seal every vault-protected Dexie record under a newly derived PBKDF2 key
 * when the user changes KDF iteration strength (e.g. 310k <-> 600k).
 */
export async function rekeyAllVaultRecords(
  currentPassphrase: string,
  newIterations: number,
  state: VesperState
): Promise<void> {
  // Pre-load all raw session keys while the current vault key is active
  const rawKeys = new Map<string, Uint8Array>();
  const keyRows = await vesperDb.contactKeys.toArray();
  for (const row of keyRows) {
    const raw = await secretCodec.unsealBytes(
      row.sealedKeyMaterial,
      `contactKey:${row.conversationId}`
    );
    rawKeys.set(row.conversationId, raw);
  }

  const allMessageRows = await vesperDb.messages.toArray();
  const decodedMessageMetas = new Map<string, { row: typeof allMessageRows[number]; meta: StoredMessageMeta }>();
  for (const mRow of allMessageRows) {
    const meta = await secretCodec.unsealJson<StoredMessageMeta>(
      mRow.sealedMeta,
      `message:${mRow.id}`
    );
    decodedMessageMetas.set(mRow.id, { row: mRow, meta });
  }

  const allRatchetRows = await vesperDb.ratchetState.toArray();
  const decodedRatchetPickles = new Map<
    string,
    { row: (typeof allRatchetRows)[number]; payload: unknown }
  >();
  for (const rRow of allRatchetRows) {
    const payload = await secretCodec.unsealJson<unknown>(
      rRow.sealedPickle,
      `ratchet:${rRow.id}`
    );
    decodedRatchetPickles.set(rRow.id, { row: rRow, payload });
  }

  const updatedSettings: SecuritySettings = {
    ...state.settings,
    kdfIterations: newIterations,
  };

  await secretCodec.updateKdfIterations(currentPassphrase, newIterations, async (sealWithNew) => {
    const now = Date.now();

    const sealedIdentity = await sealWithNew(state.identity, `settings:${SETTINGS_IDENTITY_KEY}`);
    const sealedSettings = await sealWithNew(updatedSettings, `settings:${SETTINGS_WORKSPACE_KEY}`);

    await vesperDb.settings.put({
      key: SETTINGS_IDENTITY_KEY,
      value: sealedIdentity,
      updatedAt: now,
    });
    await vesperDb.settings.put({
      key: SETTINGS_WORKSPACE_KEY,
      value: sealedSettings,
      updatedAt: now,
    });

    for (const contact of state.contacts) {
      const sealed = await sealWithNew(contact, `contact:${contact.id}`);
      await vesperDb.contacts.put({ id: contact.id, sealed, updatedAt: now });
    }

    for (const device of state.devices) {
      const sealed = await sealWithNew(device, `device:${device.id}`);
      await vesperDb.devices.put({ id: device.id, sealed, updatedAt: now });
    }

    for (const conv of state.conversations) {
      const { messages: _m, draft: _d, ...meta } = conv;
      void _m;
      void _d;
      const sealed = await sealWithNew(meta, `conversation:${conv.id}`);
      await vesperDb.conversations.put({
        id: conv.id,
        category: conv.category,
        pinned: conv.pinned ? 1 : 0,
        updatedAt: now,
        sealed,
      });
    }

    for (const [convId, raw] of rawKeys.entries()) {
      const sealedKeyMaterial = await sealWithNew(
        { b64: bytesToBase64Url(raw) },
        `contactKey:${convId}`
      );
      await vesperDb.contactKeys.put({
        conversationId: convId,
        protocolId: defaultCryptoProvider.protocolId,
        updatedAt: now,
        sealedKeyMaterial,
      });
    }

    for (const { row, meta } of decodedMessageMetas.values()) {
      const sealedMeta = await sealWithNew(meta, `message:${row.id}`);
      await vesperDb.messages.put({
        ...row,
        sealedMeta,
      });
    }

    for (const { row, payload } of decodedRatchetPickles.values()) {
      const sealedPickle = await sealWithNew(payload, `ratchet:${row.id}`);
      await vesperDb.ratchetState.put({
        ...row,
        updatedAt: now,
        sealedPickle,
      });
    }
  });
}

/**
 * Gather workspace data + base64url session keys for encrypted `.vesperkey` export.
 * The returned object is strictly encrypted via PBKDF2 + AES-256-GCM before leaving memory.
 */
export async function buildBackupPayload(state: VesperState): Promise<BackupArchivePayload> {
  const sessionKeysBase64: Record<string, string> = {};
  for (const conv of state.conversations) {
    try {
      const raw = await getOrCreateConversationSessionKey(conv.id);
      sessionKeysBase64[conv.id] = bytesToBase64Url(raw);
    } catch {
      // Skip conversations without an initialized session key
    }
  }

  return {
    exportedAt: new Date().toISOString(),
    identity: state.identity,
    contacts: state.contacts,
    devices: state.devices,
    conversations: state.conversations.map(({ draft: _draft, ...rest }) => {
      void _draft;
      return rest;
    }),
    settings: {
      screenshotBlocking: state.settings.screenshotBlocking,
      autoLockTimeout: state.settings.autoLockTimeout,
      kdfIterations: state.settings.kdfIterations,
    },
    sessionKeysBase64,
  };
}

/**
 * Extract raw session keys map from a decrypted backup payload.
 */
export function extractSessionKeysFromBackup(
  payload: BackupArchivePayload
): Record<string, Uint8Array> {
  const out: Record<string, Uint8Array> = {};
  if (!payload.sessionKeysBase64) return out;
  for (const [convId, b64] of Object.entries(payload.sessionKeysBase64)) {
    const raw = base64UrlToBytes(b64);
    if (raw.byteLength !== 32) {
      throw new Error(`Invalid session key length in backup for conversation ${convId}.`);
    }
    out[convId] = raw;
  }
  return out;
}

/**
 * Complete destructive wipe of all local Vesper data:
 * deletes vesper-db, deletes vesper-device-id-v1, clears localStorage & sessionStorage,
 * locks secretCodec, and clears in-memory session keys.
 */
export async function wipeAllLocalVesperData(): Promise<void> {
  secretCodec.lock();
  clearWorkspaceMemoryCaches();
  await wipeVesperDatabase();
  await wipeDeviceIdentityStore();
  if (typeof window !== 'undefined') {
    try {
      window.localStorage.clear();
    } catch {
      // ignore storage errors
    }
    try {
      window.sessionStorage.clear();
    } catch {
      // ignore storage errors
    }
  }
}

export type ConversationCategory = 'encrypted' | 'groups';

export type DisappearingTimer = 'off' | '5m' | '1h' | '24h';

export type AutoLockTimeout = 'now' | '1m' | '5m' | '15m';

export type MessageStatus =
  | 'queued'
  | 'sending'
  | 'sent'
  | 'delivered'
  | 'read'
  | 'failed'
  | 'blocked';

export type SecurityTier = 'static-invite-key' | 'ratchet-audited-wasm';

export type RatchetPeerIdentity = {
  curve25519Key: string;
  ed25519Key?: string;
  fingerprint: string;
  deviceId?: string;
};

export type KdfStrength = 'standard' | 'high';

export type MediaVerificationState = 'unverified' | 'verifying' | 'verified' | 'tampered';

export type TransportMode = 'direct-ws' | 'polling' | 'offline' | 'local-only';

/**
 * Metadata for an encrypted chunked blob stored in `vesper-media` (or future R2 relay).
 * The raw base64url `cek` is persisted STRICTLY inside the `CryptoProvider.encryptText()` envelope.
 */
export type MediaAttachmentDescriptor = {
  mediaId: string;
  cek: string;
  mimeType: string;
  fileName: string;
  size: number;
  chunkCount: number;
  manifestSha256: string;
};

export type KeyChangedWarning = {
  previousFingerprint: string;
  newFingerprint: string;
  previousDeviceId?: string;
  newDeviceId?: string;
  detectedAt: number;
  reason: string;
};

export type ChatMessage = {
  id: string;
  /** Stable idempotency key used for disk-first encrypted outbox & relay deduplication */
  clientMessageId?: string;
  /** Monotonic relay sequence number when synchronized via Vesper relay */
  relaySeq?: number;
  sender: 'me' | 'them';
  senderName?: string;
  kind: 'text' | 'voice' | 'file';
  text?: string;
  timestamp: string;
  createdAt: number;
  status?: MessageStatus;
  statusError?: string;
  durationSec?: number;
  waveform?: number[];
  fileName?: string;
  fileSize?: string;
  fileChecksum?: string;
  mediaId?: string;
  mediaDescriptor?: MediaAttachmentDescriptor;
  mediaVerification?: MediaVerificationState;
  burnAfterReading?: boolean;
  /** Set only if real WebCrypto decryption / AAD authentication failed */
  decryptionError?: string;
};

export type Conversation = {
  id: string;
  name: string;
  initials: string;
  category: ConversationCategory;
  groupIcon?: 'group' | 'server';
  pinned: boolean;
  verified: boolean;
  online: boolean;
  statusLabel: string;
  unreadCount: number;
  lastTimestamp: string;
  keyFingerprint: string;
  trustedKeyFingerprint?: string;
  peerDeviceId?: string;
  keyChangedWarning?: KeyChangedWarning;
  safetyNumber: string[];
  disappearingTimer: DisappearingTimer;
  p2pDirect: boolean;
  burnAfterReading: boolean;
  messages: ChatMessage[];
  draft?: string;
  accent?: boolean;
  isDemo?: boolean;
  protocolId?: string;
  securityTier?: SecurityTier;
  ratchetPeerIdentity?: RatchetPeerIdentity;
  /** Last acknowledged relay message sequence number for deterministic catch-up */
  lastRelaySeq?: number;
};

export type Contact = {
  id: string;
  name: string;
  initials: string;
  verified: boolean;
  keyFingerprint: string;
  safetyNumber: string[];
  accent?: boolean;
  isDemo?: boolean;
};

export type LinkedDevice = {
  id: string;
  name: string;
  kind: 'laptop' | 'tablet' | 'phone' | 'desktop';
  statusText: string;
  isCurrent: boolean;
  revoked: boolean;
  lastSeen: string;
  fingerprint?: string;
};

export type UserIdentity = {
  name: string;
  handle: string;
  initials: string;
  keyFingerprint: string;
  deviceId?: string;
};

export type SecuritySettings = {
  screenshotBlocking: boolean;
  autoLockTimeout: AutoLockTimeout;
  /** Non-cryptographic quick UI privacy cover only — never protects vault keys */
  uiPinEnabled: boolean;
  /** SHA-256 salted hash of the optional 4-digit UI cover PIN (never plaintext) */
  uiPinHash?: string;
  /** PBKDF2-SHA256 iteration count stored with the vault (>= 310,000; default 600,000) */
  kdfIterations: number;
  /** Opt-in ephemeral typing indicators over authenticated WebSocket (default false for privacy) */
  typingIndicatorsEnabled?: boolean;
  /** Opt-in generic wake-only Web Push notifications (requires relay PUSH_ENABLED) */
  pushWakeEnabled?: boolean;
  lastExportedAt?: string;
};

export type VesperState = {
  identity: UserIdentity;
  conversations: Conversation[];
  contacts: Contact[];
  devices: LinkedDevice[];
  settings: SecuritySettings;
  activeConversationId: string;
};

export type ActiveMobileView = 'list' | 'thread' | 'verify' | 'new-chat' | 'settings';

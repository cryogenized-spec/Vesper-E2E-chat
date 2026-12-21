export type ConversationCategory = 'encrypted' | 'groups';

export type DisappearingTimer = 'off' | '5m' | '1h' | '24h';

export type AutoLockTimeout = 'now' | '1m' | '5m' | '15m';

export type MessageStatus = 'sent' | 'delivered' | 'read';

export type ChatMessage = {
  id: string;
  sender: 'me' | 'them';
  senderName?: string;
  kind: 'text' | 'voice' | 'file';
  text?: string;
  timestamp: string;
  createdAt: number;
  status?: MessageStatus;
  durationSec?: number;
  waveform?: number[];
  fileName?: string;
  fileSize?: string;
  fileChecksum?: string;
  burnAfterReading?: boolean;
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
  safetyNumber: string[];
  disappearingTimer: DisappearingTimer;
  p2pDirect: boolean;
  burnAfterReading: boolean;
  messages: ChatMessage[];
  draft?: string;
  accent?: boolean;
};

export type Contact = {
  id: string;
  name: string;
  initials: string;
  verified: boolean;
  keyFingerprint: string;
  safetyNumber: string[];
  accent?: boolean;
};

export type LinkedDevice = {
  id: string;
  name: string;
  kind: 'laptop' | 'tablet' | 'phone' | 'desktop';
  statusText: string;
  isCurrent: boolean;
  revoked: boolean;
  lastSeen: string;
};

export type UserIdentity = {
  name: string;
  handle: string;
  initials: string;
  keyFingerprint: string;
};

export type SecuritySettings = {
  screenshotBlocking: boolean;
  autoLockTimeout: AutoLockTimeout;
  pinEnabled: boolean;
  pinCode: string;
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

import type {
  Contact,
  Conversation,
  LinkedDevice,
  SecuritySettings,
  UserIdentity,
  VesperState,
} from '../types/vesper';
import {
  computeSafetyNumber,
  STATIC_PROTOCOL_ID,
  STATIC_SECURITY_TIER,
} from '../lib/crypto/webcrypto-adapter';
import { DEFAULT_KDF_ITERATIONS } from '../lib/crypto/worker-core';

export const DEFAULT_WAVEFORM = [12, 20, 28, 16, 24, 32, 20, 12, 24, 16, 28, 20, 12, 24, 16, 8];

export function createEmptyWorkspaceState(
  deviceFingerprint: string,
  deviceId: string,
  kdfIterations: number = DEFAULT_KDF_ITERATIONS
): VesperState {
  const identity: UserIdentity = {
    name: 'Alex K.',
    handle: '@alex.k',
    initials: 'AK',
    keyFingerprint: deviceFingerprint,
    deviceId,
  };

  const devices: LinkedDevice[] = [
    {
      id: deviceId,
      name: 'This Browser Session',
      kind: 'laptop',
      statusText: 'Active now · Non-extractable ECDSA P-256',
      isCurrent: true,
      revoked: false,
      lastSeen: 'Active now',
      fingerprint: deviceFingerprint,
    },
  ];

  const settings: SecuritySettings = {
    screenshotBlocking: true,
    autoLockTimeout: '5m',
    uiPinEnabled: false,
    kdfIterations,
  };

  return {
    identity,
    conversations: [],
    contacts: [],
    devices,
    settings,
    activeConversationId: '',
  };
}

/**
 * Build clearly marked local demo workspace data using the real device identity fingerprint
 * so every 60-digit safety number is genuinely derived via SHA-256 from both fingerprints.
 */
export async function buildDemoWorkspaceState(
  deviceFingerprint: string,
  deviceId: string,
  kdfIterations: number = DEFAULT_KDF_ITERATIONS
): Promise<VesperState> {
  const now = Date.now();
  const min = 60 * 1000;

  const base = createEmptyWorkspaceState(deviceFingerprint, deviceId, kdfIterations);

  const fpMara = '4F9A · 88C1 · 2E04 · 9D3B';
  const fpSoren = '9C12 · 04E7 · 7B51 · A30F';
  const fpSignal = '2A7D · 66F0 · 4E19 · B83C';
  const fpKaelen = '1D88 · 53F2 · C619 · 40AE';
  const fpNadia = 'E702 · 31BA · 89D4 · 6F12';
  const fpAudit = '5B11 · C4E2 · 0F7A · 339D';

  const [snMara, snSoren, snSignal, snKaelen, snNadia, snAudit] = await Promise.all([
    computeSafetyNumber(deviceFingerprint, fpMara),
    computeSafetyNumber(deviceFingerprint, fpSoren),
    computeSafetyNumber(deviceFingerprint, fpSignal),
    computeSafetyNumber(deviceFingerprint, fpKaelen),
    computeSafetyNumber(deviceFingerprint, fpNadia),
    computeSafetyNumber(deviceFingerprint, fpAudit),
  ]);

  const conversations: Conversation[] = [
    {
      id: 'demo-mara-vance',
      name: 'Mara Vance',
      initials: 'MV',
      category: 'encrypted',
      pinned: true,
      verified: true,
      online: true,
      statusLabel: 'Local Demo · Static Key',
      unreadCount: 0,
      lastTimestamp: '14:18',
      keyFingerprint: fpMara,
      safetyNumber: snMara,
      disappearingTimer: '1h',
      p2pDirect: false,
      burnAfterReading: false,
      accent: true,
      isDemo: true,
      protocolId: STATIC_PROTOCOL_ID,
      securityTier: STATIC_SECURITY_TIER,
      messages: [
        {
          id: 'mv-1',
          sender: 'them',
          kind: 'text',
          text: 'Just rotated the session key on my workstation. Did the new fingerprint show up on your end?',
          timestamp: '14:12',
          createdAt: now - 14 * min,
        },
        {
          id: 'mv-2',
          sender: 'me',
          kind: 'text',
          text: 'Yes—matched the 60-digit safety number. Disappearing timer is set to 1h.',
          timestamp: '14:14',
          createdAt: now - 12 * min,
          status: 'read',
        },
        {
          id: 'mv-3',
          sender: 'them',
          kind: 'voice',
          timestamp: '14:18',
          createdAt: now - 8 * min,
          durationSec: 24,
          waveform: DEFAULT_WAVEFORM,
        },
        {
          id: 'mv-4',
          sender: 'me',
          kind: 'text',
          text: 'Got it. Sending the hardware token attestation now.',
          timestamp: '14:19',
          createdAt: now - 6 * min,
          status: 'read',
        },
      ],
    },
    {
      id: 'demo-soren-lindqvist',
      name: 'Soren Lindqvist',
      initials: 'SL',
      category: 'encrypted',
      pinned: true,
      verified: true,
      online: true,
      statusLabel: 'Local Demo · Static Key',
      unreadCount: 2,
      lastTimestamp: '14:22',
      keyFingerprint: fpSoren,
      safetyNumber: snSoren,
      disappearingTimer: '24h',
      p2pDirect: false,
      burnAfterReading: false,
      isDemo: true,
      protocolId: STATIC_PROTOCOL_ID,
      securityTier: STATIC_SECURITY_TIER,
      messages: [
        {
          id: 'sl-1',
          sender: 'me',
          kind: 'text',
          text: 'Morning Soren—are we still rotating the Zurich relay edge certificate today?',
          timestamp: '14:10',
          createdAt: now - 25 * min,
          status: 'read',
        },
        {
          id: 'sl-2',
          sender: 'them',
          kind: 'text',
          text: 'Already staged it. Zero downtime during handoff.',
          timestamp: '14:20',
          createdAt: now - 4 * min,
        },
        {
          id: 'sl-3',
          sender: 'them',
          kind: 'text',
          text: 'Rotated relay keys—check fingerprint.',
          timestamp: '14:22',
          createdAt: now - 2 * min,
        },
      ],
    },
    {
      id: 'demo-signal-core-ops',
      name: 'Signal Core Ops',
      initials: 'SC',
      category: 'groups',
      groupIcon: 'group',
      pinned: false,
      verified: true,
      online: true,
      statusLabel: 'Local Demo · 5 members',
      unreadCount: 5,
      lastTimestamp: '13:45',
      keyFingerprint: fpSignal,
      safetyNumber: snSignal,
      disappearingTimer: '24h',
      p2pDirect: false,
      burnAfterReading: false,
      isDemo: true,
      protocolId: STATIC_PROTOCOL_ID,
      securityTier: STATIC_SECURITY_TIER,
      messages: [
        {
          id: 'sc-1',
          sender: 'them',
          senderName: 'Tomas',
          kind: 'text',
          text: 'Hardware HSM audit passed with no anomalies on cluster B.',
          timestamp: '13:20',
          createdAt: now - 55 * min,
        },
        {
          id: 'sc-2',
          sender: 'me',
          kind: 'text',
          text: 'Confirmed. Signed off on the release manifest.',
          timestamp: '13:32',
          createdAt: now - 45 * min,
          status: 'read',
        },
        {
          id: 'sc-3',
          sender: 'them',
          senderName: 'Elena',
          kind: 'text',
          text: 'Quorum updated to 3/5',
          timestamp: '13:45',
          createdAt: now - 35 * min,
        },
      ],
    },
    {
      id: 'demo-kaelen-cho',
      name: 'Kaelen Cho',
      initials: 'KC',
      category: 'encrypted',
      pinned: false,
      verified: true,
      online: false,
      statusLabel: 'Local Demo · Static Key',
      unreadCount: 0,
      lastTimestamp: '11:04',
      keyFingerprint: fpKaelen,
      safetyNumber: snKaelen,
      disappearingTimer: 'off',
      p2pDirect: false,
      burnAfterReading: false,
      isDemo: true,
      protocolId: STATIC_PROTOCOL_ID,
      securityTier: STATIC_SECURITY_TIER,
      messages: [
        {
          id: 'kc-1',
          sender: 'me',
          kind: 'file',
          fileName: 'vesper-build-48.tar.sig',
          fileSize: '4.2 KB',
          fileChecksum: 'A8E4 · 192B',
          timestamp: '10:58',
          createdAt: now - 180 * min,
          status: 'read',
        },
        {
          id: 'kc-2',
          sender: 'them',
          kind: 'text',
          text: 'Confirmed SHA-256 checksum.',
          timestamp: '11:04',
          createdAt: now - 170 * min,
        },
      ],
    },
    {
      id: 'demo-nadia-rostova',
      name: 'Nadia Rostova',
      initials: 'NR',
      category: 'encrypted',
      pinned: false,
      verified: false,
      online: false,
      statusLabel: 'Local Demo · Unverified',
      unreadCount: 0,
      lastTimestamp: 'Yesterday',
      keyFingerprint: fpNadia,
      safetyNumber: snNadia,
      disappearingTimer: '5m',
      p2pDirect: false,
      burnAfterReading: false,
      isDemo: true,
      protocolId: STATIC_PROTOCOL_ID,
      securityTier: STATIC_SECURITY_TIER,
      messages: [
        {
          id: 'nr-1',
          sender: 'them',
          kind: 'text',
          text: 'Verify the safety number before sharing build credentials.',
          timestamp: '21:14',
          createdAt: now - 18 * 60 * min,
        },
      ],
    },
    {
      id: 'demo-zero-trust-audit',
      name: 'Zero-Trust Audit',
      initials: 'ZT',
      category: 'groups',
      groupIcon: 'server',
      pinned: false,
      verified: true,
      online: false,
      statusLabel: 'Local Demo · Archive Group',
      unreadCount: 0,
      lastTimestamp: 'Tue',
      keyFingerprint: fpAudit,
      safetyNumber: snAudit,
      disappearingTimer: 'off',
      p2pDirect: false,
      burnAfterReading: false,
      isDemo: true,
      protocolId: STATIC_PROTOCOL_ID,
      securityTier: STATIC_SECURITY_TIER,
      messages: [
        {
          id: 'zt-1',
          sender: 'them',
          senderName: 'Node Monitor',
          kind: 'text',
          text: 'Archival node #04 synced cleanly.',
          timestamp: '09:12',
          createdAt: now - 48 * 60 * min,
        },
      ],
    },
  ];

  const contacts: Contact[] = [
    {
      id: 'demo-c-mara',
      name: 'Mara Vance',
      initials: 'MV',
      verified: true,
      keyFingerprint: fpMara,
      safetyNumber: snMara,
      accent: true,
      isDemo: true,
    },
    {
      id: 'demo-c-soren',
      name: 'Soren Lindqvist',
      initials: 'SL',
      verified: true,
      keyFingerprint: fpSoren,
      safetyNumber: snSoren,
      isDemo: true,
    },
    {
      id: 'demo-c-kaelen',
      name: 'Kaelen Cho',
      initials: 'KC',
      verified: true,
      keyFingerprint: fpKaelen,
      safetyNumber: snKaelen,
      isDemo: true,
    },
    {
      id: 'demo-c-nadia',
      name: 'Nadia Rostova',
      initials: 'NR',
      verified: false,
      keyFingerprint: fpNadia,
      safetyNumber: snNadia,
      isDemo: true,
    },
  ];

  const devices: LinkedDevice[] = [
    ...base.devices,
    {
      id: 'demo-dev-ipad',
      name: 'iPad Mini (Demo)',
      kind: 'tablet',
      statusText: 'Last seen 2h ago · Demo',
      isCurrent: false,
      revoked: false,
      lastSeen: '2h ago',
    },
  ];

  return {
    ...base,
    conversations,
    contacts,
    devices,
    activeConversationId: conversations[0].id,
  };
}

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Loader2, ShieldCheck } from 'lucide-react';
import type {
  ActiveMobileView,
  ChatMessage,
  Contact,
  Conversation,
  DisappearingTimer,
  LinkedDevice,
  MediaVerificationState,
  SecuritySettings,
  TransportMode,
  VesperState,
} from './types/vesper';
import {
  buildDemoWorkspaceState,
  createEmptyWorkspaceState,
} from './data/seed';
import type { DeviceIdentityPublic } from './lib/identity/device-identity';
import {
  defaultCryptoProvider,
  STATIC_PROTOCOL_ID,
  STATIC_SECURITY_TIER,
} from './lib/crypto/webcrypto-adapter';
import {
  base64UrlToBytes,
  bytesToBase64Url,
  HIGH_KDF_ITERATIONS,
  secretCodec,
} from './lib/security/secret-codec';
import {
  clearWorkspaceMemoryCaches,
  decryptIncomingRelayMessage,
  deleteEncryptedMessage,
  getOrCreateConversationSessionKey,
  loadEncryptedWorkspace,
  persistFullWorkspace,
  saveContactRecord,
  saveConversationMeta,
  saveDeviceRecord,
  saveEncryptedMessage,
  saveSettingsRecord,
  wipeAllLocalVesperData,
} from './lib/db/workspace-store';
import { defaultContactOutbox } from './lib/network/contact-outbox';
import {
  getConfiguredRelayUrl,
  VesperRelayClient,
  type RelayWireMessage,
} from './lib/network/relay-client';
import { VesperWsClient } from './lib/network/ws-client';
import { parsePublicGuestInviteLink } from './lib/network/public-guest-link';
import { parsePairingLink } from './lib/identity/pairing-link';
import {
  formatFingerprint,
  formatTimeNow,
  generateSafetyNumber,
  getInitials,
  getTimerShortMs,
  type BackupArchivePayload,
} from './utils/crypto';
import { Sidebar, type FilterTab } from './components/Sidebar';
import { ChatThread } from './components/ChatThread';
import { SecurityInspector } from './components/SecurityInspector';
import { NewSecretChatModal } from './components/NewSecretChatModal';
import { PrivacySettingsModal } from './components/PrivacySettingsModal';
import { LockScreen, type LockScreenMode } from './components/LockScreen';

type BootPhase = 'booting' | 'needs-setup' | 'locked' | 'unlocked' | 'error';

export default function App() {
  const [bootPhase, setBootPhase] = useState<BootPhase>('booting');
  const [bootError, setBootError] = useState<string | null>(null);
  const [deviceIdentity, setDeviceIdentity] = useState<DeviceIdentityPublic | null>(null);
  const [storedVaultIterations, setStoredVaultIterations] = useState<number>(HIGH_KDF_ITERATIONS);

  const [state, setState] = useState<VesperState | null>(null);
  const [uiCoverActive, setUiCoverActive] = useState(false);

  const [filter, setFilter] = useState<FilterTab>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [inspectorOpen, setInspectorOpen] = useState(true);
  const [showNewChat, setShowNewChat] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [mobileView, setMobileView] = useState<ActiveMobileView>('list');
  const [tabHidden, setTabHidden] = useState(false);
  const [isDesktop, setIsDesktop] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth >= 1024 : true
  );
  const [isOnline, setIsOnline] = useState(() =>
    typeof navigator !== 'undefined' ? navigator.onLine : true
  );
  const [vaultLockEpoch, setVaultLockEpoch] = useState(0);
  const [toast, setToast] = useState<{ message: string; tone: 'info' | 'error' } | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  const relayClient = useMemo(() => {
    try {
      const configuredUrl = getConfiguredRelayUrl();
      return configuredUrl ? new VesperRelayClient({ baseUrl: configuredUrl }) : null;
    } catch {
      return null;
    }
  }, []);

  const [wsTransportMode, setWsTransportMode] = useState<TransportMode>('local-only');
  const [queuedCount, setQueuedCount] = useState<number>(0);
  const [peerTypingByConv, setPeerTypingByConv] = useState<Record<string, boolean>>({});
  const wsClientRef = useRef<VesperWsClient | null>(null);
  const typingExpireTimersRef = useRef<Record<string, number>>({});

  const refreshOutboxCount = useCallback(async () => {
    try {
      const count = await defaultContactOutbox.countPending();
      setQueuedCount(count);
    } catch {
      // Ignore transient Dexie closed errors on lock/wipe
    }
  }, []);

  const effectiveTransportMode: TransportMode = !isOnline
    ? 'offline'
    : !relayClient
      ? 'local-only'
      : wsTransportMode;

  const notify = useCallback((message: string, tone: 'info' | 'error' = 'info') => {
    setToast({ message, tone });
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
    }, tone === 'error' ? 4200 : 2800);
  }, []);

  // Boot: ensure non-extractable ECDSA P-256 device identity & check encrypted Dexie vault metadata
  const bootstrap = useCallback(async () => {
    setBootPhase('booting');
    setBootError(null);
    try {
      // Remove any legacy unencrypted prototype storage key if present
      try {
        window.localStorage.removeItem('vesper_workspace_v1');
      } catch {
        // ignore storage access errors
      }

      const identity = await defaultCryptoProvider.getDeviceIdentity();
      setDeviceIdentity(identity);

      const meta = await secretCodec.getMetadata();
      if (meta) {
        setStoredVaultIterations(meta.iterations);
        setBootPhase('locked');
      } else {
        setStoredVaultIterations(HIGH_KDF_ITERATIONS);
        setBootPhase('needs-setup');
      }
    } catch (err) {
      setBootError(
        err instanceof Error
          ? err.message
          : 'Failed to initialize non-extractable device identity or IndexedDB vault.'
      );
      setBootPhase('error');
    }
  }, []);

  useEffect(() => {
    void bootstrap();
  }, [bootstrap]);

  // Responsive breakpoint listener (matches Tailwind lg: 1024px)
  useEffect(() => {
    const mq = window.matchMedia('(min-width: 1024px)');
    const update = () => setIsDesktop(mq.matches);
    update();
    mq.addEventListener('change', update);
    return () => mq.removeEventListener('change', update);
  }, []);

  // Escape key closes overlays
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (showNewChat) {
        setShowNewChat(false);
      } else if (showSettings) {
        setShowSettings(false);
      } else if (!isDesktop && mobileView === 'verify') {
        setMobileView('thread');
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [showNewChat, showSettings, isDesktop, mobileView]);

  // Online / offline network listener
  useEffect(() => {
    const onOnline = () => setIsOnline(true);
    const onOffline = () => setIsOnline(false);
    window.addEventListener('online', onOnline);
    window.addEventListener('offline', onOffline);
    return () => {
      window.removeEventListener('online', onOnline);
      window.removeEventListener('offline', onOffline);
    };
  }, []);

  // Screenshot blocking: blur contents when document loses visibility
  useEffect(() => {
    const onVisibility = () => setTabHidden(document.hidden);
    document.addEventListener('visibilitychange', onVisibility);
    return () => document.removeEventListener('visibilitychange', onVisibility);
  }, []);

  const lockCryptographicVault = useCallback(() => {
    wsClientRef.current?.stop();
    wsClientRef.current = null;
    relayClient?.clearSession();
    for (const timerId of Object.values(typingExpireTimersRef.current)) {
      window.clearTimeout(timerId);
    }
    typingExpireTimersRef.current = {};
    setPeerTypingByConv({});
    setWsTransportMode('local-only');
    secretCodec.lock();
    clearWorkspaceMemoryCaches();
    setVaultLockEpoch((e) => e + 1);
    setState(null);
    setUiCoverActive(false);
    setShowNewChat(false);
    setShowSettings(false);
    setBootPhase('locked');
  }, [relayClient]);

  // Disappearing messages cleanup (purges BOTH message metadata AND encrypted vesper-media chunks)
  useEffect(() => {
    if (bootPhase !== 'unlocked' || !state) return;
    const interval = window.setInterval(() => {
      const now = Date.now();
      const expired: Array<{ id: string; mediaId?: string }> = [];
      setState((prev) => {
        if (!prev) return prev;
        let changed = false;
        const nextConvs = prev.conversations.map((conv) => {
          const ttl = getTimerShortMs(conv.disappearingTimer);
          if (!ttl) return conv;
          const kept = conv.messages.filter((m) => {
            const keep = now - m.createdAt < ttl;
            if (!keep) {
              expired.push({ id: m.id, mediaId: m.mediaDescriptor?.mediaId ?? m.mediaId });
            }
            return keep;
          });
          if (kept.length !== conv.messages.length) {
            changed = true;
            return { ...conv, messages: kept };
          }
          return conv;
        });
        return changed ? { ...prev, conversations: nextConvs } : prev;
      });
      for (const item of expired) {
        void deleteEncryptedMessage(item.id, item.mediaId);
      }
    }, 30000);
    return () => window.clearInterval(interval);
  }, [bootPhase, state !== null]);

  // Vault auto-lock inactivity timer
  useEffect(() => {
    if (bootPhase !== 'unlocked' || !state) return;
    if (state.settings.autoLockTimeout === 'now') {
      const onHide = () => {
        if (document.hidden) lockCryptographicVault();
      };
      document.addEventListener('visibilitychange', onHide);
      return () => document.removeEventListener('visibilitychange', onHide);
    }
    const msMap: Record<string, number> = {
      '1m': 60 * 1000,
      '5m': 5 * 60 * 1000,
      '15m': 15 * 60 * 1000,
    };
    const timeoutMs = msMap[state.settings.autoLockTimeout];
    if (!timeoutMs) return;

    let timer = window.setTimeout(lockCryptographicVault, timeoutMs);
    const reset = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(lockCryptographicVault, timeoutMs);
    };
    const events: Array<keyof WindowEventMap> = ['pointerdown', 'keydown', 'scroll'];
    events.forEach((ev) => window.addEventListener(ev, reset, { passive: true }));
    return () => {
      window.clearTimeout(timer);
      events.forEach((ev) => window.removeEventListener(ev, reset));
    };
  }, [bootPhase, state?.settings.autoLockTimeout, lockCryptographicVault]);

  // Process incoming #k= or #pair= URL fragment once the vault is unlocked, then scrub URL hash
  const handleConsumeUrlFragment = useCallback(
    async (unlockedState: VesperState, identity: DeviceIdentityPublic) => {
      const rawHash = window.location.hash;
      if (!rawHash || rawHash.length < 4) return;
      const fullUrl = window.location.href;

      try {
        if (rawHash.includes('k=')) {
          const parsed = parsePublicGuestInviteLink(fullUrl);
          const formattedFp = formatFingerprint(parsed.senderFingerprint);
          const safetyNumber = await generateSafetyNumber(
            identity.fingerprintFormatted,
            formattedFp
          );
          const newContact: Contact = {
            id: `c-frag-${Date.now()}`,
            name: parsed.senderName,
            initials: getInitials(parsed.senderName),
            verified: false,
            keyFingerprint: formattedFp,
            safetyNumber,
            isDemo: false,
          };
          const newConv: Conversation = {
            id: parsed.threadId,
            name: parsed.senderName,
            initials: newContact.initials,
            category: 'encrypted',
            pinned: false,
            verified: false,
            online: false,
            statusLabel: 'Unverified · Static Key',
            unreadCount: 0,
            lastTimestamp: formatTimeNow(),
            keyFingerprint: formattedFp,
            safetyNumber,
            disappearingTimer: '1h',
            p2pDirect: false,
            burnAfterReading: false,
            messages: [],
            isDemo: false,
            protocolId: parsed.protocolId,
            securityTier: STATIC_SECURITY_TIER,
          };
          const existingMatch = unlockedState.conversations.find(
            (c) => c.id === newConv.id || c.name.toLowerCase() === newConv.name.toLowerCase()
          );
          if (existingMatch && existingMatch.keyFingerprint !== formattedFp) {
            // Peer key changed for an existing thread/contact — block silent trust update!
            const keyChangedConv: Conversation = {
              ...existingMatch,
              verified: false,
              keyFingerprint: formattedFp,
              safetyNumber,
              keyChangedWarning: {
                previousFingerprint: existingMatch.trustedKeyFingerprint ?? existingMatch.keyFingerprint,
                newFingerprint: formattedFp,
                detectedAt: Date.now(),
                reason: 'Incoming #k= invite presented a different peer identity fingerprint.',
              },
            };
            await getOrCreateConversationSessionKey(keyChangedConv.id, parsed.sessionKey);
            await saveConversationMeta(keyChangedConv);
            setState((prev) => {
              const base = prev ?? unlockedState;
              return {
                ...base,
                activeConversationId: keyChangedConv.id,
                conversations: base.conversations.map((c) =>
                  c.id === keyChangedConv.id ? keyChangedConv : c
                ),
              };
            });
            notify(
              `Security warning: ${parsed.senderName}’s identity key changed. Re-verify before sending.`,
              'error'
            );
          } else {
            await getOrCreateConversationSessionKey(newConv.id, parsed.sessionKey);
            await saveContactRecord(newContact);
            await saveConversationMeta(newConv);

            setState((prev) => {
              const base = prev ?? unlockedState;
              const exists = base.conversations.some((c) => c.id === newConv.id);
              return {
                ...base,
                activeConversationId: newConv.id,
                contacts: [newContact, ...base.contacts],
                conversations: exists ? base.conversations : [newConv, ...base.conversations],
              };
            });
            notify(`Joined encrypted invite from ${parsed.senderName}`);
          }
        } else if (rawHash.includes('pair=')) {
          const parsed = parsePairingLink(fullUrl);
          const formattedFp = formatFingerprint(parsed.deviceFingerprint);
          const pairedDev: LinkedDevice = {
            id: `dev-pair-${Date.now()}`,
            name: parsed.deviceLabel,
            kind: 'phone',
            statusText: `Paired via #pair= · ${formattedFp.slice(0, 11)}`,
            isCurrent: false,
            revoked: false,
            lastSeen: 'Just now',
            fingerprint: formattedFp,
          };
          await saveDeviceRecord(pairedDev);
          setState((prev) => {
            const base = prev ?? unlockedState;
            return { ...base, devices: [...base.devices, pairedDev] };
          });
          notify(`Paired companion device: ${parsed.deviceLabel}`);
        }
      } catch (err) {
        notify(
          err instanceof Error
            ? `Rejected unsafe link fragment: ${err.message}`
            : 'Rejected invalid link fragment',
          'error'
        );
      } finally {
        // Scrub secret #fragment from browser history immediately
        window.history.replaceState(
          null,
          '',
          `${window.location.pathname}${window.location.search}`
        );
      }
    },
    [notify]
  );

  const handleCreateVault = async (params: {
    passphrase: string;
    iterations: number;
    loadDemoWorkspace: boolean;
  }) => {
    if (!deviceIdentity) {
      throw new Error('Device identity not initialized.');
    }
    const meta = await secretCodec.initializeVault(params.passphrase, params.iterations);
    setStoredVaultIterations(meta.iterations);

    const initialState = params.loadDemoWorkspace
      ? await buildDemoWorkspaceState(
          deviceIdentity.fingerprintFormatted,
          deviceIdentity.deviceId,
          meta.iterations
        )
      : createEmptyWorkspaceState(
          deviceIdentity.fingerprintFormatted,
          deviceIdentity.deviceId,
          meta.iterations
        );

    await persistFullWorkspace(initialState, deviceIdentity.deviceId);
    setState(initialState);
    setBootPhase('unlocked');
    notify(
      params.loadDemoWorkspace
        ? 'Encrypted vault initialized with local demo threads'
        : 'Encrypted vault initialized'
    );
    await handleConsumeUrlFragment(initialState, deviceIdentity);
  };

  const handleUnlockVault = async (passphrase: string) => {
    if (!deviceIdentity) {
      throw new Error('Device identity not initialized.');
    }
    const meta = await secretCodec.unlockVault(passphrase);
    setStoredVaultIterations(meta.iterations);

    const fallback = createEmptyWorkspaceState(
      deviceIdentity.fingerprintFormatted,
      deviceIdentity.deviceId,
      meta.iterations
    );
    const loaded = await loadEncryptedWorkspace(
      fallback.identity,
      fallback.settings,
      deviceIdentity.deviceId
    );
    setState(loaded);
    setBootPhase('unlocked');
    notify('Encrypted vault unlocked');
    await handleConsumeUrlFragment(loaded, deviceIdentity);
  };

  const handleLoadDemoWorkspace = async () => {
    if (!deviceIdentity || !state) return;
    const demo = await buildDemoWorkspaceState(
      deviceIdentity.fingerprintFormatted,
      deviceIdentity.deviceId,
      state.settings.kdfIterations
    );

    const existingIds = new Set(state.conversations.map((c) => c.id));
    const mergedConvs = [
      ...state.conversations,
      ...demo.conversations.filter((c) => !existingIds.has(c.id)),
    ];
    const existingContactIds = new Set(state.contacts.map((c) => c.id));
    const mergedContacts = [
      ...state.contacts,
      ...demo.contacts.filter((c) => !existingContactIds.has(c.id)),
    ];
    const existingDeviceIds = new Set(state.devices.map((d) => d.id));
    const mergedDevices = [
      ...state.devices,
      ...demo.devices.filter((d) => !existingDeviceIds.has(d.id)),
    ];

    const nextState: VesperState = {
      ...state,
      conversations: mergedConvs,
      contacts: mergedContacts,
      devices: mergedDevices,
      activeConversationId: state.activeConversationId || mergedConvs[0]?.id || '',
    };

    await persistFullWorkspace(nextState, deviceIdentity.deviceId);
    setState(nextState);
    notify('Loaded local demo threads into encrypted vault');
  };

  const activeConversation = useMemo<Conversation | null>(() => {
    if (!state || state.conversations.length === 0) return null;
    return (
      state.conversations.find((c) => c.id === state.activeConversationId) ??
      state.conversations[0]
    );
  }, [state]);

  // Flush queued disk-first encrypted outbox envelopes whenever online & unlocked
  const flushEncryptedOutbox = useCallback(async () => {
    if (!relayClient || !isOnline || bootPhase !== 'unlocked' || !deviceIdentity) return;
    const summary = await defaultContactOutbox.flushQueued(async (row) => {
      const res = await relayClient.postMessage(
        row.conversationId,
        row.clientMessageId,
        row.cipherEnvelope
      );
      return { seq: res.seq, duplicate: res.duplicate };
    });

    if (summary.sent.length > 0 || summary.blocked.length > 0) {
      const sentIds = new Set(summary.sent.map((r) => r.clientMessageId));
      const blockedMap = new Map(summary.blocked.map((r) => [r.clientMessageId, r.lastError]));
      setState((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          conversations: prev.conversations.map((c) => ({
            ...c,
            messages: c.messages.map((m) => {
              const key = m.clientMessageId ?? m.id;
              if (sentIds.has(key)) {
                const updated: ChatMessage = { ...m, status: 'sent', statusError: undefined };
                void saveEncryptedMessage(c.id, deviceIdentity.deviceId, updated, false);
                return updated;
              }
              if (blockedMap.has(key)) {
                const updated: ChatMessage = {
                  ...m,
                  status: 'blocked',
                  statusError: blockedMap.get(key) ?? 'Rejected by relay policy.',
                };
                void saveEncryptedMessage(c.id, deviceIdentity.deviceId, updated, false);
                return updated;
              }
              return m;
            }),
          })),
        };
      });
    }
    await refreshOutboxCount();
  }, [relayClient, isOnline, bootPhase, deviceIdentity, refreshOutboxCount]);

  useEffect(() => {
    if (bootPhase !== 'unlocked') return;
    void refreshOutboxCount();
    if (isOnline && relayClient) {
      void flushEncryptedOutbox();
    }
  }, [bootPhase, isOnline, relayClient, refreshOutboxCount, flushEncryptedOutbox]);

  // Subscribe to real-time Durable Object WebSocket Hibernation transport for active non-demo thread
  const activeThreadId = activeConversation && !activeConversation.isDemo ? activeConversation.id : null;
  const activeThreadLastSeq = activeConversation?.lastRelaySeq ?? 0;

  useEffect(() => {
    if (bootPhase !== 'unlocked' || !relayClient || !activeThreadId || !deviceIdentity) {
      wsClientRef.current?.stop();
      wsClientRef.current = null;
      setWsTransportMode('local-only');
      return;
    }

    const client = new VesperWsClient({
      relayClient,
      threadId: activeThreadId,
      initialLastSeq: activeThreadLastSeq,
      callbacks: {
        onModeChange: (mode) => {
          setWsTransportMode(mode);
          if (mode === 'direct-ws') {
            void flushEncryptedOutbox();
          }
        },
        onMessages: (wireMessages: RelayWireMessage[], lastSeq: number) => {
          void (async () => {
            const decrypted: ChatMessage[] = [];
            for (const wire of wireMessages) {
              const msg = await decryptIncomingRelayMessage({
                conversationId: activeThreadId,
                localDeviceId: deviceIdentity.deviceId,
                senderDeviceId: wire.senderDeviceId,
                clientMessageId: wire.clientMessageId,
                cipherEnvelope: wire.cipherEnvelope,
                seq: wire.seq,
                createdAt: wire.createdAt,
                timestamp: new Date(wire.createdAt).toLocaleTimeString([], {
                  hour: '2-digit',
                  minute: '2-digit',
                }),
              });
              decrypted.push(msg);
              if (!msg.decryptionError) {
                void saveEncryptedMessage(
                  activeThreadId,
                  wire.senderDeviceId,
                  msg,
                  false,
                  wire.cipherEnvelope
                );
                if (wire.senderDeviceId !== deviceIdentity.deviceId) {
                  client.sendReceipt(wire.clientMessageId, 'read');
                }
              }
            }

            setState((prev) => {
              if (!prev) return prev;
              return {
                ...prev,
                conversations: prev.conversations.map((c) => {
                  if (c.id !== activeThreadId) return c;
                  const knownIds = new Set(c.messages.map((m) => m.clientMessageId ?? m.id));
                  const fresh = decrypted.filter((m) => !knownIds.has(m.clientMessageId ?? m.id));
                  const updatedConv: Conversation = {
                    ...c,
                    lastRelaySeq: Math.max(c.lastRelaySeq ?? 0, lastSeq),
                    ...(fresh.length > 0
                      ? {
                          lastTimestamp: fresh[fresh.length - 1].timestamp,
                          messages: [...c.messages, ...fresh],
                        }
                      : {}),
                  };
                  void saveConversationMeta(updatedConv);
                  return updatedConv;
                }),
              };
            });
          })();
        },
        onReceipt: (receipt) => {
          setState((prev) => {
            if (!prev) return prev;
            return {
              ...prev,
              conversations: prev.conversations.map((c) =>
                c.id === activeThreadId
                  ? {
                      ...c,
                      messages: c.messages.map((m) => {
                        if ((m.clientMessageId ?? m.id) !== receipt.clientMessageId) return m;
                        const nextStatus =
                          receipt.receiptType === 'read' ? 'read' : 'delivered';
                        return { ...m, status: nextStatus };
                      }),
                    }
                  : c
              ),
            };
          });
        },
        onTyping: (typing) => {
          if (typing.senderDeviceId === deviceIdentity.deviceId) return;
          setPeerTypingByConv((prev) => ({ ...prev, [activeThreadId]: typing.isTyping }));
          if (typingExpireTimersRef.current[activeThreadId]) {
            window.clearTimeout(typingExpireTimersRef.current[activeThreadId]);
          }
          if (typing.isTyping) {
            typingExpireTimersRef.current[activeThreadId] = window.setTimeout(() => {
              setPeerTypingByConv((prev) => ({ ...prev, [activeThreadId]: false }));
            }, 4000);
          }
        },
      },
    });

    wsClientRef.current = client;
    client.start();

    return () => {
      client.stop();
      if (wsClientRef.current === client) {
        wsClientRef.current = null;
      }
    };
  }, [bootPhase, relayClient, activeThreadId, deviceIdentity, flushEncryptedOutbox]);

  const handleTypingChange = useCallback(
    (conversationId: string, isTyping: boolean) => {
      if (!state?.settings.typingIndicatorsEnabled) return;
      if (activeThreadId !== conversationId) return;
      wsClientRef.current?.sendTyping(isTyping, true);
    },
    [state?.settings.typingIndicatorsEnabled, activeThreadId]
  );

  const handleTogglePushWake = useCallback(
    async (next: boolean) => {
      if (!relayClient) {
        notify('Relay URL is not configured; push notifications unavailable.', 'error');
        return;
      }
      if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
        notify('Web Push API is unavailable in this browser.', 'error');
        return;
      }
      try {
        if (!next) {
          const reg = await navigator.serviceWorker.getRegistration('/vesper-push-sw.js');
          const sub = await reg?.pushManager.getSubscription();
          if (sub) {
            await relayClient.unsubscribePush(sub.endpoint);
            await sub.unsubscribe();
          }
          handleUpdateSettings({ pushWakeEnabled: false });
          notify('Wake-only push notifications disabled');
          return;
        }

        const config = await relayClient.getPushConfig();
        if (!config.enabled || !config.vapidPublicKey) {
          notify('Push notifications are disabled on the configured relay.', 'error');
          return;
        }

        const permission = await Notification.requestPermission();
        if (permission !== 'granted') {
          notify('Notification permission denied by browser.', 'error');
          return;
        }

        const reg = await navigator.serviceWorker.register('/vesper-push-sw.js');
        const appServerKeyBytes = base64UrlToBytes(config.vapidPublicKey);
        const appServerKeyBuffer = appServerKeyBytes.buffer.slice(
          appServerKeyBytes.byteOffset,
          appServerKeyBytes.byteOffset + appServerKeyBytes.byteLength
        ) as ArrayBuffer;
        const sub = await reg.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: appServerKeyBuffer,
        });

        const p256dh = sub.getKey('p256dh');
        const auth = sub.getKey('auth');
        if (!p256dh || !auth) {
          throw new Error('Browser push subscription keys unavailable.');
        }

        await relayClient.subscribePush({
          endpoint: sub.endpoint,
          keys: {
            p256dh: bytesToBase64Url(new Uint8Array(p256dh)),
            auth: bytesToBase64Url(new Uint8Array(auth)),
          },
        });
        handleUpdateSettings({ pushWakeEnabled: true });
        notify('Wake-only push notifications enabled (zero plaintext)');
      } catch (err) {
        notify(
          err instanceof Error ? err.message : 'Failed to update push notification subscription.',
          'error'
        );
      }
    },
    [relayClient, notify]
  );

  const handleSelectConversation = (id: string) => {
    setState((prev) => {
      if (!prev) return prev;
      const target = prev.conversations.find((c) => c.id === id);
      const nextConvs = prev.conversations.map((c) =>
        c.id === id ? { ...c, unreadCount: 0 } : c
      );
      if (target && target.unreadCount > 0) {
        void saveConversationMeta({ ...target, unreadCount: 0 });
      }
      return {
        ...prev,
        activeConversationId: id,
        conversations: nextConvs,
      };
    });
    if (!isDesktop) {
      setMobileView('thread');
    }
  };

  const handleSendMessage = async (
    conversationId: string,
    payload: Omit<ChatMessage, 'id' | 'timestamp' | 'createdAt'>
  ) => {
    if (!deviceIdentity || !state) {
      throw new Error('Vault is locked.');
    }
    const targetConv = state.conversations.find((c) => c.id === conversationId);
    const isBlockedByKeyChange = Boolean(targetConv?.keyChangedWarning);
    const initialStatus = isBlockedByKeyChange
      ? 'blocked'
      : !isOnline
        ? 'queued'
        : payload.status ?? 'sending';

    const newMsgId = `msg-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const timestamp = formatTimeNow();
    const msg: ChatMessage = {
      ...payload,
      clientMessageId: newMsgId,
      status: initialStatus,
      ...(isBlockedByKeyChange
        ? { statusError: 'Blocked: peer key changed. Re-verify safety number first.' }
        : !isOnline
          ? { statusError: 'Queued locally while offline.' }
          : {}),
      id: newMsgId,
      timestamp,
      createdAt: Date.now(),
    };

    let cipherEnvelope: string | undefined;
    try {
      // Encrypt and persist to Dexie FIRST (fail-closed)
      cipherEnvelope = await saveEncryptedMessage(
        conversationId,
        deviceIdentity.deviceId,
        msg,
        false
      );
      // Persist to disk-first encrypted outbox BEFORE calling relay (when relay is active & non-demo)
      if (relayClient && !targetConv?.isDemo && !isBlockedByKeyChange && cipherEnvelope) {
        await defaultContactOutbox.enqueue({
          id: newMsgId,
          clientMessageId: newMsgId,
          conversationId,
          cipherEnvelope,
          createdAt: msg.createdAt,
        });
        await refreshOutboxCount();
      }
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : 'Encryption failed.';
      const failedMsg: ChatMessage = {
        ...msg,
        status: 'failed',
        statusError: errMessage,
      };
      setState((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          conversations: prev.conversations.map((c) =>
            c.id === conversationId ? { ...c, messages: [...c.messages, failedMsg] } : c
          ),
        };
      });
      notify(`Failed to seal message: ${errMessage}`, 'error');
      return;
    }

    setState((prev) => {
      if (!prev) return prev;
      const nextConvs = prev.conversations.map((c) => {
        if (c.id !== conversationId) return c;
        const updated = {
          ...c,
          lastTimestamp: timestamp,
          messages: [...c.messages, msg],
        };
        void saveConversationMeta(updated);
        return updated;
      });
      return { ...prev, conversations: nextConvs };
    });

    if (isBlockedByKeyChange) {
      notify('Message blocked until peer’s changed identity key is verified', 'error');
      return;
    }

    if (!isOnline) {
      notify('Encrypted & queued locally while offline');
      return;
    }

    // Real Cloudflare Worker Relay delivery via disk-first encrypted outbox
    if (relayClient && !targetConv?.isDemo && cipherEnvelope) {
      const outcome = await defaultContactOutbox.deliverOne(newMsgId, async (row) => {
        const res = await relayClient.postMessage(
          row.conversationId,
          row.clientMessageId,
          row.cipherEnvelope
        );
        return { seq: res.seq, duplicate: res.duplicate };
      });
      await refreshOutboxCount();

      const nextStatus = outcome.delivered
        ? 'sent'
        : outcome.row.status === 'blocked'
          ? 'blocked'
          : 'queued';
      const updatedMsg: ChatMessage = {
        ...msg,
        status: nextStatus,
        relaySeq: outcome.seq,
        statusError: outcome.delivered ? undefined : outcome.row.lastError,
      };
      await saveEncryptedMessage(
        conversationId,
        deviceIdentity.deviceId,
        updatedMsg,
        false,
        cipherEnvelope
      );
      setState((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          conversations: prev.conversations.map((c) =>
            c.id === conversationId
              ? {
                  ...c,
                  lastRelaySeq: Math.max(c.lastRelaySeq ?? 0, outcome.seq ?? 0),
                  messages: c.messages.map((m) => (m.id === newMsgId ? updatedMsg : m)),
                }
              : c
          ),
        };
      });
      if (nextStatus === 'blocked') {
        notify(`Relay rejected message (${outcome.row.lastHttpStatus}): manual retry or discard`, 'error');
      } else if (nextStatus === 'queued') {
        notify('Relay temporarily unreachable — encrypted message queued locally');
      }
      return;
    }

    // Local-vault-only transition: sending -> sent -> delivered
    window.setTimeout(() => {
      setState((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          conversations: prev.conversations.map((c) =>
            c.id === conversationId
              ? {
                  ...c,
                  messages: c.messages.map((m) => {
                    if (m.id !== newMsgId || m.status !== 'sending') return m;
                    const sentMsg: ChatMessage = { ...m, status: 'sent', statusError: undefined };
                    void saveEncryptedMessage(
                      conversationId,
                      deviceIdentity.deviceId,
                      sentMsg,
                      false,
                      cipherEnvelope
                    );
                    return sentMsg;
                  }),
                }
              : c
          ),
        };
      });
    }, 350);

    window.setTimeout(() => {
      setState((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          conversations: prev.conversations.map((c) =>
            c.id === conversationId
              ? {
                  ...c,
                  messages: c.messages.map((m) => {
                    if (m.id !== newMsgId || (m.status !== 'sent' && m.status !== 'sending')) {
                      return m;
                    }
                    const deliveredMsg: ChatMessage = {
                      ...m,
                      status: 'delivered',
                      statusError: undefined,
                    };
                    void saveEncryptedMessage(
                      conversationId,
                      deviceIdentity.deviceId,
                      deliveredMsg,
                      false,
                      cipherEnvelope
                    );
                    return deliveredMsg;
                  }),
                }
              : c
          ),
        };
      });
    }, 950);
  };

  const handleRetryMessage = async (conversationId: string, messageId: string) => {
    if (!deviceIdentity || !state) return;
    const conv = state.conversations.find((c) => c.id === conversationId);
    const msg = conv?.messages.find((m) => m.id === messageId);
    if (!conv || !msg) return;

    if (conv.keyChangedWarning) {
      notify('Still blocked: inspect and re-verify the peer’s changed key first.', 'error');
      return;
    }
    if (!isOnline) {
      notify('Still offline: message will remain queued until reconnected.', 'error');
      return;
    }

    const retrying: ChatMessage = { ...msg, status: 'sending', statusError: undefined };
    setState((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        conversations: prev.conversations.map((c) =>
          c.id === conversationId
            ? { ...c, messages: c.messages.map((m) => (m.id === messageId ? retrying : m)) }
            : c
        ),
      };
    });

    try {
      // If relay is active and item exists in disk-first outbox, replay verbatim without re-encrypting
      if (relayClient && !conv.isDemo) {
        const outboxId = msg.clientMessageId ?? msg.id;
        const outcome = await defaultContactOutbox.retryManual(outboxId, async (row) => {
          const res = await relayClient.postMessage(
            row.conversationId,
            row.clientMessageId,
            row.cipherEnvelope
          );
          return { seq: res.seq, duplicate: res.duplicate };
        });
        await refreshOutboxCount();
        const nextStatus = outcome.delivered
          ? 'sent'
          : outcome.row.status === 'blocked'
            ? 'blocked'
            : 'queued';
        const updated: ChatMessage = {
          ...retrying,
          status: nextStatus,
          relaySeq: outcome.seq,
          statusError: outcome.delivered ? undefined : outcome.row.lastError,
        };
        await saveEncryptedMessage(
          conversationId,
          deviceIdentity.deviceId,
          updated,
          false,
          outcome.row.cipherEnvelope
        );
        setState((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            conversations: prev.conversations.map((c) =>
              c.id === conversationId
                ? { ...c, messages: c.messages.map((m) => (m.id === messageId ? updated : m)) }
                : c
            ),
          };
        });
        notify(
          outcome.delivered
            ? 'Persisted encrypted envelope delivered without re-encryption'
            : outcome.row.lastError ?? 'Retry deferred',
          outcome.delivered ? 'info' : 'error'
        );
        return;
      }

      const env = await saveEncryptedMessage(conversationId, deviceIdentity.deviceId, retrying, false);
      const sentMsg: ChatMessage = { ...retrying, status: 'sent', statusError: undefined };
      await saveEncryptedMessage(conversationId, deviceIdentity.deviceId, sentMsg, false, env);
      setState((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          conversations: prev.conversations.map((c) =>
            c.id === conversationId
              ? { ...c, messages: c.messages.map((m) => (m.id === messageId ? sentMsg : m)) }
              : c
          ),
        };
      });
      notify('Encrypted message retried and sealed');
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : 'Retry failed.';
      const failedMsg: ChatMessage = { ...retrying, status: 'failed', statusError: errMsg };
      setState((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          conversations: prev.conversations.map((c) =>
            c.id === conversationId
              ? { ...c, messages: c.messages.map((m) => (m.id === messageId ? failedMsg : m)) }
              : c
          ),
        };
      });
      notify(errMsg, 'error');
    }
  };

  const handleUpdateMediaVerification = (
    conversationId: string,
    messageId: string,
    verification: MediaVerificationState
  ) => {
    setState((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        conversations: prev.conversations.map((c) =>
          c.id === conversationId
            ? {
                ...c,
                messages: c.messages.map((m) =>
                  m.id === messageId ? { ...m, mediaVerification: verification } : m
                ),
              }
            : c
        ),
      };
    });
  };

  const handleDeleteMessage = (
    conversationId: string,
    messageId: string,
    mediaId?: string
  ) => {
    void deleteEncryptedMessage(messageId, mediaId).then(() => refreshOutboxCount());
    void defaultContactOutbox.discard(messageId);
    setState((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        conversations: prev.conversations.map((c) =>
          c.id === conversationId
            ? { ...c, messages: c.messages.filter((m) => m.id !== messageId) }
            : c
        ),
      };
    });
    notify(
      mediaId
        ? 'Message and encrypted media chunks purged from IndexedDB'
        : 'Message purged from encrypted vault'
    );
  };

  const handleDraftChange = (conversationId: string, draft: string) => {
    setState((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        conversations: prev.conversations.map((c) =>
          c.id === conversationId ? { ...c, draft } : c
        ),
      };
    });
  };

  const handleTimerChange = (conversationId: string, timer: DisappearingTimer) => {
    setState((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        conversations: prev.conversations.map((c) => {
          if (c.id !== conversationId) return c;
          const updated = { ...c, disappearingTimer: timer };
          void saveConversationMeta(updated);
          return updated;
        }),
      };
    });
  };

  const handleToggleBurn = (conversationId: string, next: boolean) => {
    setState((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        conversations: prev.conversations.map((c) => {
          if (c.id !== conversationId) return c;
          const updated = { ...c, burnAfterReading: next };
          void saveConversationMeta(updated);
          return updated;
        }),
      };
    });
  };

  const handleToggleVerified = (conversationId: string, next: boolean) => {
    setState((prev) => {
      if (!prev) return prev;
      const target = prev.conversations.find((c) => c.id === conversationId);
      return {
        ...prev,
        conversations: prev.conversations.map((c) => {
          if (c.id !== conversationId) return c;
          const updated: Conversation = {
            ...c,
            verified: next,
            trustedKeyFingerprint: next ? c.keyFingerprint : c.trustedKeyFingerprint,
            keyChangedWarning: next ? undefined : c.keyChangedWarning,
          };
          void saveConversationMeta(updated);
          return updated;
        }),
        contacts: prev.contacts.map((ct) => {
          if (!target || ct.name !== target.name) return ct;
          const updated = { ...ct, verified: next, keyFingerprint: target.keyFingerprint };
          void saveContactRecord(updated);
          return updated;
        }),
      };
    });
  };

  const handleStartChat = async (
    contact: Contact,
    options: { burnAfterReading: boolean; explicitSessionKey?: Uint8Array; threadId?: string }
  ) => {
    if (!state) return;
    const existing = state.conversations.find(
      (c) =>
        (options.threadId && c.id === options.threadId) ||
        c.keyFingerprint === contact.keyFingerprint ||
        c.name.toLowerCase() === contact.name.toLowerCase()
    );

    if (existing) {
      if (options.explicitSessionKey) {
        await getOrCreateConversationSessionKey(existing.id, options.explicitSessionKey);
      }
      const keyChanged =
        existing.keyFingerprint !== contact.keyFingerprint &&
        Boolean(existing.keyFingerprint);

      const updatedExisting: Conversation = {
        ...existing,
        unreadCount: 0,
        burnAfterReading: options.burnAfterReading,
        ...(keyChanged
          ? {
              verified: false,
              keyFingerprint: contact.keyFingerprint,
              safetyNumber: contact.safetyNumber,
              keyChangedWarning: {
                previousFingerprint: existing.trustedKeyFingerprint ?? existing.keyFingerprint,
                newFingerprint: contact.keyFingerprint,
                detectedAt: Date.now(),
                reason: 'A new session key or contact fingerprint replaced the previously pinned identity key.',
              },
            }
          : {}),
      };
      await saveConversationMeta(updatedExisting);
      setState((prev) =>
        prev
          ? {
              ...prev,
              activeConversationId: existing.id,
              conversations: prev.conversations.map((c) =>
                c.id === existing.id ? updatedExisting : c
              ),
            }
          : prev
      );
      if (keyChanged) {
        setShowNewChat(false);
        if (!isDesktop) setMobileView('thread');
        notify(
          `Security warning: ${contact.name}’s identity key changed. Verify safety number before sending.`,
          'error'
        );
        return;
      }
    } else {
      const convId = options.threadId ?? `conv-${Date.now()}`;
      await getOrCreateConversationSessionKey(convId, options.explicitSessionKey);

      const newConv: Conversation = {
        id: convId,
        name: contact.name,
        initials: contact.initials,
        category: 'encrypted',
        pinned: false,
        verified: false, // Honest default: new real threads start unverified
        online: false,
        statusLabel: 'Unverified · Static Key',
        unreadCount: 0,
        lastTimestamp: formatTimeNow(),
        keyFingerprint: contact.keyFingerprint,
        safetyNumber: contact.safetyNumber,
        disappearingTimer: '1h',
        p2pDirect: false,
        burnAfterReading: options.burnAfterReading,
        messages: [],
        isDemo: Boolean(contact.isDemo),
        protocolId: STATIC_PROTOCOL_ID,
        securityTier: STATIC_SECURITY_TIER,
      };
      await saveConversationMeta(newConv);

      setState((prev) =>
        prev
          ? {
              ...prev,
              activeConversationId: newConv.id,
              conversations: [newConv, ...prev.conversations],
            }
          : prev
      );
    }

    setShowNewChat(false);
    if (!isDesktop) {
      setMobileView('thread');
    }
    notify(`Encrypted session opened with ${contact.name}`);
  };

  const handleAddContact = async (contact: Contact) => {
    await saveContactRecord(contact);
    setState((prev) => (prev ? { ...prev, contacts: [contact, ...prev.contacts] } : prev));
  };

  const handleRevokeDevice = (deviceId: string) => {
    setState((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        devices: prev.devices.map((d) => {
          if (d.id !== deviceId) return d;
          const updated = { ...d, revoked: true };
          void saveDeviceRecord(updated);
          return updated;
        }),
      };
    });
  };

  const handleLinkDevice = (
    name: string,
    kind: LinkedDevice['kind'],
    fingerprint?: string
  ) => {
    const newDev: LinkedDevice = {
      id: `dev-${Date.now()}`,
      name,
      kind,
      statusText: fingerprint
        ? `Paired via #pair= · ${fingerprint.slice(0, 11)}`
        : 'Paired via #pair= link',
      isCurrent: false,
      revoked: false,
      lastSeen: 'Just now',
      fingerprint,
    };
    void saveDeviceRecord(newDev);
    setState((prev) => (prev ? { ...prev, devices: [...prev.devices, newDev] } : prev));
  };

  const handleUpdateSettings = (patch: Partial<SecuritySettings>) => {
    setState((prev) => {
      if (!prev) return prev;
      const updated = { ...prev.settings, ...patch };
      void saveSettingsRecord(updated);
      return { ...prev, settings: updated };
    });
    if (typeof patch.kdfIterations === 'number') {
      setStoredVaultIterations(patch.kdfIterations);
    }
  };

  const handleImportWorkspaceBackup = async (
    payload: BackupArchivePayload,
    sessionKeys: Record<string, Uint8Array>
  ) => {
    if (!deviceIdentity || !state) {
      throw new Error('Unlock your local vault before importing a backup.');
    }

    const importedState: VesperState = {
      identity: {
        ...payload.identity,
        keyFingerprint: deviceIdentity.fingerprintFormatted,
        deviceId: deviceIdentity.deviceId,
      },
      conversations: payload.conversations,
      contacts: payload.contacts,
      devices: payload.devices,
      settings: {
        ...state.settings,
        screenshotBlocking: payload.settings?.screenshotBlocking ?? state.settings.screenshotBlocking,
        autoLockTimeout: payload.settings?.autoLockTimeout ?? state.settings.autoLockTimeout,
      },
      activeConversationId: payload.conversations[0]?.id ?? '',
    };

    await persistFullWorkspace(importedState, deviceIdentity.deviceId, sessionKeys);
    setState(importedState);
  };

  const handleWipeAllLocalData = async () => {
    await wipeAllLocalVesperData();
    setState(null);
    setShowSettings(false);
    setShowNewChat(false);
    setUiCoverActive(false);
    setMobileView('list');
    await bootstrap();
    notify('All local databases and keys permanently wiped');
  };

  if (bootPhase === 'booting') {
    return (
      <div className="min-h-screen w-full bg-surface text-on-surface flex flex-col items-center justify-center gap-3 p-6">
        <Loader2 className="w-7 h-7 text-primary animate-spin" />
        <span className="font-label text-[14px] text-on-surface-variant">
          Initializing local WebCrypto identity…
        </span>
      </div>
    );
  }

  if (bootPhase === 'error') {
    return (
      <div className="min-h-screen w-full bg-surface text-on-surface flex flex-col items-center justify-center p-6">
        <div className="w-full max-w-md bg-surface-container border border-error/50 rounded-xl p-6 flex flex-col items-center text-center gap-3">
          <AlertTriangle className="w-8 h-8 text-error" />
          <h1 className="font-headline text-[20px] font-semibold text-on-surface">
            Vault Initialization Failed
          </h1>
          <p className="font-body text-[13px] text-on-surface-variant text-pretty">
            {bootError}
          </p>
          <button
            type="button"
            onClick={() => void bootstrap()}
            className="mt-2 px-5 py-2 rounded-full bg-primary text-on-primary font-label text-[13px] font-semibold"
          >
            Retry
          </button>
        </div>
      </div>
    );
  }

  const lockMode: LockScreenMode | null =
    bootPhase === 'needs-setup'
      ? 'setup'
      : bootPhase === 'locked'
        ? 'vault-unlock'
        : uiCoverActive && state?.settings.uiPinEnabled && state.settings.uiPinHash
          ? 'ui-pin'
          : null;

  const applyBlur = Boolean(state?.settings.screenshotBlocking && tabHidden);

  return (
    <div className="min-h-screen w-full bg-surface text-on-surface relative">
      {state && bootPhase === 'unlocked' && (
        <div className={applyBlur ? 'vesper-privacy-blur transition-[filter] duration-150' : ''}>
          {isDesktop ? (
            /* Desktop 3-Pane Workspace */
            <div
              className={`min-h-screen w-full grid bg-surface ${
                inspectorOpen && activeConversation
                  ? 'grid-cols-[320px_minmax(0,1fr)_360px]'
                  : 'grid-cols-[320px_minmax(0,1fr)]'
              }`}
            >
              <Sidebar
                identity={state.identity}
                conversations={state.conversations}
                activeConversationId={activeConversation?.id ?? ''}
                filter={filter}
                onFilterChange={setFilter}
                searchQuery={searchQuery}
                onSearchChange={setSearchQuery}
                onSelectConversation={handleSelectConversation}
                onOpenNewChat={() => setShowNewChat(true)}
                onOpenSettings={() => setShowSettings(true)}
                onLockApp={lockCryptographicVault}
                onLoadDemoWorkspace={() => void handleLoadDemoWorkspace()}
                transportMode={effectiveTransportMode}
                queuedCount={queuedCount}
              />

              <ChatThread
                conversation={activeConversation}
                inspectorOpen={inspectorOpen}
                isOnline={isOnline}
                transportMode={effectiveTransportMode}
                queuedCount={queuedCount}
                peerTyping={Boolean(activeConversation && peerTypingByConv[activeConversation.id])}
                vaultLockEpoch={vaultLockEpoch}
                onToggleInspector={() => setInspectorOpen((v) => !v)}
                onSendMessage={handleSendMessage}
                onRetryMessage={handleRetryMessage}
                onDeleteMessage={handleDeleteMessage}
                onUpdateMediaVerification={handleUpdateMediaVerification}
                onDraftChange={handleDraftChange}
                onTypingChange={handleTypingChange}
                onNotify={notify}
                onOpenNewChat={() => setShowNewChat(true)}
                onLoadDemoWorkspace={() => void handleLoadDemoWorkspace()}
              />

              {inspectorOpen && activeConversation && (
                <SecurityInspector
                  conversation={activeConversation}
                  onClose={() => setInspectorOpen(false)}
                  onTimerChange={handleTimerChange}
                  onToggleBurn={handleToggleBurn}
                  onToggleVerified={handleToggleVerified}
                  onNotify={notify}
                />
              )}
            </div>
          ) : (
            /* Mobile Single-Pane Responsive Flow */
            <div className="min-h-screen w-full bg-surface">
              {mobileView === 'list' && (
                <Sidebar
                  isMobileLayout
                  identity={state.identity}
                  conversations={state.conversations}
                  activeConversationId={activeConversation?.id ?? ''}
                  filter={filter}
                  onFilterChange={setFilter}
                  searchQuery={searchQuery}
                  onSearchChange={setSearchQuery}
                  onSelectConversation={handleSelectConversation}
                  onOpenNewChat={() => setMobileView('new-chat')}
                  onOpenSettings={() => setMobileView('settings')}
                  onLockApp={lockCryptographicVault}
                  onLoadDemoWorkspace={() => void handleLoadDemoWorkspace()}
                  transportMode={effectiveTransportMode}
                  queuedCount={queuedCount}
                />
              )}

              {mobileView === 'thread' && (
                <ChatThread
                  isMobileLayout
                  conversation={activeConversation}
                  inspectorOpen={false}
                  isOnline={isOnline}
                  transportMode={effectiveTransportMode}
                  queuedCount={queuedCount}
                  peerTyping={Boolean(activeConversation && peerTypingByConv[activeConversation.id])}
                  vaultLockEpoch={vaultLockEpoch}
                  onToggleInspector={() => setMobileView('verify')}
                  onBackMobile={() => setMobileView('list')}
                  onSendMessage={handleSendMessage}
                  onRetryMessage={handleRetryMessage}
                  onDeleteMessage={handleDeleteMessage}
                  onUpdateMediaVerification={handleUpdateMediaVerification}
                  onDraftChange={handleDraftChange}
                  onTypingChange={handleTypingChange}
                  onNotify={notify}
                  onOpenNewChat={() => setMobileView('new-chat')}
                  onLoadDemoWorkspace={() => void handleLoadDemoWorkspace()}
                />
              )}

              {mobileView === 'verify' && activeConversation && (
                <SecurityInspector
                  isMobileLayout
                  conversation={activeConversation}
                  onClose={() => setMobileView('thread')}
                  onTimerChange={handleTimerChange}
                  onToggleBurn={handleToggleBurn}
                  onToggleVerified={handleToggleVerified}
                  onNotify={notify}
                />
              )}

              {mobileView === 'new-chat' && (
                <NewSecretChatModal
                  isMobileLayout
                  identity={state.identity}
                  contacts={state.contacts}
                  onClose={() => setMobileView('list')}
                  onStartChat={handleStartChat}
                  onAddContact={handleAddContact}
                  onNotify={notify}
                />
              )}

              {mobileView === 'settings' && (
                <PrivacySettingsModal
                  isMobileLayout
                  state={state}
                  identity={state.identity}
                  devices={state.devices}
                  settings={state.settings}
                  onClose={() => setMobileView('list')}
                  onRevokeDevice={handleRevokeDevice}
                  onLinkDevice={handleLinkDevice}
                  onUpdateSettings={handleUpdateSettings}
                  onImportWorkspaceBackup={handleImportWorkspaceBackup}
                  onLockVaultNow={lockCryptographicVault}
                  onQuickUiLockNow={() => setUiCoverActive(true)}
                  onWipeAllLocalData={handleWipeAllLocalData}
                  onNotify={notify}
                  relayConfigured={Boolean(relayClient)}
                  onTogglePushWake={handleTogglePushWake}
                />
              )}
            </div>
          )}

          {/* Desktop Modals */}
          {isDesktop && showNewChat && (
            <NewSecretChatModal
              identity={state.identity}
              contacts={state.contacts}
              onClose={() => setShowNewChat(false)}
              onStartChat={handleStartChat}
              onAddContact={handleAddContact}
              onNotify={notify}
            />
          )}

          {isDesktop && showSettings && (
            <PrivacySettingsModal
              state={state}
              identity={state.identity}
              devices={state.devices}
              settings={state.settings}
              onClose={() => setShowSettings(false)}
              onRevokeDevice={handleRevokeDevice}
              onLinkDevice={handleLinkDevice}
              onUpdateSettings={handleUpdateSettings}
              onImportWorkspaceBackup={handleImportWorkspaceBackup}
              onLockVaultNow={lockCryptographicVault}
              onQuickUiLockNow={() => {
                setShowSettings(false);
                setUiCoverActive(true);
              }}
              onWipeAllLocalData={handleWipeAllLocalData}
              onNotify={notify}
              relayConfigured={Boolean(relayClient)}
              onTogglePushWake={handleTogglePushWake}
            />
          )}
        </div>
      )}

      {/* Vault Setup / Unlock / Quick UI Cover Screen */}
      {lockMode && (
        <LockScreen
          mode={lockMode}
          storedIterations={storedVaultIterations}
          uiPinHash={state?.settings.uiPinHash}
          onCreateVault={handleCreateVault}
          onUnlockVault={handleUnlockVault}
          onUnlockUiPin={() => {
            setUiCoverActive(false);
            notify('Screen cover dismissed');
          }}
          onEscalateToVaultLock={lockCryptographicVault}
        />
      )}

      {/* Subtle Toast Notification */}
      {toast && (
        <div
          role={toast.tone === 'error' ? 'alert' : 'status'}
          aria-live={toast.tone === 'error' ? 'assertive' : 'polite'}
          className={`fixed bottom-6 left-1/2 -translate-x-1/2 z-[110] inline-flex items-center gap-2 px-4 py-2 rounded-full bg-surface-container-highest border shadow-xl font-label text-[13px] font-medium max-w-[90vw] animate-vesper-enter ${
            toast.tone === 'error'
              ? 'border-error/70 text-error'
              : 'border-primary/60 text-on-surface'
          }`}
        >
          {toast.tone === 'error' ? (
            <AlertTriangle className="w-4 h-4 text-error shrink-0" />
          ) : (
            <ShieldCheck className="w-4 h-4 text-primary shrink-0" />
          )}
          <span className="truncate">{toast.message}</span>
        </div>
      )}
    </div>
  );
}

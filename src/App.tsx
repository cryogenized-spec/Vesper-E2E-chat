import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import type {
  ActiveMobileView,
  ChatMessage,
  Contact,
  Conversation,
  DisappearingTimer,
  LinkedDevice,
  SecuritySettings,
  VesperState,
} from './types/vesper';
import { INITIAL_VESPER_STATE } from './data/seed';
import { formatTimeNow, getTimerShortMs } from './utils/crypto';
import { Sidebar, type FilterTab } from './components/Sidebar';
import { ChatThread } from './components/ChatThread';
import { SecurityInspector } from './components/SecurityInspector';
import { NewSecretChatModal } from './components/NewSecretChatModal';
import { PrivacySettingsModal } from './components/PrivacySettingsModal';
import { LockScreen } from './components/LockScreen';

const STORAGE_KEY = 'vesper_workspace_v1';

function loadInitialState(): VesperState {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return INITIAL_VESPER_STATE;
    const parsed = JSON.parse(raw) as Partial<VesperState>;
    if (!parsed.conversations?.length || !parsed.identity || !parsed.settings) {
      return INITIAL_VESPER_STATE;
    }
    return {
      ...INITIAL_VESPER_STATE,
      ...parsed,
      settings: {
        ...INITIAL_VESPER_STATE.settings,
        ...parsed.settings,
      },
    };
  } catch {
    return INITIAL_VESPER_STATE;
  }
}

export default function App() {
  const [state, setState] = useState<VesperState>(loadInitialState);
  const [filter, setFilter] = useState<FilterTab>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [inspectorOpen, setInspectorOpen] = useState(true);
  const [showNewChat, setShowNewChat] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [mobileView, setMobileView] = useState<ActiveMobileView>('list');
  const [isLocked, setIsLocked] = useState(false);
  const [tabHidden, setTabHidden] = useState(false);
  const [isDesktop, setIsDesktop] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth >= 1024 : true
  );
  const [toast, setToast] = useState<string | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  const notify = useCallback((message: string) => {
    setToast(message);
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
    }, 2600);
  }, []);

  // Persist to localStorage
  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // Ignore quota errors in restricted browsing modes
    }
  }, [state]);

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

  // Screenshot blocking: blur contents when document becomes hidden (switching tabs/app switcher)
  useEffect(() => {
    const onVisibility = () => {
      setTabHidden(document.hidden);
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => document.removeEventListener('visibilitychange', onVisibility);
  }, []);

  // Periodically remove messages past their disappearing timer
  useEffect(() => {
    const interval = window.setInterval(() => {
      const now = Date.now();
      setState((prev) => {
        let changed = false;
        const nextConvs = prev.conversations.map((conv) => {
          const ttl = getTimerShortMs(conv.disappearingTimer);
          if (!ttl) return conv;
          const kept = conv.messages.filter((m) => now - m.createdAt < ttl);
          if (kept.length !== conv.messages.length) {
            changed = true;
            return { ...conv, messages: kept };
          }
          return conv;
        });
        return changed ? { ...prev, conversations: nextConvs } : prev;
      });
    }, 30000);
    return () => window.clearInterval(interval);
  }, []);

  // Auto-lock inactivity timer (for 1m, 5m, 15m; 'now' locks immediately when switching tabs)
  useEffect(() => {
    if (isLocked || !state.settings.pinEnabled) return;
    if (state.settings.autoLockTimeout === 'now') {
      const onHide = () => {
        if (document.hidden) setIsLocked(true);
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

    let timer = window.setTimeout(() => setIsLocked(true), timeoutMs);
    const reset = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => setIsLocked(true), timeoutMs);
    };
    const events: Array<keyof WindowEventMap> = ['pointerdown', 'keydown', 'scroll'];
    events.forEach((ev) => window.addEventListener(ev, reset, { passive: true }));
    return () => {
      window.clearTimeout(timer);
      events.forEach((ev) => window.removeEventListener(ev, reset));
    };
  }, [isLocked, state.settings.autoLockTimeout, state.settings.pinEnabled]);

  const activeConversation = useMemo<Conversation>(() => {
    return (
      state.conversations.find((c) => c.id === state.activeConversationId) ??
      state.conversations[0]
    );
  }, [state.conversations, state.activeConversationId]);

  const handleSelectConversation = (id: string) => {
    setState((prev) => ({
      ...prev,
      activeConversationId: id,
      conversations: prev.conversations.map((c) =>
        c.id === id ? { ...c, unreadCount: 0 } : c
      ),
    }));
    if (!isDesktop) {
      setMobileView('thread');
    }
  };

  const handleSendMessage = (
    conversationId: string,
    payload: Omit<ChatMessage, 'id' | 'timestamp' | 'createdAt'>
  ) => {
    const newMsgId = `msg-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const timestamp = formatTimeNow();
    const msg: ChatMessage = {
      ...payload,
      id: newMsgId,
      timestamp,
      createdAt: Date.now(),
    };

    setState((prev) => ({
      ...prev,
      conversations: prev.conversations.map((c) =>
        c.id === conversationId
          ? {
              ...c,
              lastTimestamp: timestamp,
              messages: [...c.messages, msg],
            }
          : c
      ),
    }));

    // Transition receipt status from sent -> read shortly after sending
    window.setTimeout(() => {
      setState((prev) => ({
        ...prev,
        conversations: prev.conversations.map((c) =>
          c.id === conversationId
            ? {
                ...c,
                messages: c.messages.map((m) =>
                  m.id === newMsgId ? { ...m, status: 'read' } : m
                ),
              }
            : c
        ),
      }));
    }, 900);
  };

  const handleDeleteMessage = (conversationId: string, messageId: string) => {
    setState((prev) => ({
      ...prev,
      conversations: prev.conversations.map((c) =>
        c.id === conversationId
          ? { ...c, messages: c.messages.filter((m) => m.id !== messageId) }
          : c
      ),
    }));
    notify('Message purged from session');
  };

  const handleDraftChange = (conversationId: string, draft: string) => {
    setState((prev) => ({
      ...prev,
      conversations: prev.conversations.map((c) =>
        c.id === conversationId ? { ...c, draft } : c
      ),
    }));
  };

  const handleTimerChange = (conversationId: string, timer: DisappearingTimer) => {
    setState((prev) => ({
      ...prev,
      conversations: prev.conversations.map((c) =>
        c.id === conversationId ? { ...c, disappearingTimer: timer } : c
      ),
    }));
  };

  const handleToggleP2p = (conversationId: string, next: boolean) => {
    setState((prev) => ({
      ...prev,
      conversations: prev.conversations.map((c) =>
        c.id === conversationId
          ? {
              ...c,
              p2pDirect: next,
              statusLabel: next
                ? c.online
                  ? 'Online · P2P Direct'
                  : 'P2P Direct Ready'
                : c.online
                  ? 'Online · Relay Verified'
                  : c.category === 'groups'
                    ? c.statusLabel
                    : 'Encrypted · Relay',
            }
          : c
      ),
    }));
  };

  const handleToggleBurn = (conversationId: string, next: boolean) => {
    setState((prev) => ({
      ...prev,
      conversations: prev.conversations.map((c) =>
        c.id === conversationId ? { ...c, burnAfterReading: next } : c
      ),
    }));
  };

  const handleToggleVerified = (conversationId: string, next: boolean) => {
    setState((prev) => {
      const target = prev.conversations.find((c) => c.id === conversationId);
      return {
        ...prev,
        conversations: prev.conversations.map((c) =>
          c.id === conversationId ? { ...c, verified: next } : c
        ),
        contacts: prev.contacts.map((ct) =>
          target && ct.name === target.name ? { ...ct, verified: next } : ct
        ),
      };
    });
  };

  const handleStartChat = (
    contact: Contact,
    options: { p2pDirect: boolean; burnAfterReading: boolean }
  ) => {
    const existing = state.conversations.find(
      (c) =>
        c.name.toLowerCase() === contact.name.toLowerCase() ||
        c.keyFingerprint === contact.keyFingerprint
    );

    if (existing) {
      setState((prev) => ({
        ...prev,
        activeConversationId: existing.id,
        conversations: prev.conversations.map((c) =>
          c.id === existing.id
            ? {
                ...c,
                unreadCount: 0,
                p2pDirect: options.p2pDirect,
                burnAfterReading: options.burnAfterReading,
              }
            : c
        ),
      }));
    } else {
      const newConv: Conversation = {
        id: `conv-${Date.now()}`,
        name: contact.name,
        initials: contact.initials,
        category: 'encrypted',
        pinned: false,
        verified: contact.verified,
        online: true,
        statusLabel: options.p2pDirect ? 'Online · P2P Direct' : 'Online · Relay Verified',
        unreadCount: 0,
        lastTimestamp: formatTimeNow(),
        keyFingerprint: contact.keyFingerprint,
        safetyNumber: contact.safetyNumber,
        disappearingTimer: '1h',
        p2pDirect: options.p2pDirect,
        burnAfterReading: options.burnAfterReading,
        messages: [],
      };
      setState((prev) => ({
        ...prev,
        activeConversationId: newConv.id,
        conversations: [newConv, ...prev.conversations],
      }));
    }

    setShowNewChat(false);
    if (!isDesktop) {
      setMobileView('thread');
    }
    notify(`Encrypted session opened with ${contact.name}`);
  };

  const handleAddContact = (contact: Contact) => {
    setState((prev) => ({
      ...prev,
      contacts: [contact, ...prev.contacts],
    }));
  };

  const handleRevokeDevice = (deviceId: string) => {
    setState((prev) => ({
      ...prev,
      devices: prev.devices.map((d) =>
        d.id === deviceId ? { ...d, revoked: true } : d
      ),
    }));
  };

  const handleLinkDevice = (name: string, kind: LinkedDevice['kind']) => {
    const newDev: LinkedDevice = {
      id: `dev-${Date.now()}`,
      name,
      kind,
      statusText: 'Active now · Linked via QR',
      isCurrent: false,
      revoked: false,
      lastSeen: 'Just now',
    };
    setState((prev) => ({
      ...prev,
      devices: [...prev.devices, newDev],
    }));
  };

  const handleUpdateSettings = (patch: Partial<SecuritySettings>) => {
    setState((prev) => ({
      ...prev,
      settings: {
        ...prev.settings,
        ...patch,
      },
    }));
  };

  const applyBlur = state.settings.screenshotBlocking && tabHidden;

  return (
    <div className="min-h-screen w-full bg-surface text-on-surface relative">
      <div className={applyBlur ? 'vesper-privacy-blur transition-[filter] duration-150' : ''}>
        {isDesktop ? (
          /* Desktop 3-Pane Workspace */
          <div
            className={`min-h-screen w-full grid bg-surface ${
              inspectorOpen
                ? 'grid-cols-[320px_minmax(0,1fr)_360px]'
                : 'grid-cols-[320px_minmax(0,1fr)]'
            }`}
          >
            <Sidebar
              identity={state.identity}
              conversations={state.conversations}
              activeConversationId={activeConversation.id}
              filter={filter}
              onFilterChange={setFilter}
              searchQuery={searchQuery}
              onSearchChange={setSearchQuery}
              onSelectConversation={handleSelectConversation}
              onOpenNewChat={() => setShowNewChat(true)}
              onOpenSettings={() => setShowSettings(true)}
              onLockApp={() => setIsLocked(true)}
            />

            <ChatThread
              conversation={activeConversation}
              inspectorOpen={inspectorOpen}
              onToggleInspector={() => setInspectorOpen((v) => !v)}
              onSendMessage={handleSendMessage}
              onDeleteMessage={handleDeleteMessage}
              onDraftChange={handleDraftChange}
            />

            {inspectorOpen && (
              <SecurityInspector
                conversation={activeConversation}
                onClose={() => setInspectorOpen(false)}
                onTimerChange={handleTimerChange}
                onToggleP2p={handleToggleP2p}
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
                activeConversationId={activeConversation.id}
                filter={filter}
                onFilterChange={setFilter}
                searchQuery={searchQuery}
                onSearchChange={setSearchQuery}
                onSelectConversation={handleSelectConversation}
                onOpenNewChat={() => setMobileView('new-chat')}
                onOpenSettings={() => setMobileView('settings')}
                onLockApp={() => setIsLocked(true)}
              />
            )}

            {mobileView === 'thread' && (
              <ChatThread
                isMobileLayout
                conversation={activeConversation}
                inspectorOpen={false}
                onToggleInspector={() => setMobileView('verify')}
                onBackMobile={() => setMobileView('list')}
                onSendMessage={handleSendMessage}
                onDeleteMessage={handleDeleteMessage}
                onDraftChange={handleDraftChange}
              />
            )}

            {mobileView === 'verify' && (
              <SecurityInspector
                isMobileLayout
                conversation={activeConversation}
                onClose={() => setMobileView('thread')}
                onTimerChange={handleTimerChange}
                onToggleP2p={handleToggleP2p}
                onToggleBurn={handleToggleBurn}
                onToggleVerified={handleToggleVerified}
                onNotify={notify}
              />
            )}

            {mobileView === 'new-chat' && (
              <NewSecretChatModal
                isMobileLayout
                contacts={state.contacts}
                onClose={() => setMobileView('list')}
                onStartChat={handleStartChat}
                onAddContact={handleAddContact}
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
                onLockNow={() => setIsLocked(true)}
                onNotify={notify}
              />
            )}
          </div>
        )}

        {/* Desktop Modals */}
        {isDesktop && showNewChat && (
          <NewSecretChatModal
            contacts={state.contacts}
            onClose={() => setShowNewChat(false)}
            onStartChat={handleStartChat}
            onAddContact={handleAddContact}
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
            onLockNow={() => {
              setShowSettings(false);
              setIsLocked(true);
            }}
            onNotify={notify}
          />
        )}
      </div>

      {/* Lock Screen */}
      {isLocked && (
        <LockScreen
          expectedPin={state.settings.pinCode}
          onUnlock={() => {
            setIsLocked(false);
            notify('Workspace unlocked');
          }}
        />
      )}

      {/* Subtle Toast Notification */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-6 left-1/2 -translate-x-1/2 z-[90] inline-flex items-center gap-2 px-4 py-2 rounded-full bg-surface-container-highest border border-primary/60 text-on-surface shadow-xl font-label text-[13px] font-medium whitespace-nowrap animate-vesper-enter"
        >
          <ShieldCheck className="w-4 h-4 text-primary shrink-0" />
          <span>{toast}</span>
        </div>
      )}
    </div>
  );
}

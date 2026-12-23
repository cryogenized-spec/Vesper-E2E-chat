import React, { useMemo, useRef, useEffect } from 'react';
import {
  CheckCheck,
  Database,
  Lock,
  MessageSquare,
  Mic,
  Pin,
  Search,
  Settings,
  SlidersHorizontal,
  SquarePen,
  X,
} from 'lucide-react';
import type { Conversation, TransportMode, UserIdentity } from '../types/vesper';
import { formatDuration } from '../utils/crypto';
import { Avatar, BrandShieldIcon, VerifiedShieldIcon } from './ui/Primitives';

export type FilterTab = 'all' | 'encrypted' | 'groups';

type SidebarProps = {
  identity: UserIdentity;
  conversations: Conversation[];
  activeConversationId: string;
  filter: FilterTab;
  onFilterChange: (filter: FilterTab) => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  onSelectConversation: (id: string) => void;
  onOpenNewChat: () => void;
  onOpenSettings: () => void;
  onLockApp: () => void;
  onLoadDemoWorkspace?: () => void;
  transportMode?: TransportMode;
  queuedCount?: number;
  isMobileLayout?: boolean;
  searchInputRef?: React.RefObject<HTMLInputElement | null>;
};

function getLastMessagePreview(
  conv: Conversation
): { text: string; isVoice: boolean; isMe: boolean; status?: string; isError?: boolean } {
  const last = conv.messages[conv.messages.length - 1];
  if (!last) {
    return { text: 'No messages yet', isVoice: false, isMe: false };
  }
  if (last.decryptionError) {
    return { text: 'Decryption failed', isVoice: false, isMe: last.sender === 'me', isError: true };
  }
  if (last.kind === 'voice') {
    return {
      text: `Voice note · ${formatDuration(last.durationSec ?? 0)}`,
      isVoice: true,
      isMe: last.sender === 'me',
      status: last.status,
    };
  }
  if (last.kind === 'file') {
    return {
      text: `Encrypted file · ${last.fileName}`,
      isVoice: false,
      isMe: last.sender === 'me',
      status: last.status,
    };
  }
  const prefix = last.senderName ? `${last.senderName}: ` : '';
  return {
    text: `${prefix}${last.text ?? ''}`,
    isVoice: false,
    isMe: last.sender === 'me',
    status: last.status,
  };
}

export function Sidebar({
  identity,
  conversations,
  activeConversationId,
  filter,
  onFilterChange,
  searchQuery,
  onSearchChange,
  onSelectConversation,
  onOpenNewChat,
  onOpenSettings,
  onLockApp,
  onLoadDemoWorkspace,
  transportMode = 'local-only',
  queuedCount = 0,
  isMobileLayout = false,
  searchInputRef,
}: SidebarProps) {
  const localRef = useRef<HTMLInputElement | null>(null);
  const inputRef = searchInputRef ?? localRef;

  const transportBadge =
    transportMode === 'direct-ws'
      ? { dot: 'bg-success', text: 'Direct WS', tone: 'text-success' }
      : transportMode === 'polling'
        ? { dot: 'bg-primary', text: queuedCount > 0 ? `Polling · ${queuedCount} queued` : 'Polling', tone: 'text-primary' }
        : transportMode === 'offline'
          ? {
              dot: 'bg-warning',
              text: queuedCount > 0 ? `Offline · ${queuedCount} queued` : 'Offline · queued',
              tone: 'text-warning',
            }
          : {
              dot: 'bg-outline',
              text: queuedCount > 0 ? `Local · ${queuedCount} queued` : 'Local Vault',
              tone: 'text-on-surface-variant',
            };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [inputRef]);

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return conversations.filter((conv) => {
      const matchesTab = filter === 'all' || conv.category === filter;
      if (!matchesTab) return false;
      if (!q) return true;
      const inName = conv.name.toLowerCase().includes(q);
      const inKey = conv.keyFingerprint.toLowerCase().includes(q);
      const inMessages = conv.messages.some((m) => m.text?.toLowerCase().includes(q));
      return inName || inKey || inMessages;
    });
  }, [conversations, filter, searchQuery]);

  const pinned = filtered.filter((c) => c.pinned);
  const recent = filtered.filter((c) => !c.pinned);

  const renderRow = (conv: Conversation) => {
    const selected = !isMobileLayout && conv.id === activeConversationId;
    const preview = getLastMessagePreview(conv);
    const hasUnread = conv.unreadCount > 0;

    return (
      <button
        key={conv.id}
        type="button"
        onClick={() => onSelectConversation(conv.id)}
        className={`w-full text-left flex items-center gap-3 p-3 rounded-lg transition-colors duration-100 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-primary ${
          selected
            ? 'bg-surface-container border border-primary'
            : isMobileLayout
              ? conv.pinned
                ? 'bg-surface-container border border-outline-variant hover:bg-surface-container-high'
                : 'bg-surface-container-low border border-transparent hover:bg-surface-container'
              : 'border border-transparent hover:bg-surface-container'
        }`}
      >
        <Avatar
          initials={conv.initials}
          size={isMobileLayout ? 'lg' : 'md'}
          accent={conv.accent}
          isGroup={conv.category === 'groups'}
          groupIcon={conv.groupIcon}
          online={conv.online && conv.category !== 'groups' && !conv.isDemo}
          selected={selected}
          onlineBorderClass={
            selected || (isMobileLayout && conv.pinned)
              ? 'border-surface-container'
              : 'border-surface-container-low'
          }
        />

        <div className="flex-1 min-w-0 flex flex-col gap-1">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 min-w-0">
              <span
                className={`font-label truncate text-on-surface ${
                  isMobileLayout ? 'text-[16px] font-semibold' : 'text-[14px] font-semibold'
                }`}
              >
                {conv.name}
              </span>
              {conv.verified ? (
                conv.accent ? (
                  <VerifiedShieldIcon className="w-[15px] h-[15px] text-primary shrink-0" />
                ) : (
                  <Lock className="w-3.5 h-3.5 text-primary shrink-0" aria-label="Encrypted" />
                )
              ) : (
                <Lock
                  className="w-3.5 h-3.5 text-on-surface-variant shrink-0"
                  aria-label="Unverified encryption"
                />
              )}
              {conv.isDemo && (
                <span className="font-label text-[11px] font-medium text-on-surface-variant shrink-0">
                  · Demo
                </span>
              )}
            </div>

            <div className="flex items-center gap-1 shrink-0">
              {isMobileLayout && conv.pinned && (
                <Pin className="w-3 h-3 text-on-surface-variant rotate-45" aria-hidden="true" />
              )}
              <span
                className={`font-label text-[12px] font-medium tabular-nums shrink-0 ${
                  hasUnread ? 'text-primary' : 'text-on-surface-variant'
                }`}
              >
                {conv.lastTimestamp}
              </span>
            </div>
          </div>

          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 min-w-0">
              {preview.isVoice && (
                <Mic className="w-3.5 h-3.5 text-primary shrink-0" aria-hidden="true" />
              )}
              <span
                className={`font-body text-[13px] leading-[18px] truncate ${
                  preview.isError
                    ? 'text-error'
                    : preview.isVoice || (selected && preview.text)
                      ? 'text-on-surface'
                      : 'text-on-surface-variant'
                }`}
              >
                {preview.text}
              </span>
            </div>

            {hasUnread ? (
              <span className="shrink-0 inline-flex items-center justify-center min-w-[22px] h-[22px] px-1.5 rounded-full bg-primary text-on-primary font-label text-[12px] font-semibold tabular-nums">
                {conv.unreadCount}
              </span>
            ) : preview.isMe && preview.status === 'read' ? (
              <CheckCheck className="w-4 h-4 text-primary shrink-0" aria-label="Read" />
            ) : null}
          </div>
        </div>
      </button>
    );
  };

  return (
    <aside
      className={`${
        isMobileLayout
          ? 'min-h-screen w-full'
          : 'h-screen sticky top-0 border-r border-outline-variant'
      } flex flex-col bg-surface-container-low`}
    >
      {/* Header */}
      <div
        className={`${
          isMobileLayout ? 'px-4 pt-4 pb-3 bg-surface' : 'px-4 pt-4 pb-3'
        } border-b border-outline-variant flex flex-col gap-3 shrink-0`}
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <BrandShieldIcon className="w-[22px] h-[22px] text-primary shrink-0" />
            <div className="flex flex-col min-w-0">
              <h1
                className={`font-headline font-semibold text-on-surface whitespace-nowrap ${
                  isMobileLayout
                    ? 'text-[28px] leading-[32px] tracking-[-0.4px]'
                    : 'text-[20px] leading-[24px] tracking-[-0.2px]'
                }`}
              >
                Vesper
              </h1>
              <span
                className={`inline-flex items-center gap-1.5 font-label text-[11px] font-medium ${transportBadge.tone} truncate`}
              >
                <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${transportBadge.dot}`} />
                <span className="truncate">{transportBadge.text}</span>
              </span>
            </div>
          </div>

          {isMobileLayout ? (
            <button
              type="button"
              onClick={onOpenSettings}
              aria-label="Open privacy and device settings"
              className="inline-flex items-center justify-center w-10 h-10 rounded-full text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors duration-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
            >
              <SlidersHorizontal className="w-5 h-5" />
            </button>
          ) : (
            <button
              type="button"
              onClick={onOpenNewChat}
              aria-label="New secret chat"
              title="New secret chat"
              className="inline-flex items-center justify-center w-9 h-9 rounded-full bg-primary text-on-primary hover:opacity-90 active:scale-95 transition-all duration-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
            >
              <SquarePen className="w-[18px] h-[18px]" />
            </button>
          )}
        </div>

        {/* Search Bar */}
        <form
          role="search"
          onSubmit={(e) => e.preventDefault()}
          className="relative flex items-center w-full bg-surface-container border border-outline-variant rounded-full px-3 py-2 focus-within:border-primary transition-colors duration-100"
        >
          <Search className="w-4 h-4 text-on-surface-variant shrink-0 mr-2" aria-hidden="true" />
          <input
            ref={inputRef}
            type="search"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            aria-label="Search encrypted chats"
            placeholder={
              isMobileLayout ? 'Search chats, contacts, or keys...' : 'Search chats or keys...'
            }
            className="w-full bg-transparent border-none p-0 font-body text-[13px] text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:ring-0"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => onSearchChange('')}
              aria-label="Clear search"
              className="text-on-surface-variant hover:text-on-surface ml-1"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </form>

        {/* Filter Tabs */}
        <div role="tablist" aria-label="Conversation filters" className="flex items-center gap-1.5">
          {(
            [
              { id: 'all', label: 'All' },
              { id: 'encrypted', label: 'Encrypted' },
              { id: 'groups', label: 'Groups' },
            ] as Array<{ id: FilterTab; label: string }>
          ).map((tab) => {
            const active = filter === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => onFilterChange(tab.id)}
                className={`px-3 py-1 rounded-full font-label text-[12px] font-medium transition-colors duration-100 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-primary ${
                  active
                    ? 'bg-primary text-on-primary'
                    : 'bg-surface-container text-on-surface-variant hover:text-on-surface border border-outline-variant'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Thread List */}
      <div
        className={`flex-1 overflow-y-auto px-3 py-3 flex flex-col gap-1 ${
          isMobileLayout ? 'pb-28 bg-surface' : ''
        }`}
      >
        {conversations.length === 0 ? (
          <div className="flex-1 flex flex-col items-center justify-center text-center px-5 py-12 gap-3">
            <div className="w-11 h-11 rounded-full bg-primary-container/70 border border-primary/50 flex items-center justify-center text-primary">
              <Lock className="w-5 h-5" />
            </div>
            <p className="font-label text-[14px] font-semibold text-on-surface">
              Encrypted vault is empty
            </p>
            <p className="font-body text-[13px] text-on-surface-variant text-pretty">
              Start a new secret chat with a fragment-only invite link, or load local demo threads.
            </p>
            <div className="flex flex-col gap-2 w-full max-w-[220px] mt-1">
              <button
                type="button"
                onClick={onOpenNewChat}
                className="w-full px-4 py-2 rounded-full bg-primary text-on-primary font-label text-[12px] font-semibold hover:opacity-90 transition-opacity"
              >
                New secret chat
              </button>
              {onLoadDemoWorkspace && (
                <button
                  type="button"
                  onClick={onLoadDemoWorkspace}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded-full bg-surface-container-high border border-outline-variant text-on-surface font-label text-[12px] font-medium hover:bg-surface-container-highest transition-colors"
                >
                  <Database className="w-3.5 h-3.5 text-primary" />
                  <span>Load demo workspace</span>
                </button>
              )}
            </div>
          </div>
        ) : filtered.length === 0 ? (
          <div className="flex-1 flex flex-col items-center justify-center text-center px-6 py-12 gap-3">
            <div className="w-11 h-11 rounded-full bg-surface-container border border-outline-variant flex items-center justify-center text-on-surface-variant">
              <Search className="w-5 h-5" />
            </div>
            <p className="font-label text-[14px] font-semibold text-on-surface">
              No matching conversations
            </p>
            <p className="font-body text-[13px] text-on-surface-variant">
              Try a different name, message phrase, or key fingerprint.
            </p>
            {(searchQuery || filter !== 'all') && (
              <button
                type="button"
                onClick={() => {
                  onSearchChange('');
                  onFilterChange('all');
                }}
                className="mt-1 px-4 py-1.5 rounded-full bg-surface-container-high border border-outline-variant text-on-surface font-label text-[12px] font-medium hover:bg-surface-container-highest transition-colors"
              >
                Reset filters
              </button>
            )}
          </div>
        ) : (
          <>
            {pinned.length > 0 && (
              <div className="flex flex-col gap-1">
                <div className="flex items-center justify-between px-1 pb-1">
                  <span className="font-label text-[12px] font-medium text-on-surface-variant">
                    Pinned
                  </span>
                  <span className="font-label text-[12px] font-medium text-primary">
                    {isMobileLayout ? 'Static E2EE' : 'E2EE'}
                  </span>
                </div>
                {pinned.map(renderRow)}
              </div>
            )}

            {recent.length > 0 && (
              <div className={`flex flex-col gap-1 ${pinned.length > 0 ? 'pt-3' : ''}`}>
                <div className="flex items-center justify-between px-1 pb-1">
                  <span className="font-label text-[12px] font-medium text-on-surface-variant">
                    Recent
                  </span>
                </div>
                {recent.map(renderRow)}
              </div>
            )}
          </>
        )}
      </div>

      {/* Desktop Footer / Mobile Bottom Nav */}
      {isMobileLayout ? (
        <>
          <div className="fixed bottom-20 right-4 z-30">
            <button
              type="button"
              onClick={onOpenNewChat}
              aria-label="New secret chat"
              className="inline-flex items-center justify-center w-14 h-14 rounded-full bg-primary text-on-primary shadow-lg hover:opacity-95 active:scale-95 transition-all duration-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
            >
              <SquarePen className="w-6 h-6" />
            </button>
          </div>
          <nav
            aria-label="Primary navigation"
            className="fixed bottom-0 left-0 right-0 z-20 bg-surface-container-low/95 backdrop-blur-md border-t border-outline-variant px-6 py-2 grid grid-cols-2"
          >
            <button
              type="button"
              aria-current="page"
              className="flex flex-col items-center gap-1 py-1 text-primary"
            >
              <MessageSquare className="w-5 h-5 fill-primary/20" />
              <span className="font-label text-[12px] font-medium">Chats</span>
            </button>
            <button
              type="button"
              onClick={onOpenSettings}
              className="flex flex-col items-center gap-1 py-1 text-on-surface-variant hover:text-on-surface transition-colors"
            >
              <Settings className="w-5 h-5" />
              <span className="font-label text-[12px] font-medium">Settings</span>
            </button>
          </nav>
        </>
      ) : (
        <div className="px-4 py-3 border-t border-outline-variant bg-surface-container-low flex items-center justify-between gap-2 shrink-0">
          <button
            type="button"
            onClick={onOpenSettings}
            className="flex items-center gap-3 min-w-0 text-left group rounded-lg pr-2 -ml-1 pl-1 py-1 hover:bg-surface-container transition-colors"
            aria-label="View profile and privacy settings"
          >
            <Avatar
              initials={identity.initials}
              size="sm"
              accent
              online
              onlineBorderClass="border-surface-container-low"
            />
            <div className="flex flex-col min-w-0">
              <span className="font-label text-[14px] font-semibold text-on-surface truncate">
                {identity.name}
              </span>
              <span className="font-mono text-[12px] text-on-surface-variant tabular-nums truncate">
                {identity.keyFingerprint.split(' · ').slice(0, 2).join(' · ')}
              </span>
            </div>
          </button>

          <div className="flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={onLockApp}
              aria-label="Lock workspace now"
              title="Lock workspace"
              className="inline-flex items-center justify-center w-9 h-9 rounded-full text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors duration-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
            >
              <Lock className="w-[17px] h-[17px]" />
            </button>
            <button
              type="button"
              onClick={onOpenSettings}
              aria-label="Open privacy and device settings"
              title="Privacy & device settings"
              className="inline-flex items-center justify-center w-9 h-9 rounded-full text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors duration-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
            >
              <Settings className="w-[18px] h-[18px]" />
            </button>
          </div>
        </div>
      )}
    </aside>
  );
}

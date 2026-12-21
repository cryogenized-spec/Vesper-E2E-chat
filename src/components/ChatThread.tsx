import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowLeft,
  Check,
  CheckCheck,
  FileLock2,
  Flame,
  Lock,
  Mic,
  Paperclip,
  Pause,
  Play,
  Send,
  ShieldAlert,
  Square,
  Trash2,
} from 'lucide-react';
import type { ChatMessage, Conversation } from '../types/vesper';
import { DEFAULT_WAVEFORM } from '../data/seed';
import {
  formatDuration,
  formatFileSize,
  getTimerLabel,
  sha256Hex,
} from '../utils/crypto';
import { Avatar, VerifiedShieldIcon } from './ui/Primitives';

type ChatThreadProps = {
  conversation: Conversation;
  inspectorOpen: boolean;
  onToggleInspector: () => void;
  onBackMobile?: () => void;
  onSendMessage: (
    conversationId: string,
    payload: Omit<ChatMessage, 'id' | 'timestamp' | 'createdAt'>
  ) => void;
  onDeleteMessage: (conversationId: string, messageId: string) => void;
  onDraftChange: (conversationId: string, draft: string) => void;
  isMobileLayout?: boolean;
};

function VoiceNoteBubble({
  msg,
  isPlaying,
  progress,
  onTogglePlay,
  onSeek,
}: {
  msg: ChatMessage;
  isPlaying: boolean;
  progress: number;
  onTogglePlay: () => void;
  onSeek: (ratio: number) => void;
}) {
  const duration = msg.durationSec ?? 24;
  const bars = msg.waveform ?? DEFAULT_WAVEFORM;
  const elapsed = Math.round(progress * duration);
  const activeBarCount = Math.round(progress * bars.length);

  return (
    <div
      className={`w-full max-w-md bg-surface-container border border-outline-variant rounded-lg ${
        msg.sender === 'me' ? 'rounded-br-sm bg-surface-container-high' : 'rounded-bl-sm'
      } px-3.5 py-3 flex flex-col gap-2`}
    >
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onTogglePlay}
          aria-label={isPlaying ? 'Pause voice note' : 'Play voice note'}
          className="w-10 h-10 rounded-full bg-primary text-on-primary flex items-center justify-center shrink-0 hover:opacity-90 active:scale-95 transition-all duration-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
        >
          {isPlaying ? (
            <Pause className="w-[18px] h-[18px] fill-current" />
          ) : (
            <Play className="w-[18px] h-[18px] fill-current ml-0.5" />
          )}
        </button>

        <div
          className="flex items-center gap-1 h-8 flex-1 cursor-pointer"
          role="slider"
          aria-label="Voice note progress"
          aria-valuemin={0}
          aria-valuemax={duration}
          aria-valuenow={elapsed}
          tabIndex={0}
          onClick={(e) => {
            const rect = e.currentTarget.getBoundingClientRect();
            const ratio = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width));
            onSeek(ratio);
          }}
        >
          {bars.map((height, idx) => {
            const lit = idx < (progress > 0 ? activeBarCount : 7);
            return (
              <span
                key={idx}
                className={`flex-1 max-w-[4px] rounded-full transition-colors duration-100 ${
                  lit ? 'bg-primary' : 'bg-outline'
                }`}
                style={{ height: `${Math.max(8, Math.min(32, height))}px` }}
              />
            );
          })}
        </div>

        <span className="font-mono text-[12px] text-on-surface-variant tabular-nums shrink-0">
          {progress > 0 ? formatDuration(elapsed) : formatDuration(duration)}
        </span>
      </div>

      <div className="flex items-center justify-between gap-2">
        <span className="font-label text-[12px] font-medium text-primary">
          Encrypted voice note
        </span>
        <div className="flex items-center gap-1">
          <span className="font-label text-[12px] text-on-surface-variant tabular-nums">
            {msg.timestamp}
          </span>
          {msg.sender === 'me' && (
            <CheckCheck className="w-3.5 h-3.5 text-primary" aria-label="Read" />
          )}
        </div>
      </div>
    </div>
  );
}

export function ChatThread({
  conversation,
  inspectorOpen,
  onToggleInspector,
  onBackMobile,
  onSendMessage,
  onDeleteMessage,
  onDraftChange,
  isMobileLayout = false,
}: ChatThreadProps) {
  const streamEndRef = useRef<HTMLDivElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [text, setText] = useState(conversation.draft ?? '');

  // Voice playback state
  const [playingId, setPlayingId] = useState<string | null>(null);
  const [progressMap, setProgressMap] = useState<Record<string, number>>({});

  // Voice recording state
  const [recording, setRecording] = useState(false);
  const [recordSec, setRecordSec] = useState(0);

  // Sync draft when switching conversations
  useEffect(() => {
    setText(conversation.draft ?? '');
    setPlayingId(null);
    setRecording(false);
    setRecordSec(0);
  }, [conversation.id]);

  // Scroll to bottom when messages change
  useEffect(() => {
    streamEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
  }, [conversation.messages.length, conversation.id]);

  // Voice note playback timer
  useEffect(() => {
    if (!playingId) return;
    const msg = conversation.messages.find((m) => m.id === playingId);
    const total = msg?.durationSec ?? 24;
    const interval = window.setInterval(() => {
      setProgressMap((prev) => {
        const next = (prev[playingId] ?? 0) + 0.25 / total;
        if (next >= 1) {
          setPlayingId(null);
          return { ...prev, [playingId]: 0 };
        }
        return { ...prev, [playingId]: next };
      });
    }, 250);
    return () => window.clearInterval(interval);
  }, [playingId, conversation.messages]);

  // Recording timer
  useEffect(() => {
    if (!recording) return;
    const interval = window.setInterval(() => {
      setRecordSec((s) => s + 1);
    }, 1000);
    return () => window.clearInterval(interval);
  }, [recording]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (recording) {
      finishRecording();
      return;
    }
    const trimmed = text.trim();
    if (!trimmed) {
      setRecording(true);
      setRecordSec(0);
      return;
    }
    onSendMessage(conversation.id, {
      sender: 'me',
      kind: 'text',
      text: trimmed,
      status: 'sent',
      burnAfterReading: conversation.burnAfterReading,
    });
    setText('');
    onDraftChange(conversation.id, '');
  };

  const finishRecording = () => {
    const duration = Math.max(2, recordSec);
    const waveform = Array.from({ length: 16 }, (_, i) => {
      const seed = (duration * 17 + i * 31) % 24;
      return 8 + seed;
    });
    onSendMessage(conversation.id, {
      sender: 'me',
      kind: 'voice',
      durationSec: duration,
      waveform,
      status: 'sent',
      burnAfterReading: conversation.burnAfterReading,
    });
    setRecording(false);
    setRecordSec(0);
  };

  const handleFileSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    let checksum = 'LOCAL · E2EE';
    try {
      const buf = await file.arrayBuffer();
      const hex = await sha256Hex(buf);
      checksum = `${hex.slice(0, 4)} · ${hex.slice(4, 8)}`;
    } catch {
      checksum = 'SHA256 · LOCAL';
    }
    onSendMessage(conversation.id, {
      sender: 'me',
      kind: 'file',
      fileName: file.name,
      fileSize: formatFileSize(file.size),
      fileChecksum: checksum,
      status: 'sent',
      burnAfterReading: conversation.burnAfterReading,
    });
    e.target.value = '';
  };

  const bannerText =
    conversation.disappearingTimer === 'off'
      ? 'Messages are end-to-end encrypted'
      : `Messages are end-to-end encrypted · ${getTimerLabel(conversation.disappearingTimer)}`;

  return (
    <main className={`${isMobileLayout ? 'min-h-screen w-full' : 'h-screen'} flex flex-col bg-surface min-w-0`}>
      {/* Thread Header */}
      <header className="sticky top-0 z-20 bg-surface-container-low border-b border-outline-variant px-4 lg:px-6 py-3 flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2.5 lg:gap-3 min-w-0">
          {isMobileLayout && onBackMobile && (
            <button
              type="button"
              onClick={onBackMobile}
              aria-label="Back to chat list"
              className="inline-flex items-center justify-center w-10 h-10 -ml-2 rounded-full text-on-surface hover:bg-surface-container-high transition-colors shrink-0"
            >
              <ArrowLeft className="w-5 h-5" />
            </button>
          )}

          <Avatar
            initials={conversation.initials}
            size="md"
            accent={conversation.accent}
            isGroup={conversation.category === 'groups'}
            groupIcon={conversation.groupIcon}
            online={conversation.online && conversation.category !== 'groups'}
            onlineBorderClass="border-surface-container-low"
          />

          <div className="flex flex-col min-w-0">
            <h2 className="font-title text-[16px] leading-[22px] font-semibold text-on-surface truncate">
              {conversation.name}
            </h2>
            <span
              className={`font-label text-[12px] leading-[16px] font-medium truncate ${
                conversation.online ? 'text-success' : 'text-on-surface-variant'
              }`}
            >
              {conversation.p2pDirect && conversation.online
                ? 'Online · P2P Direct'
                : conversation.statusLabel}
            </span>
          </div>
        </div>

        {/* Verified E2EE Toggle Button */}
        <button
          type="button"
          onClick={onToggleInspector}
          aria-expanded={inspectorOpen}
          aria-controls="security-inspector"
          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full border transition-all duration-100 shrink-0 whitespace-nowrap focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary ${
            conversation.verified
              ? 'bg-primary-container border-primary text-on-primary-container hover:opacity-90'
              : 'bg-surface-container border-outline text-on-surface-variant hover:border-warning hover:text-warning'
          }`}
        >
          {conversation.verified ? (
            <VerifiedShieldIcon className="w-4 h-4 text-primary shrink-0" />
          ) : (
            <ShieldAlert className="w-4 h-4 text-warning shrink-0" />
          )}
          <span className="font-label text-[12px] font-medium">
            {isMobileLayout
              ? conversation.verified
                ? 'Verified'
                : 'Verify'
              : conversation.verified
                ? 'Verified E2EE'
                : 'Unverified Key'}
          </span>
        </button>
      </header>

      {/* Message Stream */}
      <div className="flex-1 overflow-y-auto px-4 lg:px-6 py-4 flex flex-col gap-3">
        {/* Encryption System Banner */}
        <div className="mx-auto max-w-md flex items-center gap-2 px-4 py-2 rounded-full bg-surface-container-low border border-outline-variant text-center">
          <Lock className="w-3.5 h-3.5 text-primary shrink-0" aria-hidden="true" />
          <span className="font-label text-[12px] font-medium text-on-surface-variant">
            {bannerText}
          </span>
        </div>

        {conversation.burnAfterReading && (
          <div className="mx-auto flex items-center gap-1.5 text-[12px] font-label text-warning">
            <Flame className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>Burn after reading is enabled for this session</span>
          </div>
        )}

        {conversation.messages.length === 0 ? (
          <div className="flex-1 flex flex-col items-center justify-center text-center py-12 gap-2">
            <div className="w-12 h-12 rounded-full bg-primary-container border border-primary/50 flex items-center justify-center text-primary mb-1">
              <Lock className="w-5 h-5" />
            </div>
            <p className="font-title text-[16px] font-semibold text-on-surface">
              Encrypted session ready
            </p>
            <p className="font-body text-[13px] text-on-surface-variant max-w-xs">
              Send a message below to start communicating with {conversation.name}.
            </p>
          </div>
        ) : (
          conversation.messages.map((msg) => {
            const isMe = msg.sender === 'me';

            return (
              <div
                key={msg.id}
                className={`group flex flex-col gap-1 animate-vesper-enter ${
                  isMe ? 'self-end items-end' : 'self-start items-start'
                } ${isMobileLayout ? 'max-w-[85%]' : 'max-w-lg'} ${
                  msg.kind === 'voice' ? 'w-full' : ''
                }`}
              >
                {!isMe && msg.senderName && (
                  <span className="font-label text-[12px] font-medium text-secondary px-1">
                    {msg.senderName}
                  </span>
                )}

                {msg.kind === 'voice' ? (
                  <VoiceNoteBubble
                    msg={msg}
                    isPlaying={playingId === msg.id}
                    progress={progressMap[msg.id] ?? 0}
                    onTogglePlay={() => {
                      setPlayingId((cur) => (cur === msg.id ? null : msg.id));
                    }}
                    onSeek={(ratio) => {
                      setProgressMap((prev) => ({ ...prev, [msg.id]: ratio }));
                    }}
                  />
                ) : msg.kind === 'file' ? (
                  <div
                    className={`border border-outline-variant rounded-lg px-4 py-3 flex items-center gap-3 ${
                      isMe
                        ? 'bg-surface-container-high rounded-br-sm'
                        : 'bg-surface-container rounded-bl-sm'
                    }`}
                  >
                    <div className="w-10 h-10 rounded-md bg-primary-container border border-primary/50 flex items-center justify-center text-primary shrink-0">
                      <FileLock2 className="w-5 h-5" />
                    </div>
                    <div className="flex flex-col min-w-0">
                      <span className="font-body text-[14px] font-medium text-on-surface truncate">
                        {msg.fileName}
                      </span>
                      <span className="font-mono text-[12px] text-on-surface-variant tabular-nums">
                        {msg.fileSize} · SHA-256 {msg.fileChecksum}
                      </span>
                      <div className="flex items-center justify-end gap-1 mt-1">
                        <span className="font-label text-[12px] text-on-surface-variant tabular-nums">
                          {msg.timestamp}
                        </span>
                        {isMe &&
                          (msg.status === 'read' ? (
                            <CheckCheck className="w-4 h-4 text-primary" aria-label="Read" />
                          ) : (
                            <Check className="w-4 h-4 text-on-surface-variant" aria-label="Sent" />
                          ))}
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="flex items-center gap-2">
                    {isMe && msg.burnAfterReading && (
                      <button
                        type="button"
                        onClick={() => onDeleteMessage(conversation.id, msg.id)}
                        title="Burn message now"
                        aria-label="Burn message now"
                        className="opacity-0 group-hover:opacity-100 focus:opacity-100 text-on-surface-variant hover:text-error transition-opacity p-1 rounded-full"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                    <div
                      className={`border border-outline-variant rounded-lg px-4 py-3 ${
                        isMe
                          ? 'bg-surface-container-high rounded-br-sm'
                          : 'bg-surface-container rounded-bl-sm'
                      }`}
                    >
                      <p className="font-body text-[15px] leading-[22px] text-on-surface text-pretty break-words">
                        {msg.text}
                      </p>
                      <div className="flex items-center justify-end gap-1 mt-1">
                        {msg.burnAfterReading && (
                          <Flame className="w-3 h-3 text-warning" aria-label="Burn after reading" />
                        )}
                        <span className="font-label text-[12px] text-on-surface-variant tabular-nums">
                          {msg.timestamp}
                        </span>
                        {isMe &&
                          (msg.status === 'read' ? (
                            <CheckCheck className="w-4 h-4 text-primary" aria-label="Read" />
                          ) : (
                            <Check className="w-4 h-4 text-on-surface-variant" aria-label="Sent" />
                          ))}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            );
          })
        )}
        <div ref={streamEndRef} />
      </div>

      {/* Bottom Composer Bar */}
      <footer className="sticky bottom-0 z-20 bg-surface-container-low border-t border-outline-variant px-4 lg:px-6 py-3 shrink-0">
        <input
          ref={fileInputRef}
          type="file"
          className="hidden"
          onChange={handleFileSelected}
        />

        <form onSubmit={handleSubmit} className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            aria-label="Attach encrypted file"
            title="Attach encrypted file"
            className="inline-flex items-center justify-center w-10 h-10 rounded-full text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors duration-100 shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
          >
            <Paperclip className="w-5 h-5" />
          </button>

          {recording ? (
            <div className="flex-1 flex items-center justify-between gap-3 bg-surface-container border border-primary rounded-full px-4 py-2">
              <div className="flex items-center gap-2 min-w-0">
                <span className="w-2.5 h-2.5 rounded-full bg-error animate-vesper-rec shrink-0" />
                <span className="font-body text-[14px] text-on-surface truncate">
                  Recording encrypted note…
                </span>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                <span className="font-mono text-[13px] text-primary tabular-nums">
                  {formatDuration(recordSec)}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setRecording(false);
                    setRecordSec(0);
                  }}
                  aria-label="Cancel recording"
                  className="font-label text-[12px] font-medium text-on-surface-variant hover:text-error"
                >
                  Cancel
                </button>
              </div>
            </div>
          ) : (
            <input
              type="text"
              value={text}
              onChange={(e) => {
                setText(e.target.value);
                onDraftChange(conversation.id, e.target.value);
              }}
              aria-label="Write an encrypted message"
              placeholder={`Message ${conversation.name}...`}
              className="flex-1 min-w-0 bg-surface-container border border-outline-variant rounded-full px-4 py-2 font-body text-[15px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none focus:ring-0 transition-colors"
            />
          )}

          <button
            type="submit"
            aria-label={
              recording
                ? 'Stop and send voice note'
                : text.trim().length > 0
                  ? 'Send encrypted message'
                  : 'Record voice note'
            }
            className="inline-flex items-center justify-center w-10 h-10 rounded-full bg-primary text-on-primary hover:opacity-90 active:scale-95 transition-all duration-100 shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
          >
            {recording ? (
              <Square className="w-4 h-4 fill-current" />
            ) : text.trim().length > 0 ? (
              <Send className="w-[18px] h-[18px]" />
            ) : (
              <Mic className="w-5 h-5" />
            )}
          </button>
        </form>
      </footer>
    </main>
  );
}

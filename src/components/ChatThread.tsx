import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCheck,
  Clock,
  Database,
  Download,
  FileLock2,
  Flame,
  Loader2,
  Lock,
  Mic,
  Paperclip,
  Pause,
  Play,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Square,
  Trash2,
  WifiOff,
  X,
} from 'lucide-react';
import type {
  ChatMessage,
  Conversation,
  MediaVerificationState,
  MessageStatus,
  TransportMode,
} from '../types/vesper';
import { DEFAULT_WAVEFORM } from '../data/seed';
import { MAX_MESSAGE_LENGTH } from '../lib/crypto/webcrypto-adapter';
import {
  decryptMediaBlob,
  encryptMediaBlob,
  getSafeDownloadMimeType,
  localMediaStore,
  MAX_MEDIA_FILE_BYTES,
  sanitizeFileName,
} from '../lib/crypto/media-crypto';
import {
  formatDuration,
  formatFileSize,
  getTimerLabel,
} from '../utils/crypto';
import { Avatar, VerifiedShieldIcon } from './ui/Primitives';

type ChatThreadProps = {
  conversation: Conversation | null;
  inspectorOpen: boolean;
  isOnline: boolean;
  transportMode?: TransportMode;
  queuedCount?: number;
  peerTyping?: boolean;
  vaultLockEpoch: number;
  onToggleInspector: () => void;
  onBackMobile?: () => void;
  onSendMessage: (
    conversationId: string,
    payload: Omit<ChatMessage, 'id' | 'timestamp' | 'createdAt'>
  ) => Promise<void> | void;
  onRetryMessage: (conversationId: string, messageId: string) => Promise<void> | void;
  onDeleteMessage: (conversationId: string, messageId: string, mediaId?: string) => void;
  onUpdateMediaVerification: (
    conversationId: string,
    messageId: string,
    verification: MediaVerificationState
  ) => void;
  onDraftChange: (conversationId: string, draft: string) => void;
  onTypingChange?: (conversationId: string, isTyping: boolean) => void;
  onNotify: (message: string, tone?: 'info' | 'error') => void;
  onOpenNewChat?: () => void;
  onLoadDemoWorkspace?: () => void;
  isMobileLayout?: boolean;
};

function pickSupportedAudioMime(): string | undefined {
  if (typeof MediaRecorder === 'undefined') return undefined;
  const candidates = [
    'audio/webm;codecs=opus',
    'audio/webm',
    'audio/mp4',
    'audio/ogg;codecs=opus',
  ];
  return candidates.find((mime) => {
    try {
      return MediaRecorder.isTypeSupported(mime);
    } catch {
      return false;
    }
  });
}

/**
 * Compute real normalized 20-bar amplitude waveform (8..30 px) from recorded audio bytes.
 * Uses WebAudio `decodeAudioData()` when supported, falling back to real byte RMS buckets
 * (never a hardcoded static array).
 */
async function computeRealAudioWaveform(audioBytes: Uint8Array, barCount: number = 20): Promise<number[]> {
  try {
    const AudioCtx =
      window.AudioContext ||
      (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (AudioCtx) {
      const ctx = new AudioCtx();
      try {
        const copy = audioBytes.buffer.slice(
          audioBytes.byteOffset,
          audioBytes.byteOffset + audioBytes.byteLength
        ) as ArrayBuffer;
        const decoded = await ctx.decodeAudioData(copy);
        const channel = decoded.getChannelData(0);
        const blockSize = Math.max(1, Math.floor(channel.length / barCount));
        const peaks: number[] = [];
        let maxPeak = 0;
        for (let i = 0; i < barCount; i++) {
          const start = i * blockSize;
          const end = Math.min(channel.length, start + blockSize);
          let sumSq = 0;
          for (let j = start; j < end; j++) {
            const sample = channel[j];
            sumSq += sample * sample;
          }
          const rms = Math.sqrt(sumSq / Math.max(1, end - start));
          peaks.push(rms);
          if (rms > maxPeak) maxPeak = rms;
        }
        return peaks.map((rms) => {
          const norm = maxPeak > 0.001 ? rms / maxPeak : 0.25;
          return Math.round(8 + norm * 22);
        });
      } finally {
        void ctx.close();
      }
    }
  } catch {
    // Fallback to raw byte energy buckets below
  }

  const bucketSize = Math.max(1, Math.floor(audioBytes.byteLength / barCount));
  const rawLevels: number[] = [];
  let maxLevel = 1;
  for (let i = 0; i < barCount; i++) {
    const start = i * bucketSize;
    const end = Math.min(audioBytes.byteLength, start + bucketSize);
    let acc = 0;
    for (let j = start; j < end; j++) {
      acc += Math.abs(audioBytes[j] - 128);
    }
    const avg = acc / Math.max(1, end - start);
    rawLevels.push(avg);
    if (avg > maxLevel) maxLevel = avg;
  }
  return rawLevels.map((lvl) => Math.round(8 + (lvl / maxLevel) * 22));
}

function MessageStatusIndicator({ status }: { status?: MessageStatus }) {
  switch (status) {
    case 'queued':
      return <Clock className="w-3.5 h-3.5 text-warning" aria-label="Queued offline" />;
    case 'sending':
      return <Loader2 className="w-3.5 h-3.5 text-on-surface-variant animate-spin" aria-label="Sending" />;
    case 'delivered':
      return <CheckCheck className="w-4 h-4 text-on-surface-variant" aria-label="Delivered" />;
    case 'read':
      return <CheckCheck className="w-4 h-4 text-primary" aria-label="Read" />;
    case 'failed':
      return <AlertTriangle className="w-3.5 h-3.5 text-error" aria-label="Delivery failed" />;
    case 'blocked':
      return <ShieldAlert className="w-3.5 h-3.5 text-warning" aria-label="Blocked by security policy" />;
    case 'sent':
    default:
      return <Check className="w-4 h-4 text-on-surface-variant" aria-label="Sent" />;
  }
}

function FailedOrBlockedActions({
  msg,
  onRetry,
  onDiscard,
}: {
  msg: ChatMessage;
  onRetry: () => void;
  onDiscard: () => void;
}) {
  if (msg.status !== 'failed' && msg.status !== 'blocked') return null;
  const isBlocked = msg.status === 'blocked';
  return (
    <div className="flex items-center gap-2 px-1 mt-0.5">
      <span className={`font-label text-[11px] font-medium ${isBlocked ? 'text-warning' : 'text-error'}`}>
        {msg.statusError ?? (isBlocked ? 'Blocked: verify peer key first' : 'Failed to send')}
      </span>
      <button
        type="button"
        onClick={onRetry}
        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-surface-container-high border border-outline-variant font-label text-[11px] font-semibold text-primary hover:border-primary transition-colors"
      >
        <RotateCcw className="w-3 h-3" />
        <span>Retry</span>
      </button>
      <button
        type="button"
        onClick={onDiscard}
        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-surface-container border border-outline-variant font-label text-[11px] font-medium text-on-surface-variant hover:text-error hover:border-error/60 transition-colors"
      >
        <X className="w-3 h-3" />
        <span>Discard</span>
      </button>
    </div>
  );
}

function VoiceNoteBubble({
  msg,
  isPlaying,
  isDecrypting,
  progress,
  onTogglePlay,
  onSeek,
  onBurn,
}: {
  msg: ChatMessage;
  isPlaying: boolean;
  isDecrypting: boolean;
  progress: number;
  onTogglePlay: () => void;
  onSeek: (ratio: number) => void;
  onBurn?: () => void;
}) {
  const duration = msg.durationSec ?? 24;
  const bars = msg.waveform && msg.waveform.length > 0 ? msg.waveform : DEFAULT_WAVEFORM;
  const elapsed = Math.round(progress * duration);
  const activeBarCount = Math.round(progress * bars.length);
  const isTampered = msg.mediaVerification === 'tampered';
  const isVerified = msg.mediaVerification === 'verified';

  return (
    <div
      className={`w-full max-w-md bg-surface-container border ${
        isTampered ? 'border-error/70' : 'border-outline-variant'
      } rounded-lg ${
        msg.sender === 'me' ? 'rounded-br-sm bg-surface-container-high' : 'rounded-bl-sm'
      } px-3.5 py-3 flex flex-col gap-2`}
    >
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onTogglePlay}
          disabled={isDecrypting}
          aria-label={isPlaying ? 'Pause voice note' : 'Play voice note'}
          className="w-10 h-10 rounded-full bg-primary text-on-primary flex items-center justify-center shrink-0 hover:opacity-90 active:scale-95 transition-all duration-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
        >
          {isDecrypting ? (
            <Loader2 className="w-[18px] h-[18px] animate-spin" />
          ) : isPlaying ? (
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
            const lit = idx < (progress > 0 ? activeBarCount : 0);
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
        <div className="flex items-center gap-1.5 min-w-0">
          <span className="font-label text-[12px] font-medium text-primary truncate">
            {msg.mediaDescriptor ? 'Encrypted voice note' : 'Demo voice note'}
          </span>
          {isVerified && (
            <span className="inline-flex items-center gap-0.5 font-label text-[11px] font-medium text-success">
              <ShieldCheck className="w-3 h-3" />
              <span>Verified</span>
            </span>
          )}
          {isTampered && (
            <span className="inline-flex items-center gap-0.5 font-label text-[11px] font-medium text-error">
              <AlertTriangle className="w-3 h-3" />
              <span>Tamper detected</span>
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          {onBurn && (
            <button
              type="button"
              onClick={onBurn}
              title="Burn voice note and delete encrypted chunks"
              aria-label="Burn voice note"
              className="text-on-surface-variant hover:text-error transition-colors"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          )}
          {msg.burnAfterReading && (
            <Flame className="w-3 h-3 text-warning" aria-label="Burn after reading" />
          )}
          <span className="font-label text-[12px] text-on-surface-variant tabular-nums">
            {msg.timestamp}
          </span>
          {msg.sender === 'me' && <MessageStatusIndicator status={msg.status} />}
        </div>
      </div>
    </div>
  );
}

export function ChatThread({
  conversation,
  inspectorOpen,
  isOnline,
  transportMode = 'local-only',
  queuedCount = 0,
  peerTyping = false,
  vaultLockEpoch,
  onToggleInspector,
  onBackMobile,
  onSendMessage,
  onRetryMessage,
  onDeleteMessage,
  onUpdateMediaVerification,
  onDraftChange,
  onTypingChange,
  onNotify,
  onOpenNewChat,
  onLoadDemoWorkspace,
  isMobileLayout = false,
}: ChatThreadProps) {
  const streamEndRef = useRef<HTMLDivElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const typingTimerRef = useRef<number | null>(null);
  const typingActiveRef = useRef<boolean>(false);

  // Voice recording refs
  const mediaStreamRef = useRef<MediaStream | null>(null);
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const recordedChunksRef = useRef<BlobPart[]>([]);
  const recordStartRef = useRef<number>(0);
  const recordCancelledRef = useRef<boolean>(false);

  // Playback & strict object URL lifecycle management
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const objectUrlsRef = useRef<Map<string, string>>(new Map());

  const [text, setText] = useState(conversation?.draft ?? '');
  const [sendError, setSendError] = useState<string | null>(null);
  const [busyAttachment, setBusyAttachment] = useState(false);

  const [playingId, setPlayingId] = useState<string | null>(null);
  const [decryptingMediaId, setDecryptingMediaId] = useState<string | null>(null);
  const [progressMap, setProgressMap] = useState<Record<string, number>>({});

  const [recording, setRecording] = useState(false);
  const [recordSec, setRecordSec] = useState(0);

  const stopAllRecordingHardware = useCallback(() => {
    if (mediaRecorderRef.current && mediaRecorderRef.current.state !== 'inactive') {
      try {
        mediaRecorderRef.current.stop();
      } catch {
        // ignore recorder stop error
      }
    }
    mediaRecorderRef.current = null;
    if (mediaStreamRef.current) {
      for (const track of mediaStreamRef.current.getTracks()) {
        try {
          track.stop();
        } catch {
          // ignore track stop error
        }
      }
      mediaStreamRef.current = null;
    }
  }, []);

  const stopAudioElement = useCallback(() => {
    if (audioRef.current) {
      audioRef.current.pause();
      audioRef.current.removeAttribute('src');
      audioRef.current.load();
      audioRef.current = null;
    }
    setPlayingId(null);
  }, []);

  const revokeObjectUrlForMessage = useCallback((messageId: string) => {
    const existing = objectUrlsRef.current.get(messageId);
    if (existing) {
      URL.revokeObjectURL(existing);
      objectUrlsRef.current.delete(messageId);
    }
  }, []);

  const revokeAllObjectUrls = useCallback(() => {
    stopAudioElement();
    for (const url of objectUrlsRef.current.values()) {
      URL.revokeObjectURL(url);
    }
    objectUrlsRef.current.clear();
  }, [stopAudioElement]);

  // Revoke all object URLs & stop mic tracks on unmount or vault lock
  useEffect(() => {
    return () => {
      recordCancelledRef.current = true;
      stopAllRecordingHardware();
      revokeAllObjectUrls();
    };
  }, [stopAllRecordingHardware, revokeAllObjectUrls]);

  useEffect(() => {
    if (vaultLockEpoch > 0) {
      recordCancelledRef.current = true;
      stopAllRecordingHardware();
      revokeAllObjectUrls();
      setRecording(false);
      setRecordSec(0);
    }
  }, [vaultLockEpoch, stopAllRecordingHardware, revokeAllObjectUrls]);

  // Reset state & revoke URLs when switching conversations
  useEffect(() => {
    if (typingTimerRef.current) {
      window.clearTimeout(typingTimerRef.current);
      typingTimerRef.current = null;
    }
    typingActiveRef.current = false;
    recordCancelledRef.current = true;
    stopAllRecordingHardware();
    revokeAllObjectUrls();
    setText(conversation?.draft ?? '');
    setSendError(null);
    setRecording(false);
    setRecordSec(0);
    setProgressMap({});
  }, [conversation?.id, stopAllRecordingHardware, revokeAllObjectUrls]);

  // Revoke object URLs for any messages removed by disappearing timers or burn-after-reading
  useEffect(() => {
    const activeIds = new Set((conversation?.messages ?? []).map((m) => m.id));
    for (const [msgId] of objectUrlsRef.current.entries()) {
      if (!activeIds.has(msgId)) {
        if (playingId === msgId) stopAudioElement();
        revokeObjectUrlForMessage(msgId);
      }
    }
  }, [conversation?.messages, playingId, stopAudioElement, revokeObjectUrlForMessage]);

  useEffect(() => {
    streamEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
  }, [conversation?.messages.length, conversation?.id]);

  // Demo-only playback progress fallback (only for seeded demo voice notes without local blob)
  useEffect(() => {
    if (!playingId || !conversation || audioRef.current) return;
    const msg = conversation.messages.find((m) => m.id === playingId);
    if (!msg || msg.mediaDescriptor) return;
    const total = msg.durationSec ?? 24;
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
  }, [playingId, conversation]);

  useEffect(() => {
    if (!recording) return;
    const interval = window.setInterval(() => {
      setRecordSec((s) => s + 1);
    }, 1000);
    return () => window.clearInterval(interval);
  }, [recording]);

  if (!conversation) {
    return (
      <main
        className={`${
          isMobileLayout ? 'min-h-screen w-full' : 'h-screen'
        } flex flex-col items-center justify-center bg-surface px-6 text-center gap-4`}
      >
        <div className="w-14 h-14 rounded-2xl bg-primary-container/70 border border-primary/50 flex items-center justify-center text-primary">
          <Lock className="w-6 h-6" />
        </div>
        <div className="flex flex-col gap-1.5 max-w-sm">
          <h2 className="font-headline text-[20px] font-semibold text-on-surface">
            No encrypted session selected
          </h2>
          <p className="font-body text-[14px] text-on-surface-variant text-pretty">
            Create a new secret chat with a fragment-only invite key, or load the local demo workspace to inspect encrypted threads.
          </p>
        </div>
        <div className="flex flex-wrap items-center justify-center gap-3 mt-1">
          {onOpenNewChat && (
            <button
              type="button"
              onClick={onOpenNewChat}
              className="px-5 py-2.5 rounded-full bg-primary text-on-primary font-label text-[14px] font-semibold hover:opacity-90 transition-opacity"
            >
              New Secret Chat
            </button>
          )}
          {onLoadDemoWorkspace && (
            <button
              type="button"
              onClick={onLoadDemoWorkspace}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-full bg-surface-container-high border border-outline-variant text-on-surface font-label text-[14px] font-medium hover:bg-surface-container-highest transition-colors"
            >
              <Database className="w-4 h-4 text-primary" />
              <span>Load Demo Workspace</span>
            </button>
          )}
        </div>
      </main>
    );
  }

  const keyChangeBlocking = Boolean(conversation.keyChangedWarning);

  const startVoiceRecording = async () => {
    setSendError(null);
    if (keyChangeBlocking) {
      setSendError('Sending blocked: peer identity key changed. Verify the new safety number first.');
      return;
    }
    if (
      typeof navigator === 'undefined' ||
      !navigator.mediaDevices ||
      typeof navigator.mediaDevices.getUserMedia !== 'function' ||
      typeof MediaRecorder === 'undefined'
    ) {
      const errMsg = 'Microphone MediaRecorder is unavailable in this browser.';
      setSendError(errMsg);
      onNotify(errMsg, 'error');
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      const mimeType = pickSupportedAudioMime();
      const recorder = mimeType ? new MediaRecorder(stream, { mimeType }) : new MediaRecorder(stream);

      mediaStreamRef.current = stream;
      mediaRecorderRef.current = recorder;
      recordedChunksRef.current = [];
      recordCancelledRef.current = false;
      recordStartRef.current = Date.now();

      recorder.ondataavailable = (ev: BlobEvent) => {
        if (ev.data && ev.data.size > 0) {
          recordedChunksRef.current.push(ev.data);
        }
      };

      recorder.onerror = () => {
        stopAllRecordingHardware();
        setRecording(false);
        setRecordSec(0);
        const errMsg = 'Audio recording interrupted by browser.';
        setSendError(errMsg);
        onNotify(errMsg, 'error');
      };

      recorder.onstop = async () => {
        const wasCancelled = recordCancelledRef.current;
        const elapsedSec = Math.max(1, Math.round((Date.now() - recordStartRef.current) / 1000));
        const activeMime = recorder.mimeType || mimeType || 'audio/webm';
        const parts = recordedChunksRef.current;
        recordedChunksRef.current = [];

        if (mediaStreamRef.current) {
          for (const track of mediaStreamRef.current.getTracks()) {
            track.stop();
          }
          mediaStreamRef.current = null;
        }
        mediaRecorderRef.current = null;
        setRecording(false);
        setRecordSec(0);

        if (wasCancelled || parts.length === 0) return;

        setBusyAttachment(true);
        try {
          const audioBlob = new Blob(parts, { type: activeMime });
          const bytes = new Uint8Array(await audioBlob.arrayBuffer());
          const waveform = await computeRealAudioWaveform(bytes, 20);
          const ext = activeMime.includes('mp4') ? 'm4a' : activeMime.includes('ogg') ? 'ogg' : 'webm';

          const { blobRecord, descriptor } = await encryptMediaBlob({
            threadId: conversation.id,
            kind: 'voice',
            bytes,
            fileName: `voice-note-${Date.now()}.${ext}`,
            mimeType: activeMime,
          });

          await localMediaStore.putCipherBlob(blobRecord);

          await onSendMessage(conversation.id, {
            sender: 'me',
            kind: 'voice',
            durationSec: elapsedSec,
            waveform,
            mediaId: descriptor.mediaId,
            mediaDescriptor: descriptor,
            mediaVerification: 'verified',
            fileChecksum: `${descriptor.manifestSha256.slice(0, 4)} · ${descriptor.manifestSha256.slice(4, 8)}`,
            status: isOnline ? 'sending' : 'queued',
            burnAfterReading: conversation.burnAfterReading,
          });
        } catch (err) {
          const msg = err instanceof Error ? err.message : 'Failed to encrypt voice recording.';
          setSendError(msg);
          onNotify(msg, 'error');
        } finally {
          setBusyAttachment(false);
        }
      };

      recorder.start(250);
      setRecording(true);
      setRecordSec(0);
    } catch (err) {
      const msg =
        err instanceof Error
          ? `Microphone permission denied: ${err.message}`
          : 'Microphone access denied.';
      setSendError(msg);
      onNotify(msg, 'error');
    }
  };

  const cancelVoiceRecording = () => {
    recordCancelledRef.current = true;
    stopAllRecordingHardware();
    setRecording(false);
    setRecordSec(0);
  };

  const stopAndSendVoiceRecording = () => {
    recordCancelledRef.current = false;
    if (mediaRecorderRef.current && mediaRecorderRef.current.state !== 'inactive') {
      mediaRecorderRef.current.stop();
    } else {
      setRecording(false);
      setRecordSec(0);
    }
  };

  const handleTogglePlayVoice = async (msg: ChatMessage) => {
    if (playingId === msg.id) {
      if (audioRef.current) {
        audioRef.current.pause();
      }
      setPlayingId(null);
      return;
    }

    stopAudioElement();

    // Seeded demo voice note without encrypted media blob
    if (!msg.mediaDescriptor) {
      setPlayingId(msg.id);
      return;
    }

    setDecryptingMediaId(msg.id);
    onUpdateMediaVerification(conversation.id, msg.id, 'verifying');
    try {
      let url = objectUrlsRef.current.get(msg.id);
      if (!url) {
        const cipherBlob = await localMediaStore.getCipherBlob(msg.mediaDescriptor.mediaId);
        if (!cipherBlob) {
          throw new Error('Encrypted voice chunks are missing or were purged from IndexedDB.');
        }
        const plainBytes = await decryptMediaBlob({
          threadId: conversation.id,
          descriptor: msg.mediaDescriptor,
          blobRecord: cipherBlob,
        });
        const copy = new Uint8Array(plainBytes.byteLength);
        copy.set(plainBytes);
        const audioBlob = new Blob([copy], {
          type: msg.mediaDescriptor.mimeType || 'audio/webm',
        });
        url = URL.createObjectURL(audioBlob);
        objectUrlsRef.current.set(msg.id, url);
      }

      onUpdateMediaVerification(conversation.id, msg.id, 'verified');

      const audio = new Audio(url);
      audioRef.current = audio;

      const existingRatio = progressMap[msg.id] ?? 0;
      audio.addEventListener('loadedmetadata', () => {
        if (existingRatio > 0 && Number.isFinite(audio.duration) && audio.duration > 0) {
          audio.currentTime = existingRatio * audio.duration;
        }
      });
      audio.addEventListener('timeupdate', () => {
        const total = Number.isFinite(audio.duration) && audio.duration > 0
          ? audio.duration
          : msg.durationSec ?? 1;
        setProgressMap((prev) => ({
          ...prev,
          [msg.id]: Math.min(1, audio.currentTime / total),
        }));
      });
      audio.addEventListener('ended', () => {
        setPlayingId(null);
        setProgressMap((prev) => ({ ...prev, [msg.id]: 0 }));
      });
      audio.addEventListener('error', () => {
        setPlayingId(null);
        onNotify('Unable to play decrypted audio in this browser.', 'error');
      });

      await audio.play();
      setPlayingId(msg.id);
    } catch (err) {
      onUpdateMediaVerification(conversation.id, msg.id, 'tampered');
      const errMsg =
        err instanceof Error ? err.message : 'Voice note integrity check or decryption failed.';
      onNotify(errMsg, 'error');
    } finally {
      setDecryptingMediaId(null);
    }
  };

  const handleSeekVoice = (msg: ChatMessage, ratio: number) => {
    setProgressMap((prev) => ({ ...prev, [msg.id]: ratio }));
    if (playingId === msg.id && audioRef.current) {
      const total =
        Number.isFinite(audioRef.current.duration) && audioRef.current.duration > 0
          ? audioRef.current.duration
          : msg.durationSec ?? 1;
      audioRef.current.currentTime = ratio * total;
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSendError(null);
    if (recording) {
      stopAndSendVoiceRecording();
      return;
    }
    const trimmed = text.trim();
    if (!trimmed) {
      await startVoiceRecording();
      return;
    }
    if (trimmed.length > MAX_MESSAGE_LENGTH) {
      setSendError(`Message exceeds maximum length of ${MAX_MESSAGE_LENGTH} characters.`);
      return;
    }
    try {
      await onSendMessage(conversation.id, {
        sender: 'me',
        kind: 'text',
        text: trimmed,
        status: keyChangeBlocking ? 'blocked' : isOnline ? 'sending' : 'queued',
        ...(keyChangeBlocking
          ? { statusError: 'Blocked: peer key changed. Verify new safety number first.' }
          : {}),
        burnAfterReading: conversation.burnAfterReading,
      });
      setText('');
      onDraftChange(conversation.id, '');
      if (typingActiveRef.current) {
        typingActiveRef.current = false;
        if (typingTimerRef.current) {
          window.clearTimeout(typingTimerRef.current);
          typingTimerRef.current = null;
        }
        onTypingChange?.(conversation.id, false);
      }
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : 'Failed to encrypt message.';
      setSendError(errMsg);
      onNotify(errMsg, 'error');
    }
  };

  const handleFileSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setSendError(null);

    if (file.size === 0) {
      const msg = 'Cannot attach an empty file.';
      setSendError(msg);
      onNotify(msg, 'error');
      return;
    }
    if (file.size > MAX_MEDIA_FILE_BYTES) {
      const limitMiB = Math.round(MAX_MEDIA_FILE_BYTES / (1024 * 1024));
      const msg = `File exceeds the ${limitMiB} MiB encrypted local attachment limit.`;
      setSendError(msg);
      onNotify(msg, 'error');
      return;
    }

    setBusyAttachment(true);
    try {
      const safeName = sanitizeFileName(file.name);
      const bytes = new Uint8Array(await file.arrayBuffer());
      const { blobRecord, descriptor } = await encryptMediaBlob({
        threadId: conversation.id,
        kind: 'file',
        bytes,
        fileName: safeName,
        mimeType: file.type || 'application/octet-stream',
      });

      await localMediaStore.putCipherBlob(blobRecord);

      const checksum = `${descriptor.manifestSha256.slice(0, 4)} · ${descriptor.manifestSha256.slice(4, 8)}`;
      await onSendMessage(conversation.id, {
        sender: 'me',
        kind: 'file',
        fileName: descriptor.fileName,
        fileSize: formatFileSize(descriptor.size),
        fileChecksum: checksum,
        mediaId: descriptor.mediaId,
        mediaDescriptor: descriptor,
        mediaVerification: 'verified',
        status: keyChangeBlocking ? 'blocked' : isOnline ? 'sending' : 'queued',
        ...(keyChangeBlocking
          ? { statusError: 'Blocked: peer key changed. Verify new safety number first.' }
          : {}),
        burnAfterReading: conversation.burnAfterReading,
      });
    } catch (err) {
      const errMsg =
        err instanceof Error ? err.message : 'Unable to chunk-encrypt and seal file attachment.';
      setSendError(errMsg);
      onNotify(errMsg, 'error');
    } finally {
      setBusyAttachment(false);
    }
  };

  const handleDownloadEncryptedFile = async (msg: ChatMessage) => {
    if (!msg.mediaDescriptor) {
      onNotify('Seeded demo attachment has no local encrypted chunks to download.', 'info');
      return;
    }

    setDecryptingMediaId(msg.id);
    onUpdateMediaVerification(conversation.id, msg.id, 'verifying');
    try {
      const cipherBlob = await localMediaStore.getCipherBlob(msg.mediaDescriptor.mediaId);
      if (!cipherBlob) {
        throw new Error('Encrypted attachment chunks were not found in IndexedDB.');
      }

      const plainBytes = await decryptMediaBlob({
        threadId: conversation.id,
        descriptor: msg.mediaDescriptor,
        blobRecord: cipherBlob,
      });

      onUpdateMediaVerification(conversation.id, msg.id, 'verified');

      // Force safe binary MIME and download attribute so HTML/SVG cannot execute inline
      const safeName = sanitizeFileName(msg.mediaDescriptor.fileName);
      const safeMime = getSafeDownloadMimeType(msg.mediaDescriptor.mimeType);
      const copy = new Uint8Array(plainBytes.byteLength);
      copy.set(plainBytes);
      const blob = new Blob([copy], { type: safeMime });
      const url = URL.createObjectURL(blob);

      try {
        const anchor = document.createElement('a');
        anchor.href = url;
        anchor.download = safeName;
        anchor.rel = 'noopener noreferrer';
        document.body.appendChild(anchor);
        anchor.click();
        document.body.removeChild(anchor);
      } finally {
        window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      }

      onNotify(`Verified SHA-256 manifest & downloaded ${safeName}`);
    } catch (err) {
      onUpdateMediaVerification(conversation.id, msg.id, 'tampered');
      const errMsg =
        err instanceof Error ? err.message : 'Attachment tamper detected during decryption.';
      onNotify(errMsg, 'error');
    } finally {
      setDecryptingMediaId(null);
    }
  };

  const handlePurgeMessage = (msg: ChatMessage) => {
    if (playingId === msg.id) stopAudioElement();
    revokeObjectUrlForMessage(msg.id);
    onDeleteMessage(conversation.id, msg.id, msg.mediaDescriptor?.mediaId ?? msg.mediaId);
  };

  const transportLabel =
    transportMode === 'direct-ws'
      ? 'Direct WS'
      : transportMode === 'polling'
        ? 'Polling'
        : transportMode === 'offline'
          ? queuedCount > 0
            ? `Offline · ${queuedCount} queued`
            : 'Offline · queued'
          : 'Local Vault';

  const bannerText =
    conversation.disappearingTimer === 'off'
      ? `Static AES-256-GCM · ${transportLabel}`
      : `Static AES-256-GCM · ${getTimerLabel(conversation.disappearingTimer)} · ${transportLabel}`;

  const honestStatusLabel = conversation.keyChangedWarning
    ? 'Key Changed · Verification Required'
    : conversation.isDemo
      ? 'Local Demo · Static Key'
      : conversation.verified
        ? `Verified · ${transportLabel}`
        : `Unverified · ${transportLabel}`;

  return (
    <main
      className={`${
        isMobileLayout ? 'min-h-screen w-full' : 'h-screen'
      } flex flex-col bg-surface min-w-0`}
    >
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
            online={
              isOnline &&
              conversation.online &&
              conversation.category !== 'groups' &&
              !conversation.isDemo
            }
            onlineBorderClass="border-surface-container-low"
          />

          <div className="flex flex-col min-w-0">
            <div className="flex items-center gap-1.5 min-w-0">
              <h2 className="font-title text-[16px] leading-[22px] font-semibold text-on-surface truncate">
                {conversation.name}
              </h2>
              {conversation.isDemo && (
                <span className="font-label text-[12px] font-medium text-on-surface-variant shrink-0">
                  · Demo
                </span>
              )}
            </div>
            <span
              className={`font-label text-[12px] leading-[16px] font-medium truncate ${
                conversation.keyChangedWarning
                  ? 'text-error'
                  : conversation.verified && !conversation.isDemo
                    ? 'text-success'
                    : 'text-on-surface-variant'
              }`}
            >
              {honestStatusLabel}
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
            conversation.keyChangedWarning
              ? 'bg-error/15 border-error text-error hover:bg-error/20'
              : conversation.verified
                ? 'bg-primary-container border-primary text-on-primary-container hover:opacity-90'
                : 'bg-surface-container border-outline text-on-surface-variant hover:border-warning hover:text-warning'
          }`}
        >
          {conversation.keyChangedWarning ? (
            <AlertTriangle className="w-4 h-4 text-error shrink-0" />
          ) : conversation.verified ? (
            <VerifiedShieldIcon className="w-4 h-4 text-primary shrink-0" />
          ) : (
            <ShieldAlert className="w-4 h-4 text-warning shrink-0" />
          )}
          <span className="font-label text-[12px] font-medium">
            {conversation.keyChangedWarning
              ? 'Key Changed'
              : isMobileLayout
                ? conversation.verified
                  ? 'Verified'
                  : 'Verify'
                : conversation.verified
                  ? 'Verified Key'
                  : 'Unverified Key'}
          </span>
        </button>
      </header>

      {/* Offline Status Banner */}
      {!isOnline && (
        <div
          role="status"
          className="px-4 lg:px-6 py-2 bg-warning/15 border-b border-warning/40 flex items-center justify-between gap-2 text-warning shrink-0"
        >
          <div className="flex items-center gap-2 min-w-0">
            <WifiOff className="w-4 h-4 shrink-0" />
            <span className="font-label text-[12px] font-medium truncate">
              Offline mode — new messages and media are encrypted locally and queued until reconnected.
            </span>
          </div>
        </div>
      )}

      {/* High-Contrast Key Changed / Unverified Peer Warning Banner */}
      {conversation.keyChangedWarning ? (
        <div
          role="alert"
          className="px-4 lg:px-6 py-3 bg-error/15 border-b border-error/60 flex flex-wrap items-center justify-between gap-3 shrink-0"
        >
          <div className="flex items-start gap-2.5 min-w-0 flex-1">
            <ShieldAlert className="w-5 h-5 text-error shrink-0 mt-0.5" />
            <div className="flex flex-col gap-0.5 min-w-0">
              <span className="font-label text-[13px] font-semibold text-error">
                Security Warning: {conversation.name}’s identity key changed
              </span>
              <span className="font-body text-[12px] text-on-surface text-pretty">
                {conversation.keyChangedWarning.reason} Previous{' '}
                <code className="font-mono text-[11px]">{conversation.keyChangedWarning.previousFingerprint}</code>{' '}
                → New{' '}
                <code className="font-mono text-[11px]">{conversation.keyChangedWarning.newFingerprint}</code>.
                Silent trust updates are blocked until you verify the new safety number.
              </span>
            </div>
          </div>
          <button
            type="button"
            onClick={onToggleInspector}
            className="px-3.5 py-1.5 rounded-full bg-error text-on-primary font-label text-[12px] font-semibold hover:opacity-90 transition-opacity shrink-0"
          >
            Inspect & Re-verify
          </button>
        </div>
      ) : !conversation.verified ? (
        <div className="px-4 lg:px-6 py-2 bg-warning/10 border-b border-warning/35 flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <ShieldAlert className="w-4 h-4 text-warning shrink-0" />
            <span className="font-label text-[12px] font-medium text-on-surface truncate">
              Unverified peer — compare safety numbers or scan QR out-of-band before trusting this key.
            </span>
          </div>
          <button
            type="button"
            onClick={onToggleInspector}
            className="font-label text-[12px] font-semibold text-warning hover:underline shrink-0"
          >
            Verify Key
          </button>
        </div>
      ) : null}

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
              Messages, chunked files, and voice notes are encrypted with AES-256-GCM before storage in your local vault.
            </p>
          </div>
        ) : (
          conversation.messages.map((msg) => {
            const isMe = msg.sender === 'me';

            if (msg.decryptionError) {
              return (
                <div
                  key={msg.id}
                  className={`flex flex-col gap-1 ${
                    isMe ? 'self-end items-end' : 'self-start items-start'
                  } max-w-lg`}
                >
                  <div className="border border-error/50 bg-error/10 rounded-lg px-4 py-3 flex items-start gap-2.5">
                    <AlertTriangle className="w-4 h-4 text-error shrink-0 mt-0.5" />
                    <div className="flex flex-col gap-0.5">
                      <span className="font-label text-[13px] font-semibold text-error">
                        Unable to decrypt message
                      </span>
                      <span className="font-body text-[12px] text-on-surface-variant">
                        {msg.decryptionError}
                      </span>
                    </div>
                  </div>
                </div>
              );
            }

            const fileVerified = msg.mediaVerification === 'verified';
            const fileTampered = msg.mediaVerification === 'tampered';
            const fileVerifying = decryptingMediaId === msg.id || msg.mediaVerification === 'verifying';
            const displayFileName = msg.fileName ? sanitizeFileName(msg.fileName) : 'attachment.bin';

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
                  <>
                    <VoiceNoteBubble
                      msg={msg}
                      isPlaying={playingId === msg.id}
                      isDecrypting={decryptingMediaId === msg.id}
                      progress={progressMap[msg.id] ?? 0}
                      onTogglePlay={() => void handleTogglePlayVoice(msg)}
                      onSeek={(ratio) => handleSeekVoice(msg, ratio)}
                      onBurn={isMe && msg.burnAfterReading ? () => handlePurgeMessage(msg) : undefined}
                    />
                    <FailedOrBlockedActions
                      msg={msg}
                      onRetry={() => void onRetryMessage(conversation.id, msg.id)}
                      onDiscard={() => handlePurgeMessage(msg)}
                    />
                  </>
                ) : msg.kind === 'file' ? (
                  <>
                    <div
                      className={`border ${
                        fileTampered ? 'border-error/70 bg-error/5' : 'border-outline-variant'
                      } rounded-lg px-4 py-3 flex items-center gap-3 ${
                        isMe
                          ? 'bg-surface-container-high rounded-br-sm'
                          : 'bg-surface-container rounded-bl-sm'
                      }`}
                    >
                      <div className="w-10 h-10 rounded-md bg-primary-container border border-primary/50 flex items-center justify-center text-primary shrink-0">
                        <FileLock2 className="w-5 h-5" />
                      </div>
                      <div className="flex flex-col min-w-0 flex-1 gap-0.5">
                        <span className="font-body text-[14px] font-medium text-on-surface truncate">
                          {displayFileName}
                        </span>
                        <span className="font-mono text-[11px] text-on-surface-variant tabular-nums">
                          {msg.fileSize}
                          {msg.mediaDescriptor
                            ? ` · ${msg.mediaDescriptor.chunkCount} chunk${msg.mediaDescriptor.chunkCount > 1 ? 's' : ''}`
                            : ''}
                          {msg.fileChecksum ? ` · SHA-256 ${msg.fileChecksum}` : ''}
                        </span>
                        <div className="flex items-center justify-between gap-2 mt-1">
                          <div className="flex items-center gap-1.5">
                            {fileTampered ? (
                              <span className="inline-flex items-center gap-1 font-label text-[11px] font-semibold text-error">
                                <AlertTriangle className="w-3.5 h-3.5" />
                                <span>Tamper detected</span>
                              </span>
                            ) : fileVerified ? (
                              <span className="inline-flex items-center gap-1 font-label text-[11px] font-medium text-success">
                                <ShieldCheck className="w-3.5 h-3.5" />
                                <span>Verified</span>
                              </span>
                            ) : (
                              <span className="font-label text-[11px] text-on-surface-variant">
                                {msg.mediaDescriptor ? 'Encrypted chunks' : 'Demo metadata'}
                              </span>
                            )}
                          </div>

                          <div className="flex items-center gap-2 shrink-0">
                            {msg.mediaDescriptor && (
                              <button
                                type="button"
                                disabled={fileVerifying}
                                onClick={() => void handleDownloadEncryptedFile(msg)}
                                aria-label={`Decrypt and download ${displayFileName}`}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-surface-container-low border border-outline-variant text-primary hover:border-primary font-label text-[11px] font-semibold transition-colors disabled:opacity-60"
                              >
                                {fileVerifying ? (
                                  <Loader2 className="w-3 h-3 animate-spin" />
                                ) : (
                                  <Download className="w-3 h-3" />
                                )}
                                <span>Download</span>
                              </button>
                            )}
                            {isMe && msg.burnAfterReading && (
                              <button
                                type="button"
                                onClick={() => handlePurgeMessage(msg)}
                                title="Burn file and delete encrypted chunks"
                                aria-label="Burn file attachment"
                                className="text-on-surface-variant hover:text-error transition-colors"
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            )}
                            <span className="font-label text-[12px] text-on-surface-variant tabular-nums">
                              {msg.timestamp}
                            </span>
                            {isMe && <MessageStatusIndicator status={msg.status} />}
                          </div>
                        </div>
                      </div>
                    </div>
                    <FailedOrBlockedActions
                      msg={msg}
                      onRetry={() => void onRetryMessage(conversation.id, msg.id)}
                      onDiscard={() => handlePurgeMessage(msg)}
                    />
                  </>
                ) : (
                  <>
                    <div className="flex items-center gap-2">
                      {isMe && msg.burnAfterReading && (
                        <button
                          type="button"
                          onClick={() => handlePurgeMessage(msg)}
                          title="Burn message now"
                          aria-label="Burn message now"
                          className="opacity-0 group-hover:opacity-100 focus:opacity-100 text-on-surface-variant hover:text-error transition-opacity p-1 rounded-full"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                      <div
                        className={`border ${
                          msg.status === 'failed'
                            ? 'border-error/60'
                            : msg.status === 'blocked'
                              ? 'border-warning/60'
                              : 'border-outline-variant'
                        } rounded-lg px-4 py-3 ${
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
                          {isMe && <MessageStatusIndicator status={msg.status} />}
                        </div>
                      </div>
                    </div>
                    <FailedOrBlockedActions
                      msg={msg}
                      onRetry={() => void onRetryMessage(conversation.id, msg.id)}
                      onDiscard={() => handlePurgeMessage(msg)}
                    />
                  </>
                )}
              </div>
            );
          })
        )}
        {peerTyping && (
          <div className="self-start inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-surface-container border border-outline-variant text-on-surface-variant font-label text-[12px]">
            <span className="w-1.5 h-1.5 rounded-full bg-primary animate-pulse" />
            <span>{conversation.name} is typing…</span>
          </div>
        )}
        <div ref={streamEndRef} />
      </div>

      {/* Bottom Composer Bar */}
      <footer className="sticky bottom-0 z-20 bg-surface-container-low border-t border-outline-variant px-4 lg:px-6 py-3 shrink-0 flex flex-col gap-2">
        {sendError && (
          <div className="flex items-center gap-1.5 text-[12px] font-label text-error px-2">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
            <span>{sendError}</span>
          </div>
        )}

        <input
          ref={fileInputRef}
          type="file"
          className="hidden"
          onChange={handleFileSelected}
        />

        <form onSubmit={handleSubmit} className="flex items-center gap-2">
          <button
            type="button"
            disabled={busyAttachment || recording}
            onClick={() => fileInputRef.current?.click()}
            aria-label="Attach encrypted file"
            title="Attach encrypted file (up to 25 MiB)"
            className="inline-flex items-center justify-center w-10 h-10 rounded-full text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors duration-100 shrink-0 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
          >
            {busyAttachment ? (
              <Loader2 className="w-5 h-5 animate-spin text-primary" />
            ) : (
              <Paperclip className="w-5 h-5" />
            )}
          </button>

          {recording ? (
            <div className="flex-1 flex items-center justify-between gap-3 bg-surface-container border border-primary rounded-full px-4 py-2">
              <div className="flex items-center gap-2 min-w-0">
                <span className="w-2.5 h-2.5 rounded-full bg-error animate-vesper-rec shrink-0" />
                <span className="font-body text-[14px] text-on-surface truncate">
                  Recording encrypted voice note…
                </span>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                <span className="font-mono text-[13px] text-primary tabular-nums">
                  {formatDuration(recordSec)}
                </span>
                <button
                  type="button"
                  onClick={cancelVoiceRecording}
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
              maxLength={MAX_MESSAGE_LENGTH}
              value={text}
              onChange={(e) => {
                const nextVal = e.target.value;
                setSendError(null);
                setText(nextVal);
                onDraftChange(conversation.id, nextVal);
                if (onTypingChange) {
                  if (nextVal.trim().length > 0) {
                    if (!typingActiveRef.current) {
                      typingActiveRef.current = true;
                      onTypingChange(conversation.id, true);
                    }
                    if (typingTimerRef.current) window.clearTimeout(typingTimerRef.current);
                    typingTimerRef.current = window.setTimeout(() => {
                      typingActiveRef.current = false;
                      onTypingChange(conversation.id, false);
                    }, 2500);
                  } else if (typingActiveRef.current) {
                    typingActiveRef.current = false;
                    if (typingTimerRef.current) window.clearTimeout(typingTimerRef.current);
                    onTypingChange(conversation.id, false);
                  }
                }
              }}
              aria-label="Write an encrypted message"
              placeholder={
                keyChangeBlocking
                  ? `Verify ${conversation.name}’s new key before sending...`
                  : `Message ${conversation.name}...`
              }
              className="flex-1 min-w-0 bg-surface-container border border-outline-variant rounded-full px-4 py-2 font-body text-[15px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none focus:ring-0 transition-colors"
            />
          )}

          <button
            type="submit"
            disabled={busyAttachment}
            aria-label={
              recording
                ? 'Stop and send voice note'
                : text.trim().length > 0
                  ? 'Send encrypted message'
                  : 'Record voice note'
            }
            className="inline-flex items-center justify-center w-10 h-10 rounded-full bg-primary text-on-primary hover:opacity-90 active:scale-95 transition-all duration-100 shrink-0 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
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

import React, { useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  QrCode,
  ScanLine,
  Timer,
  X,
} from 'lucide-react';
import type { Conversation, DisappearingTimer } from '../types/vesper';
import {
  Avatar,
  QrMatrix,
  SegmentedControl,
  ToggleSwitchRow,
  VerifiedShieldIcon,
} from './ui/Primitives';

type SecurityInspectorProps = {
  conversation: Conversation;
  onClose: () => void;
  onTimerChange: (conversationId: string, timer: DisappearingTimer) => void;
  onToggleP2p: (conversationId: string, next: boolean) => void;
  onToggleBurn: (conversationId: string, next: boolean) => void;
  onToggleVerified: (conversationId: string, next: boolean) => void;
  onNotify: (message: string) => void;
  isMobileLayout?: boolean;
};

const TIMER_OPTIONS: Array<{ value: DisappearingTimer; label: string }> = [
  { value: 'off', label: 'Off' },
  { value: '5m', label: '5m' },
  { value: '1h', label: '1h' },
  { value: '24h', label: '24h' },
];

export function SecurityInspector({
  conversation,
  onClose,
  onTimerChange,
  onToggleP2p,
  onToggleBurn,
  onToggleVerified,
  onNotify,
  isMobileLayout = false,
}: SecurityInspectorProps) {
  const [scannerOpen, setScannerOpen] = useState(false);
  const [copied, setCopied] = useState(false);

  const shortFingerprint = conversation.keyFingerprint
    .split(' · ')
    .slice(0, 2)
    .join(' · ');

  const handleCopySafetyNumber = async () => {
    const joined = conversation.safetyNumber.join(' ');
    try {
      await navigator.clipboard.writeText(joined);
      setCopied(true);
      onNotify('60-digit safety number copied');
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      onNotify('Copy unavailable in this browser context');
    }
  };

  const handleSimulateScanMatch = () => {
    setScannerOpen(false);
    onToggleVerified(conversation.id, true);
    onNotify(`Verified session key for ${conversation.name}`);
  };

  return (
    <aside
      id="security-inspector"
      aria-label="Session security and key verification"
      className={`${
        isMobileLayout
          ? 'min-h-screen w-full bg-surface'
          : 'h-screen sticky top-0 border-l border-outline-variant bg-surface-container-low'
      } flex flex-col`}
    >
      {/* Header */}
      <header className="px-4 py-3 border-b border-outline-variant flex items-center justify-between gap-2 bg-surface-container-low shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          {isMobileLayout ? (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close security drawer"
              className="inline-flex items-center justify-center w-10 h-10 -ml-2 rounded-full text-on-surface hover:bg-surface-container-high transition-colors shrink-0"
            >
              <X className="w-5 h-5" />
            </button>
          ) : (
            <VerifiedShieldIcon className="w-5 h-5 text-primary shrink-0" />
          )}
          <h2
            className={`font-headline font-semibold text-on-surface truncate ${
              isMobileLayout ? 'text-[20px] leading-[26px]' : 'font-title text-[16px] leading-[22px]'
            }`}
          >
            {isMobileLayout ? 'Verify Safety Number' : 'Session Security'}
          </h2>
        </div>

        {isMobileLayout ? (
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-primary-container border border-primary shrink-0">
            <VerifiedShieldIcon className="w-3.5 h-3.5 text-primary" />
            <span className="font-label text-[12px] font-medium text-on-primary-container">
              E2EE
            </span>
          </span>
        ) : (
          <button
            type="button"
            onClick={onClose}
            aria-label="Close security inspector"
            className="inline-flex items-center justify-center w-8 h-8 rounded-full text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
          >
            <X className="w-[18px] h-[18px]" />
          </button>
        )}
      </header>

      {/* Body */}
      <div className="flex-1 overflow-y-auto px-4 py-4 flex flex-col gap-5">
        {/* Contact summary card (mobile layout) */}
        {isMobileLayout && (
          <section className="flex items-center gap-3 p-3 rounded-lg bg-surface-container border border-outline-variant">
            <Avatar
              initials={conversation.initials}
              size="md"
              accent={conversation.accent}
              isGroup={conversation.category === 'groups'}
              groupIcon={conversation.groupIcon}
            />
            <div className="flex flex-col min-w-0">
              <span className="font-title text-[16px] font-semibold text-on-surface truncate">
                {conversation.name}
              </span>
              <span className="font-mono text-[12px] text-on-surface-variant truncate tabular-nums">
                Key ID · {conversation.keyFingerprint}
              </span>
            </div>
          </section>
        )}

        {/* Verification QR Code / Scanner */}
        <section className="flex flex-col items-center gap-3.5 p-4 rounded-lg bg-surface-container border border-outline-variant">
          <div className="w-full flex items-center justify-between gap-2">
            <span className="font-label text-[14px] font-semibold text-on-surface">
              {isMobileLayout ? 'Session QR Code' : 'Verification QR'}
            </span>
            {isMobileLayout ? (
              <button
                type="button"
                onClick={() => setScannerOpen((v) => !v)}
                className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-surface-container-high border border-outline-variant text-on-surface hover:bg-surface-container-highest transition-colors font-label text-[12px] font-medium whitespace-nowrap"
              >
                {scannerOpen ? (
                  <>
                    <QrCode className="w-3.5 h-3.5 text-primary" />
                    <span>Show QR</span>
                  </>
                ) : (
                  <>
                    <ScanLine className="w-3.5 h-3.5 text-primary" />
                    <span>Open scanner</span>
                  </>
                )}
              </button>
            ) : (
              <span className="font-mono text-[12px] text-primary tabular-nums">
                {shortFingerprint}
              </span>
            )}
          </div>

          {scannerOpen ? (
            <div className="relative w-[164px] h-[164px] rounded-lg bg-surface border border-primary/60 overflow-hidden flex flex-col items-center justify-center p-3 gap-2">
              <div className="absolute inset-x-3 top-3 h-0.5 bg-primary shadow-[0_0_8px_rgba(181,137,82,0.8)] animate-vesper-scan" />
              <ScanLine className="w-7 h-7 text-primary/80" />
              <span className="font-body text-[12px] text-on-surface-variant text-center">
                Align contact’s QR code inside frame
              </span>
              <button
                type="button"
                onClick={handleSimulateScanMatch}
                className="mt-1 px-3 py-1 rounded-full bg-primary text-on-primary font-label text-[12px] font-semibold hover:opacity-90 transition-opacity"
              >
                Confirm Match
              </button>
            </div>
          ) : (
            <QrMatrix
              seed={`${conversation.id}:${conversation.keyFingerprint}`}
              size={isMobileLayout ? 144 : 112}
              label={`Safety number QR code for ${conversation.name}`}
            />
          )}

          {isMobileLayout && !scannerOpen && (
            <p className="font-body text-[13px] leading-[18px] text-on-surface-variant text-center text-pretty">
              Scan {conversation.name}’s code in person or compare the 60-digit safety number below out-of-band.
            </p>
          )}
        </section>

        {/* 60-Digit Safety Number Grid */}
        <section className="flex flex-col gap-2">
          <div className="flex items-center justify-between gap-2">
            <span className="font-label text-[14px] font-semibold text-on-surface">
              60-Digit Safety Number
            </span>
            <button
              type="button"
              onClick={handleCopySafetyNumber}
              className="inline-flex items-center gap-1 font-label text-[12px] font-medium text-on-surface-variant hover:text-primary transition-colors"
            >
              {copied ? (
                <>
                  <Check className="w-3.5 h-3.5 text-success" />
                  <span className="text-success">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>

          <div className="grid grid-cols-3 gap-2 p-3.5 rounded-lg bg-surface-container border border-outline-variant text-center">
            {conversation.safetyNumber.map((block, idx) => (
              <span
                key={idx}
                className={`font-mono text-on-surface tabular-nums ${
                  isMobileLayout ? 'text-[15px] leading-[22px] tracking-[0.8px] font-medium' : 'text-[12px] leading-[18px] tracking-[0.4px]'
                }`}
              >
                {block}
              </span>
            ))}
          </div>
        </section>

        {/* Disappearing Messages Timer */}
        <section className="flex flex-col gap-2">
          <div className="flex items-center gap-1.5">
            <Timer className="w-4 h-4 text-primary shrink-0" />
            <span className="font-label text-[14px] font-semibold text-on-surface">
              Disappearing Messages
            </span>
          </div>
          <SegmentedControl
            options={TIMER_OPTIONS}
            value={conversation.disappearingTimer}
            onChange={(next) => {
              onTimerChange(conversation.id, next);
              onNotify(
                next === 'off'
                  ? 'Disappearing messages turned off'
                  : `Disappearing timer set to ${next}`
              );
            }}
            ariaLabel="Disappearing messages timer"
            size={isMobileLayout ? 'md' : 'sm'}
          />
        </section>

        {/* Session Toggles */}
        <section className="flex flex-col gap-2">
          <ToggleSwitchRow
            id="inspector-p2p"
            label="P2P Direct Mode"
            description="Bypass relay servers."
            checked={conversation.p2pDirect}
            onChange={(next) => {
              onToggleP2p(conversation.id, next);
              onNotify(next ? 'P2P direct mode enabled' : 'Routing via encrypted relay');
            }}
          />
          <ToggleSwitchRow
            id="inspector-burn"
            label="Burn After Reading"
            description="Purge immediately on read."
            checked={conversation.burnAfterReading}
            onChange={(next) => {
              onToggleBurn(conversation.id, next);
              onNotify(next ? 'Burn after reading enabled' : 'Burn after reading disabled');
            }}
          />
        </section>
      </div>

      {/* Footer Verification Action */}
      <footer className="px-4 py-3 border-t border-outline-variant bg-surface-container-low shrink-0">
        <button
          type="button"
          onClick={() => {
            const next = !conversation.verified;
            onToggleVerified(conversation.id, next);
            onNotify(
              next
                ? `Session with ${conversation.name} marked verified`
                : `Verification cleared for ${conversation.name}`
            );
          }}
          className={`w-full inline-flex items-center justify-center gap-2 font-label text-[14px] font-semibold px-6 py-2.5 rounded-full transition-all duration-100 active:scale-[0.98] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary ${
            conversation.verified
              ? 'bg-primary-container border border-primary text-on-primary-container hover:opacity-90'
              : 'bg-primary text-on-primary hover:opacity-90'
          }`}
        >
          <CheckCircle2 className="w-[18px] h-[18px]" />
          <span>{conversation.verified ? 'Session verified' : 'Mark as verified'}</span>
        </button>
      </footer>
    </aside>
  );
}

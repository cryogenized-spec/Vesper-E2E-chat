import React, { useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Info,
  ScanLine,
  ShieldAlert,
  Timer,
  X,
} from 'lucide-react';
import type { Conversation, DisappearingTimer } from '../types/vesper';
import { defaultCryptoProvider } from '../lib/crypto/webcrypto-adapter';
import {
  VODOZEMAC_PROTOCOL_ID,
  VODOZEMAC_SECURITY_SUMMARY,
} from '../lib/crypto/vodozemac-adapter';
import {
  Avatar,
  QrMatrix,
  SegmentedControl,
  ToggleSwitchRow,
  VerifiedShieldIcon,
} from './ui/Primitives';
import { QrScannerModal } from './QrScannerModal';

type SecurityInspectorProps = {
  conversation: Conversation;
  onClose: () => void;
  onTimerChange: (conversationId: string, timer: DisappearingTimer) => void;
  onToggleBurn: (conversationId: string, next: boolean) => void;
  onToggleVerified: (conversationId: string, next: boolean) => void;
  onNotify: (message: string, tone?: 'info' | 'error') => void;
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
  onToggleBurn,
  onToggleVerified,
  onNotify,
  isMobileLayout = false,
}: SecurityInspectorProps) {
  const [scannerOpen, setScannerOpen] = useState(false);
  const [scanMismatchError, setScanMismatchError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const shortFingerprint = conversation.keyFingerprint
    .split(' · ')
    .slice(0, 2)
    .join(' · ');

  const isRatchetActive =
    conversation.securityTier === 'ratchet-audited-wasm' ||
    conversation.protocolId === VODOZEMAC_PROTOCOL_ID;
  const activeProtocolId = isRatchetActive
    ? VODOZEMAC_PROTOCOL_ID
    : (conversation.protocolId ?? defaultCryptoProvider.protocolId);
  const activeSecuritySummary = isRatchetActive
    ? VODOZEMAC_SECURITY_SUMMARY
    : defaultCryptoProvider.securitySummary;

  const expectedSafetyDigits = conversation.safetyNumber.join('');
  const cleanFingerprintHex = (
    conversation.ratchetPeerIdentity?.fingerprint ?? conversation.keyFingerprint
  )
    .replace(/[^A-Fa-f0-9]/g, '')
    .toUpperCase();
  const qrPayload = `vesper:verify:v1:${activeProtocolId}:${cleanFingerprintHex}:${expectedSafetyDigits}`;

  const handleCopySafetyNumber = async () => {
    const joined = conversation.safetyNumber.join(' ');
    try {
      await navigator.clipboard.writeText(joined);
      setCopied(true);
      onNotify('60-digit safety number copied');
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      onNotify('Copy unavailable in this browser context', 'error');
    }
  };

  const handleQrDecoded = (decoded: string) => {
    setScannerOpen(false);
    setScanMismatchError(null);
    const trimmed = decoded.trim();

    // Expected format: vesper:verify:v1:<protocolId>:<fingerprintHex>:<60digitSafetyNumber>
    if (trimmed.startsWith('vesper:verify:v1:')) {
      const parts = trimmed.split(':');
      const scannedSafety = parts[parts.length - 1] ?? '';
      if (scannedSafety === expectedSafetyDigits) {
        onToggleVerified(conversation.id, true);
        onNotify(`Cryptographic safety number matched for ${conversation.name}`);
        return;
      }
      const errMsg = `QR safety number mismatch for ${conversation.name}. Do not trust this key until verified in person.`;
      setScanMismatchError(errMsg);
      onNotify(errMsg, 'error');
      return;
    }

    // Fallback: raw 60-digit safety number match
    const digitsOnly = trimmed.replace(/\s+/g, '');
    if (digitsOnly === expectedSafetyDigits) {
      onToggleVerified(conversation.id, true);
      onNotify(`60-digit safety number matched for ${conversation.name}`);
      return;
    }

    const errMsg = 'Scanned QR code does not match this contact’s safety number.';
    setScanMismatchError(errMsg);
    onNotify(errMsg, 'error');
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
              isMobileLayout
                ? 'text-[20px] leading-[26px]'
                : 'font-title text-[16px] leading-[22px]'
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
        {/* High-Contrast Key Changed / Unverified Peer Warning Banner */}
        {conversation.keyChangedWarning ? (
          <section
            role="alert"
            className="flex flex-col gap-2 p-3.5 rounded-lg bg-error/15 border border-error/60"
          >
            <div className="flex items-center gap-2 text-error">
              <ShieldAlert className="w-4 h-4 shrink-0" />
              <span className="font-label text-[13px] font-semibold">
                Peer Identity Key Changed
              </span>
            </div>
            <p className="font-body text-[12px] leading-[17px] text-on-surface text-pretty">
              {conversation.keyChangedWarning.reason} Sending is blocked until you compare the new 60-digit safety number or scan their QR code.
            </p>
            <div className="flex flex-col gap-1 p-2 rounded-md bg-surface/70 border border-error/30 font-mono text-[11px]">
              <span className="text-on-surface-variant">
                Old: {conversation.keyChangedWarning.previousFingerprint}
              </span>
              <span className="text-error font-semibold">
                New: {conversation.keyChangedWarning.newFingerprint}
              </span>
            </div>
          </section>
        ) : !conversation.verified ? (
          <section className="flex items-start gap-2.5 p-3 rounded-lg bg-warning/10 border border-warning/40">
            <ShieldAlert className="w-4 h-4 text-warning shrink-0 mt-0.5" />
            <div className="flex flex-col gap-0.5">
              <span className="font-label text-[12px] font-semibold text-warning">
                Unverified Peer Key
              </span>
              <span className="font-body text-[12px] leading-[16px] text-on-surface-variant">
                Scan {conversation.name}’s QR code or verify the 60-digit safety number out-of-band.
              </span>
            </div>
          </section>
        ) : null}

        {scanMismatchError && (
          <section
            role="alert"
            className="flex items-start gap-2 p-3 rounded-lg bg-error/15 border border-error/60 text-error"
          >
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span className="font-body text-[12px] leading-[17px]">{scanMismatchError}</span>
          </section>
        )}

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

        {/* Honest Active Protocol & Security Tier Disclosure */}
        <section className="flex flex-col gap-1.5 p-3.5 rounded-lg bg-surface-container border border-outline-variant">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 min-w-0">
              <Info className="w-4 h-4 text-primary shrink-0" />
              <span className="font-label text-[13px] font-semibold text-on-surface truncate">
                Active Cipher Engine
              </span>
            </div>
            <span
              className={`font-label text-[11px] font-semibold shrink-0 ${
                isRatchetActive
                  ? 'text-success'
                  : conversation.isDemo
                    ? 'text-warning'
                    : 'text-primary'
              }`}
            >
              {isRatchetActive
                ? 'vodozemac WASM'
                : conversation.isDemo
                  ? 'Local Demo'
                  : 'Static Key'}
            </span>
          </div>
          <span className="font-mono text-[11px] text-primary break-all">
            {activeProtocolId}
          </span>
          <p className="font-body text-[12px] leading-[17px] text-on-surface-variant text-pretty">
            {activeSecuritySummary}
          </p>
          {conversation.ratchetPeerIdentity && (
            <div className="mt-1 pt-1.5 border-t border-outline-variant/60 flex flex-col gap-0.5 font-mono text-[11px] text-on-surface-variant">
              <span className="truncate">
                Curve25519: {conversation.ratchetPeerIdentity.curve25519Key.slice(0, 20)}…
              </span>
              {conversation.ratchetPeerIdentity.ed25519Key && (
                <span className="truncate">
                  Ed25519: {conversation.ratchetPeerIdentity.ed25519Key.slice(0, 20)}…
                </span>
              )}
            </div>
          )}
        </section>

        {/* Verification QR Code & Optional Real QR Scanner */}
        <section className="flex flex-col items-center gap-3.5 p-4 rounded-lg bg-surface-container border border-outline-variant">
          <div className="w-full flex items-center justify-between gap-2">
            <div className="flex flex-col min-w-0">
              <span className="font-label text-[14px] font-semibold text-on-surface">
                {isMobileLayout ? 'Session QR Code' : 'Verification QR'}
              </span>
              <span className="font-mono text-[11px] text-primary tabular-nums truncate">
                {shortFingerprint}
              </span>
            </div>
            <button
              type="button"
              onClick={() => {
                setScanMismatchError(null);
                setScannerOpen(true);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-surface-container-high border border-outline-variant text-on-surface hover:border-primary hover:bg-surface-container-highest transition-colors font-label text-[12px] font-medium whitespace-nowrap shrink-0"
            >
              <ScanLine className="w-3.5 h-3.5 text-primary" />
              <span>Scan QR</span>
            </button>
          </div>

          <QrMatrix
            seed={qrPayload}
            size={isMobileLayout ? 156 : 136}
            label={`Scannable safety number QR code for ${conversation.name}`}
          />

          <p className="font-body text-[12px] leading-[17px] text-on-surface-variant text-center text-pretty">
            Scan {conversation.name}’s code in person or compare the SHA-256 60-digit safety number below out-of-band.
          </p>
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
                  isMobileLayout
                    ? 'text-[15px] leading-[22px] tracking-[0.8px] font-medium'
                    : 'text-[12px] leading-[18px] tracking-[0.4px]'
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
            id="inspector-burn"
            label="Burn After Reading"
            description="Allow immediate manual purge of messages and encrypted media chunks."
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
            setScanMismatchError(null);
            onToggleVerified(conversation.id, next);
            onNotify(
              next
                ? `Session with ${conversation.name} marked verified`
                : `Verification cleared for ${conversation.name}`
            );
          }}
          className={`w-full inline-flex items-center justify-center gap-2 font-label text-[14px] font-semibold px-6 py-2.5 rounded-full transition-all duration-100 active:scale-[0.98] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary ${
            conversation.keyChangedWarning
              ? 'bg-error text-on-primary hover:opacity-90'
              : conversation.verified
                ? 'bg-primary-container border border-primary text-on-primary-container hover:opacity-90'
                : 'bg-primary text-on-primary hover:opacity-90'
          }`}
        >
          <CheckCircle2 className="w-[18px] h-[18px]" />
          <span>
            {conversation.keyChangedWarning
              ? 'Confirm New Key & Mark Verified'
              : conversation.verified
                ? 'Session verified'
                : 'Mark as verified'}
          </span>
        </button>
      </footer>

      {scannerOpen && (
        <QrScannerModal
          title={`Verify ${conversation.name}`}
          description={`Scan ${conversation.name}’s Vesper safety number QR code to verify exact key match.`}
          onScan={handleQrDecoded}
          onClose={() => setScannerOpen(false)}
        />
      )}
    </aside>
  );
}

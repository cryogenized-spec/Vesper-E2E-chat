import React, { useState } from 'react';
import {
  Check,
  Download,
  KeyRound,
  Laptop,
  Lock,
  MessageSquare,
  QrCode,
  Settings,
  ShieldCheck,
  Smartphone,
  Tablet,
  X,
} from 'lucide-react';
import type {
  AutoLockTimeout,
  LinkedDevice,
  SecuritySettings,
  UserIdentity,
  VesperState,
} from '../types/vesper';
import { exportLocalKeyBackup } from '../utils/crypto';
import {
  Avatar,
  QrMatrix,
  SegmentedControl,
  ToggleSwitchRow,
} from './ui/Primitives';

type PrivacySettingsModalProps = {
  state: VesperState;
  identity: UserIdentity;
  devices: LinkedDevice[];
  settings: SecuritySettings;
  onClose: () => void;
  onRevokeDevice: (deviceId: string) => void;
  onLinkDevice: (name: string, kind: LinkedDevice['kind']) => void;
  onUpdateSettings: (patch: Partial<SecuritySettings>) => void;
  onLockNow: () => void;
  onNotify: (message: string) => void;
  isMobileLayout?: boolean;
};

const LOCK_OPTIONS: Array<{ value: AutoLockTimeout; label: string }> = [
  { value: 'now', label: 'Now' },
  { value: '1m', label: '1m' },
  { value: '5m', label: '5m' },
  { value: '15m', label: '15m' },
];

export function PrivacySettingsModal({
  state,
  identity,
  devices,
  settings,
  onClose,
  onRevokeDevice,
  onLinkDevice,
  onUpdateSettings,
  onLockNow,
  onNotify,
  isMobileLayout = false,
}: PrivacySettingsModalProps) {
  const [exportState, setExportState] = useState<'idle' | 'busy' | 'done'>('idle');
  const [passphrase, setPassphrase] = useState('');
  const [showLinkPanel, setShowLinkPanel] = useState(false);
  const [newDeviceName, setNewDeviceName] = useState('Workstation Linux');
  const [newDeviceKind, setNewDeviceKind] = useState<LinkedDevice['kind']>('phone');

  const activeCount = devices.filter((d) => !d.revoked).length;

  const handleExport = async () => {
    setExportState('busy');
    try {
      const result = await exportLocalKeyBackup(state, passphrase.trim() || undefined);
      setExportState('done');
      onUpdateSettings({ lastExportedAt: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) });
      onNotify(`Exported ${result.filename}`);
      window.setTimeout(() => setExportState('idle'), 3000);
    } catch {
      setExportState('idle');
      onNotify('Unable to export local key backup');
    }
  };

  const handleConfirmLink = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newDeviceName.trim();
    if (!cleaned) return;
    onLinkDevice(cleaned, newDeviceKind);
    setShowLinkPanel(false);
    setNewDeviceName('Pixel 9 Pro');
    onNotify(`Linked new device: ${cleaned}`);
  };

  const deviceIcon = (kind: LinkedDevice['kind'], active: boolean) => {
    const cls = `w-[22px] h-[22px] shrink-0 ${active ? 'text-primary' : 'text-on-surface-variant'}`;
    if (kind === 'tablet') return <Tablet className={cls} />;
    if (kind === 'phone') return <Smartphone className={cls} />;
    return <Laptop className={cls} />;
  };

  const card = (
    <div
      className={
        isMobileLayout
          ? 'min-h-screen w-full flex flex-col bg-surface'
          : 'w-full max-w-4xl max-h-[90vh] bg-surface-container-low border border-outline-variant rounded-xl overflow-hidden flex flex-col shadow-2xl animate-vesper-enter'
      }
    >
      {/* Header */}
      <header
        className={`sticky top-0 z-20 px-4 lg:px-6 py-4 border-b border-outline-variant flex items-center justify-between gap-4 shrink-0 ${
          isMobileLayout ? 'bg-surface' : 'bg-surface-container'
        }`}
      >
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-9 h-9 rounded-lg bg-primary-container/70 border border-primary/40 flex items-center justify-center text-primary shrink-0">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div className="flex flex-col min-w-0">
            <h1
              className={`font-headline font-semibold text-on-surface truncate ${
                isMobileLayout ? 'text-[24px] leading-[30px]' : 'text-[20px] leading-[26px]'
              }`}
            >
              {isMobileLayout ? 'Privacy & Devices' : 'Privacy & Device Settings'}
            </h1>
            {!isMobileLayout && (
              <span className="font-body text-[13px] text-on-surface-variant truncate">
                Manage hardware keys, linked sessions, and local lock controls
              </span>
            )}
          </div>
        </div>

        {!isMobileLayout && (
          <button
            type="button"
            onClick={onClose}
            aria-label="Return to workspace"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-surface-container-high border border-outline-variant text-on-surface hover:bg-surface-container-highest transition-colors shrink-0 font-label text-[12px] font-medium"
          >
            <X className="w-4 h-4" />
            <span>Close</span>
          </button>
        )}
      </header>

      {/* Body Grid */}
      <main
        className={`flex-1 overflow-y-auto p-4 lg:p-6 grid grid-cols-1 ${
          isMobileLayout ? 'gap-6 pb-24' : 'md:grid-cols-2 gap-6'
        }`}
      >
        {/* Left Column: Identity & Linked Devices */}
        <div className="flex flex-col gap-5">
          {/* Identity Card */}
          <section className="flex items-center gap-3 p-4 rounded-lg bg-surface-container border border-outline-variant">
            <Avatar initials={identity.initials} size="lg" accent />
            <div className="flex flex-col min-w-0">
              <span className="font-title text-[16px] font-semibold text-on-surface truncate">
                {identity.name} · {identity.handle}
              </span>
              <span className="font-mono text-[12px] text-primary tabular-nums truncate">
                {identity.keyFingerprint}
              </span>
            </div>
          </section>

          {/* Linked Devices */}
          <section className="flex flex-col gap-2">
            <div className="flex items-center justify-between px-1">
              <span className="font-label text-[12px] font-medium text-on-surface-variant">
                Linked Devices
              </span>
              <span className="font-label text-[12px] font-medium text-primary tabular-nums">
                {activeCount} active
              </span>
            </div>

            <div className="flex flex-col rounded-lg bg-surface-container border border-outline-variant divide-y divide-outline-variant overflow-hidden">
              {devices.map((device) => (
                <div
                  key={device.id}
                  className="flex items-center justify-between gap-3 p-4"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    {deviceIcon(device.kind, device.isCurrent && !device.revoked)}
                    <div className="flex flex-col min-w-0">
                      <span
                        className={`font-body text-[15px] font-medium truncate ${
                          device.revoked ? 'text-on-surface-variant line-through' : 'text-on-surface'
                        }`}
                      >
                        {device.name}
                      </span>
                      <span
                        className={`font-body text-[13px] truncate ${
                          device.revoked
                            ? 'text-error'
                            : device.isCurrent
                              ? 'text-success'
                              : 'text-on-surface-variant'
                        }`}
                      >
                        {device.revoked ? 'Session revoked' : device.statusText}
                      </span>
                    </div>
                  </div>

                  <button
                    type="button"
                    disabled={device.revoked}
                    onClick={() => {
                      onRevokeDevice(device.id);
                      onNotify(`Revoked access for ${device.name}`);
                    }}
                    className={`px-3 py-1 rounded-full border font-label text-[12px] font-medium transition-colors shrink-0 ${
                      device.revoked
                        ? 'bg-surface-container-low border-outline-variant text-on-surface-variant opacity-60 cursor-not-allowed'
                        : 'bg-surface-container-high border-outline-variant text-on-surface hover:border-error hover:text-error'
                    }`}
                  >
                    {device.revoked ? 'Revoked' : 'Revoke'}
                  </button>
                </div>
              ))}

              {showLinkPanel ? (
                <form onSubmit={handleConfirmLink} className="p-4 flex flex-col gap-3 bg-surface-container-low">
                  <div className="flex items-center gap-3">
                    <QrMatrix seed={`link-device:${Date.now().toString().slice(0, 7)}`} size={76} label="Device link QR" />
                    <div className="flex flex-col gap-1.5 flex-1 min-w-0">
                      <span className="font-label text-[13px] font-semibold text-on-surface">
                        Link companion device
                      </span>
                      <input
                        type="text"
                        required
                        value={newDeviceName}
                        onChange={(e) => setNewDeviceName(e.target.value)}
                        placeholder="Device name"
                        className="w-full bg-surface-container border border-outline-variant rounded-md px-2.5 py-1.5 font-body text-[13px] text-on-surface focus:border-primary focus:outline-none"
                      />
                      <div className="flex items-center gap-1.5">
                        {(['phone', 'tablet', 'laptop'] as const).map((k) => (
                          <button
                            key={k}
                            type="button"
                            onClick={() => setNewDeviceKind(k)}
                            className={`px-2 py-0.5 rounded-full font-label text-[11px] capitalize border ${
                              newDeviceKind === k
                                ? 'bg-primary text-on-primary border-primary'
                                : 'bg-surface-container text-on-surface-variant border-outline-variant'
                            }`}
                          >
                            {k}
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 justify-end">
                    <button
                      type="button"
                      onClick={() => setShowLinkPanel(false)}
                      className="px-3 py-1.5 rounded-full border border-outline-variant text-on-surface-variant hover:text-on-surface font-label text-[12px] font-medium"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      className="px-4 py-1.5 rounded-full bg-primary text-on-primary font-label text-[12px] font-semibold hover:opacity-90"
                    >
                      Confirm link
                    </button>
                  </div>
                </form>
              ) : (
                <button
                  type="button"
                  onClick={() => setShowLinkPanel(true)}
                  className="flex items-center justify-center gap-2 p-3 text-on-surface hover:bg-surface-container-high transition-colors"
                >
                  <QrCode className="w-[18px] h-[18px] text-primary" />
                  <span className="font-label text-[14px] font-semibold">
                    Link a new device
                  </span>
                </button>
              )}
            </div>
          </section>
        </div>

        {/* Right Column: Key Backup & Auto-Lock Controls */}
        <div className="flex flex-col gap-5">
          {/* Encrypted Local Key Backup */}
          <section className="flex flex-col gap-2">
            <span className="font-label text-[12px] font-medium text-on-surface-variant px-1">
              Local Key Backup
            </span>

            <div className="flex flex-col gap-3.5 p-4 rounded-lg bg-surface-container border border-outline-variant">
              <div className="flex items-start gap-3">
                <KeyRound className="w-5 h-5 text-primary shrink-0 mt-0.5" />
                <div className="flex flex-col gap-1">
                  <span className="font-body text-[15px] font-medium text-on-surface">
                    Encrypted Local Keyfile
                  </span>
                  <span className="font-body text-[13px] leading-[18px] text-on-surface-variant text-pretty">
                    Private keys never leave your hardware. Export a passphrase-locked archive to local disk.
                  </span>
                </div>
              </div>

              <input
                type="password"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                placeholder="Optional backup passphrase"
                aria-label="Optional backup passphrase"
                className="w-full bg-surface-container-low border border-outline-variant rounded-md px-3 py-2 font-body text-[13px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none"
              />

              <button
                type="button"
                disabled={exportState === 'busy'}
                onClick={handleExport}
                className={`w-full inline-flex items-center justify-center gap-2 font-label text-[14px] font-semibold px-6 py-2.5 rounded-full transition-all duration-100 active:scale-[0.98] ${
                  isMobileLayout
                    ? 'bg-surface-container-high text-on-surface border border-outline-variant hover:bg-surface-container-highest'
                    : 'bg-primary text-on-primary hover:opacity-90'
                }`}
              >
                {exportState === 'done' ? (
                  <>
                    <Check className="w-[18px] h-[18px]" />
                    <span>Keyfile exported locally</span>
                  </>
                ) : (
                  <>
                    <Download className="w-[18px] h-[18px]" />
                    <span>
                      {exportState === 'busy' ? 'Generating archive…' : 'Export local key backup'}
                    </span>
                  </>
                )}
              </button>

              {settings.lastExportedAt && (
                <span className="font-label text-[12px] text-on-surface-variant text-center tabular-nums">
                  Last exported locally at {settings.lastExportedAt}
                </span>
              )}
            </div>
          </section>

          {/* App Lock & Screen Security */}
          <section className="flex flex-col gap-2">
            <span className="font-label text-[12px] font-medium text-on-surface-variant px-1">
              App Lock & Screen Security
            </span>

            <ToggleSwitchRow
              id="settings-screen-block"
              label="Screenshot Blocking"
              description="Hide window content from screen capture and OS previews."
              checked={settings.screenshotBlocking}
              onChange={(next) => {
                onUpdateSettings({ screenshotBlocking: next });
                onNotify(
                  next
                    ? 'Window blur protection enabled on focus loss'
                    : 'Screenshot blocking disabled'
                );
              }}
            />

            <div className="flex flex-col gap-3 p-4 rounded-md bg-surface-container border border-outline-variant">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Lock className="w-[18px] h-[18px] text-primary shrink-0" />
                  <span className="font-body text-[15px] font-medium text-on-surface">
                    Auto-Lock PIN Timeout
                  </span>
                </div>
                <span className="font-label text-[12px] font-medium text-primary">
                  PIN Active
                </span>
              </div>

              <SegmentedControl
                options={LOCK_OPTIONS}
                value={settings.autoLockTimeout}
                onChange={(next) => {
                  onUpdateSettings({ autoLockTimeout: next });
                  onNotify(`Auto-lock timeout set to ${next}`);
                }}
                ariaLabel="Auto-lock timeout"
                surfaceClass="bg-surface-container-low"
              />

              <div className="flex items-center justify-between pt-1">
                <span className="font-mono text-[12px] text-on-surface-variant tabular-nums">
                  Demo PIN: {settings.pinCode}
                </span>
                <button
                  type="button"
                  onClick={onLockNow}
                  className="font-label text-[12px] font-semibold text-primary hover:opacity-85 transition-opacity"
                >
                  Lock workspace now
                </button>
              </div>
            </div>
          </section>
        </div>
      </main>

      {/* Mobile Bottom Nav */}
      {isMobileLayout && (
        <nav
          aria-label="Primary navigation"
          className="fixed bottom-0 left-0 right-0 z-20 bg-surface-container-low/95 backdrop-blur-md border-t border-outline-variant px-6 py-2 grid grid-cols-2"
        >
          <button
            type="button"
            onClick={onClose}
            className="flex flex-col items-center gap-1 py-1 text-on-surface-variant hover:text-on-surface transition-colors"
          >
            <MessageSquare className="w-5 h-5" />
            <span className="font-label text-[12px] font-medium">Chats</span>
          </button>
          <button
            type="button"
            aria-current="page"
            className="flex flex-col items-center gap-1 py-1 text-primary"
          >
            <Settings className="w-5 h-5 fill-primary/20" />
            <span className="font-label text-[12px] font-medium">Settings</span>
          </button>
        </nav>
      )}
    </div>
  );

  if (isMobileLayout) return card;

  return (
    <div
      className="fixed inset-0 z-50 bg-surface/80 backdrop-blur-sm flex items-center justify-center p-6"
      role="dialog"
      aria-modal="true"
      aria-label="Privacy and device settings"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      {card}
    </div>
  );
}

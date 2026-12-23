import React, { useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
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
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import type {
  AutoLockTimeout,
  KdfStrength,
  LinkedDevice,
  SecuritySettings,
  UserIdentity,
  VesperState,
} from '../types/vesper';
import {
  hashUiPrivacyPin,
  HIGH_KDF_ITERATIONS,
  MIN_VAULT_PASSPHRASE_LENGTH,
  STANDARD_KDF_ITERATIONS,
} from '../lib/security/secret-codec';
import {
  buildPairingLink,
  parsePairingLink,
} from '../lib/identity/pairing-link';
import {
  buildBackupPayload,
  extractSessionKeysFromBackup,
  rekeyAllVaultRecords,
} from '../lib/db/workspace-store';
import {
  exportLocalKeyBackup,
  formatFingerprint,
  importLocalKeyBackup,
  type BackupArchivePayload,
} from '../utils/crypto';
import {
  Avatar,
  QrMatrix,
  SegmentedControl,
  ToggleSwitchRow,
} from './ui/Primitives';
import { PWAInstallButton } from './PWAInstallButton';

type PrivacySettingsModalProps = {
  state: VesperState;
  identity: UserIdentity;
  devices: LinkedDevice[];
  settings: SecuritySettings;
  onClose: () => void;
  onRevokeDevice: (deviceId: string) => void;
  onLinkDevice: (name: string, kind: LinkedDevice['kind'], fingerprint?: string) => void;
  onUpdateSettings: (patch: Partial<SecuritySettings>) => void;
  onImportWorkspaceBackup: (
    payload: BackupArchivePayload,
    sessionKeys: Record<string, Uint8Array>
  ) => Promise<void>;
  onLockVaultNow: () => void;
  onQuickUiLockNow: () => void;
  onWipeAllLocalData: () => Promise<void>;
  onNotify: (message: string) => void;
  relayConfigured?: boolean;
  onTogglePushWake?: (next: boolean) => Promise<void> | void;
  isMobileLayout?: boolean;
};

const LOCK_OPTIONS: Array<{ value: AutoLockTimeout; label: string }> = [
  { value: 'now', label: 'Now' },
  { value: '1m', label: '1m' },
  { value: '5m', label: '5m' },
  { value: '15m', label: '15m' },
];

const KDF_OPTIONS: Array<{ value: KdfStrength; label: string }> = [
  { value: 'standard', label: 'Standard · 310k' },
  { value: 'high', label: 'High · 600k' },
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
  onImportWorkspaceBackup,
  onLockVaultNow,
  onQuickUiLockNow,
  onWipeAllLocalData,
  onNotify,
  relayConfigured = false,
  onTogglePushWake,
  isMobileLayout = false,
}: PrivacySettingsModalProps) {
  const importFileRef = useRef<HTMLInputElement | null>(null);

  // Backup export & import state
  const [exportState, setExportState] = useState<'idle' | 'busy' | 'done'>('idle');
  const [backupPassphrase, setBackupPassphrase] = useState('');
  const [backupError, setBackupError] = useState<string | null>(null);
  const [importBusy, setImportBusy] = useState(false);

  // Pairing link (#pair=) state
  const [showLinkPanel, setShowLinkPanel] = useState(false);
  const [pairingMode, setPairingMode] = useState<'generate' | 'paste'>('generate');
  const [newDeviceName, setNewDeviceName] = useState('Companion Browser');
  const [newDeviceKind, setNewDeviceKind] = useState<LinkedDevice['kind']>('phone');
  const [pairingUrl, setPairingUrl] = useState<string | null>(null);
  const [copiedPair, setCopiedPair] = useState(false);
  const [incomingPairUrl, setIncomingPairUrl] = useState('');
  const [pairError, setPairError] = useState<string | null>(null);

  // KDF strength rekey state
  const currentKdfStrength: KdfStrength =
    settings.kdfIterations >= HIGH_KDF_ITERATIONS ? 'high' : 'standard';
  const [pendingKdfStrength, setPendingKdfStrength] = useState<KdfStrength | null>(null);
  const [rekeyPassphrase, setRekeyPassphrase] = useState('');
  const [rekeyBusy, setRekeyBusy] = useState(false);
  const [rekeyError, setRekeyError] = useState<string | null>(null);

  // Non-cryptographic UI cover PIN setup
  const [pinDraft, setPinDraft] = useState('');
  const [pinError, setPinError] = useState<string | null>(null);

  // Destructive wipe confirmation
  const [confirmWipe, setConfirmWipe] = useState(false);
  const [wipeBusy, setWipeBusy] = useState(false);

  const activeCount = devices.filter((d) => !d.revoked).length;

  const handleExport = async () => {
    setBackupError(null);
    if (backupPassphrase.length < MIN_VAULT_PASSPHRASE_LENGTH) {
      setBackupError(
        `Enter a backup passphrase of at least ${MIN_VAULT_PASSPHRASE_LENGTH} characters.`
      );
      return;
    }
    setExportState('busy');
    try {
      const payload = await buildBackupPayload(state);
      const result = await exportLocalKeyBackup(
        payload,
        backupPassphrase,
        settings.kdfIterations
      );
      setExportState('done');
      onUpdateSettings({
        lastExportedAt: new Date().toLocaleTimeString([], {
          hour: '2-digit',
          minute: '2-digit',
        }),
      });
      onNotify(`Encrypted backup exported: ${result.filename}`);
      window.setTimeout(() => setExportState('idle'), 2600);
    } catch (err) {
      setExportState('idle');
      setBackupError(
        err instanceof Error ? err.message : 'Unable to export encrypted backup.'
      );
    }
  };

  const handleImportFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setBackupError(null);

    if (backupPassphrase.length < MIN_VAULT_PASSPHRASE_LENGTH) {
      setBackupError(
        `Enter the backup passphrase (${MIN_VAULT_PASSPHRASE_LENGTH}+ chars) above before selecting a .vesperkey file.`
      );
      return;
    }

    setImportBusy(true);
    try {
      const rawText = await file.text();
      const decrypted = await importLocalKeyBackup(rawText, backupPassphrase);
      const sessionKeys = extractSessionKeysFromBackup(decrypted);
      await onImportWorkspaceBackup(decrypted, sessionKeys);
      onNotify('Encrypted .vesperkey backup verified and imported');
    } catch (err) {
      setBackupError(
        err instanceof Error ? err.message : 'Failed to verify or decrypt backup archive.'
      );
    } finally {
      setImportBusy(false);
    }
  };

  const handleGeneratePairingLink = () => {
    setPairError(null);
    try {
      const originUrl =
        typeof window !== 'undefined' && window.location.origin.startsWith('http')
          ? `${window.location.origin}${window.location.pathname}`
          : 'https://vesper.local/';
      const { url } = buildPairingLink({
        originUrl,
        deviceFingerprint: identity.keyFingerprint,
        deviceLabel: newDeviceName.trim() || 'Companion Device',
      });
      setPairingUrl(url);
      setPairingMode('generate');
      setShowLinkPanel(true);
    } catch (err) {
      setPairError(err instanceof Error ? err.message : 'Unable to generate pairing link.');
    }
  };

  const handleConfirmGenerateLink = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newDeviceName.trim();
    if (!cleaned) return;
    onLinkDevice(cleaned, newDeviceKind);
    setShowLinkPanel(false);
    setPairingUrl(null);
    onNotify(`Linked companion device: ${cleaned}`);
  };

  const handleAcceptPairingLink = (e: React.FormEvent) => {
    e.preventDefault();
    setPairError(null);
    try {
      const parsed = parsePairingLink(incomingPairUrl);
      const formattedFp = formatFingerprint(parsed.deviceFingerprint);
      onLinkDevice(parsed.deviceLabel, newDeviceKind, formattedFp);
      setIncomingPairUrl('');
      setShowLinkPanel(false);
      onNotify(`Paired device via #pair= link: ${parsed.deviceLabel}`);
    } catch (err) {
      setPairError(err instanceof Error ? err.message : 'Invalid pairing link.');
    }
  };

  const handleConfirmRekey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pendingKdfStrength) return;
    setRekeyError(null);
    setRekeyBusy(true);
    const targetIterations =
      pendingKdfStrength === 'high' ? HIGH_KDF_ITERATIONS : STANDARD_KDF_ITERATIONS;
    try {
      await rekeyAllVaultRecords(rekeyPassphrase, targetIterations, state);
      onUpdateSettings({ kdfIterations: targetIterations });
      setPendingKdfStrength(null);
      setRekeyPassphrase('');
      onNotify(`Vault KDF strength updated to ${targetIterations.toLocaleString()} iterations`);
    } catch (err) {
      setRekeyError(
        err instanceof Error ? err.message : 'Unable to re-key vault with new KDF strength.'
      );
    } finally {
      setRekeyBusy(false);
    }
  };

  const handleSaveUiPin = async (e: React.FormEvent) => {
    e.preventDefault();
    setPinError(null);
    if (!/^\d{4}$/.test(pinDraft)) {
      setPinError('Enter exactly 4 numeric digits.');
      return;
    }
    try {
      const hash = await hashUiPrivacyPin(pinDraft);
      onUpdateSettings({ uiPinEnabled: true, uiPinHash: hash });
      setPinDraft('');
      onNotify('Quick UI privacy cover PIN enabled');
    } catch (err) {
      setPinError(err instanceof Error ? err.message : 'Unable to save UI lock PIN.');
    }
  };

  const handleWipeConfirmed = async () => {
    setWipeBusy(true);
    try {
      await onWipeAllLocalData();
    } finally {
      setWipeBusy(false);
      setConfirmWipe(false);
    }
  };

  const deviceIcon = (kind: LinkedDevice['kind'], active: boolean) => {
    const cls = `w-[22px] h-[22px] shrink-0 ${
      active ? 'text-primary' : 'text-on-surface-variant'
    }`;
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
                Non-extractable device identity, encrypted backups, and local vault controls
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
        {/* Left Column: Identity, Linked Devices & Wipe */}
        <div className="flex flex-col gap-5">
          {/* Device Identity Card */}
          <section className="flex items-center gap-3 p-4 rounded-lg bg-surface-container border border-outline-variant">
            <Avatar initials={identity.initials} size="lg" accent />
            <div className="flex flex-col min-w-0">
              <span className="font-title text-[16px] font-semibold text-on-surface truncate">
                {identity.name} · {identity.handle}
              </span>
              <span className="font-mono text-[12px] text-primary tabular-nums truncate">
                {identity.keyFingerprint}
              </span>
              <span className="font-label text-[11px] text-on-surface-variant">
                ECDSA P-256 · Non-extractable device key
              </span>
            </div>
          </section>

          {/* Linked Devices & #pair= Links */}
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
                <div key={device.id} className="flex items-center justify-between gap-3 p-4">
                  <div className="flex items-center gap-3 min-w-0">
                    {deviceIcon(device.kind, device.isCurrent && !device.revoked)}
                    <div className="flex flex-col min-w-0">
                      <span
                        className={`font-body text-[15px] font-medium truncate ${
                          device.revoked
                            ? 'text-on-surface-variant line-through'
                            : 'text-on-surface'
                        }`}
                      >
                        {device.name}
                      </span>
                      <span
                        className={`font-body text-[12px] truncate ${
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
                    disabled={device.revoked || device.isCurrent}
                    onClick={() => {
                      onRevokeDevice(device.id);
                      onNotify(`Revoked access for ${device.name}`);
                    }}
                    className={`px-3 py-1 rounded-full border font-label text-[12px] font-medium transition-colors shrink-0 ${
                      device.revoked || device.isCurrent
                        ? 'bg-surface-container-low border-outline-variant text-on-surface-variant opacity-60 cursor-not-allowed'
                        : 'bg-surface-container-high border-outline-variant text-on-surface hover:border-error hover:text-error'
                    }`}
                  >
                    {device.isCurrent ? 'Current' : device.revoked ? 'Revoked' : 'Revoke'}
                  </button>
                </div>
              ))}

              {showLinkPanel ? (
                <div className="p-4 flex flex-col gap-3 bg-surface-container-low">
                  <div className="grid grid-cols-2 gap-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        setPairError(null);
                        handleGeneratePairingLink();
                      }}
                      className={`py-1.5 rounded-full font-label text-[12px] font-semibold border transition-colors ${
                        pairingMode === 'generate'
                          ? 'bg-primary text-on-primary border-primary'
                          : 'bg-surface-container text-on-surface-variant border-outline-variant'
                      }`}
                    >
                      Generate #pair= QR
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setPairError(null);
                        setPairingMode('paste');
                      }}
                      className={`py-1.5 rounded-full font-label text-[12px] font-semibold border transition-colors ${
                        pairingMode === 'paste'
                          ? 'bg-primary text-on-primary border-primary'
                          : 'bg-surface-container text-on-surface-variant border-outline-variant'
                      }`}
                    >
                      Paste #pair= Link
                    </button>
                  </div>

                  {pairError && (
                    <div className="flex items-start gap-1.5 text-[12px] text-error">
                      <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                      <span>{pairError}</span>
                    </div>
                  )}

                  {pairingMode === 'generate' ? (
                    <form onSubmit={handleConfirmGenerateLink} className="flex flex-col gap-3">
                      <div className="flex items-center gap-3">
                        {pairingUrl && (
                          <QrMatrix seed={pairingUrl} size={88} label="Companion device pairing QR" />
                        )}
                        <div className="flex flex-col gap-1.5 flex-1 min-w-0">
                          <input
                            type="text"
                            required
                            value={newDeviceName}
                            onChange={(e) => setNewDeviceName(e.target.value)}
                            placeholder="Companion device label"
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
                      {pairingUrl && (
                        <div className="font-mono text-[11px] text-on-surface-variant bg-surface-container border border-outline-variant rounded-md p-2 break-all max-h-14 overflow-y-auto">
                          {pairingUrl}
                        </div>
                      )}
                      <div className="flex items-center gap-2 justify-end">
                        <button
                          type="button"
                          onClick={async () => {
                            if (!pairingUrl) return;
                            try {
                              await navigator.clipboard.writeText(pairingUrl);
                              setCopiedPair(true);
                              onNotify('Fragment-only #pair= link copied');
                              window.setTimeout(() => setCopiedPair(false), 1800);
                            } catch {
                              onNotify('Copy unavailable');
                            }
                          }}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-full border border-outline-variant text-on-surface hover:bg-surface-container-high font-label text-[12px] font-medium"
                        >
                          {copiedPair ? <Check className="w-3.5 h-3.5 text-success" /> : <Copy className="w-3.5 h-3.5" />}
                          <span>{copiedPair ? 'Copied' : 'Copy link'}</span>
                        </button>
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
                          Add device
                        </button>
                      </div>
                    </form>
                  ) : (
                    <form onSubmit={handleAcceptPairingLink} className="flex flex-col gap-2.5">
                      <input
                        type="url"
                        required
                        value={incomingPairUrl}
                        onChange={(e) => {
                          setPairError(null);
                          setIncomingPairUrl(e.target.value);
                        }}
                        placeholder="Paste https://.../#pair=... URL"
                        aria-label="Companion device pairing link"
                        className="w-full bg-surface-container border border-outline-variant rounded-md px-3 py-2 font-mono text-[12px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none"
                      />
                      <div className="flex items-center justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => setShowLinkPanel(false)}
                          className="px-3 py-1.5 rounded-full border border-outline-variant text-on-surface-variant font-label text-[12px]"
                        >
                          Cancel
                        </button>
                        <button
                          type="submit"
                          className="px-4 py-1.5 rounded-full bg-primary text-on-primary font-label text-[12px] font-semibold hover:opacity-90"
                        >
                          Verify & Pair
                        </button>
                      </div>
                    </form>
                  )}
                </div>
              ) : (
                <button
                  type="button"
                  onClick={handleGeneratePairingLink}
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

          {/* Offline PWA Install */}
          <section className="flex flex-col gap-2">
            <span className="font-label text-[12px] font-medium text-on-surface-variant px-1">
              Offline App & Assets
            </span>
            <PWAInstallButton onNotify={onNotify} />
          </section>

          {/* Destructive Local Wipe */}
          <section className="flex flex-col gap-2">
            <span className="font-label text-[12px] font-medium text-error px-1">
              Danger Zone
            </span>
            <div className="flex flex-col gap-3 p-4 rounded-lg bg-surface-container border border-error/40">
              <div className="flex flex-col gap-1">
                <span className="font-body text-[14px] font-semibold text-on-surface">
                  Wipe All Local Data
                </span>
                <span className="font-body text-[12px] text-on-surface-variant text-pretty">
                  Permanently deletes vesper-db, the non-extractable ECDSA device identity store (vesper-device-id-v1), and all browser storage.
                </span>
              </div>

              {confirmWipe ? (
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={wipeBusy}
                    onClick={() => setConfirmWipe(false)}
                    className="flex-1 py-2 rounded-full bg-surface-container-high border border-outline-variant text-on-surface font-label text-[12px] font-medium"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    disabled={wipeBusy}
                    onClick={handleWipeConfirmed}
                    className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 rounded-full bg-error text-on-error font-label text-[12px] font-semibold hover:opacity-90"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>{wipeBusy ? 'Wiping…' : 'Confirm wipe'}</span>
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() => setConfirmWipe(true)}
                  className="w-full inline-flex items-center justify-center gap-2 py-2 rounded-full bg-surface-container-high border border-error/50 text-error font-label text-[13px] font-semibold hover:bg-error/10 transition-colors"
                >
                  <Trash2 className="w-4 h-4" />
                  <span>Wipe all local data</span>
                </button>
              )}
            </div>
          </section>
        </div>

        {/* Right Column: Encrypted Backup, KDF Strength & App Lock */}
        <div className="flex flex-col gap-5">
          {/* Encrypted Local Key Backup (Export + Import) */}
          <section className="flex flex-col gap-2">
            <span className="font-label text-[12px] font-medium text-on-surface-variant px-1">
              Encrypted Key Backup (.vesperkey)
            </span>

            <div className="flex flex-col gap-3 p-4 rounded-lg bg-surface-container border border-outline-variant">
              <div className="flex items-start gap-3">
                <KeyRound className="w-5 h-5 text-primary shrink-0 mt-0.5" />
                <div className="flex flex-col gap-1">
                  <span className="font-body text-[15px] font-medium text-on-surface">
                    PBKDF2 + AES-256-GCM Archive
                  </span>
                  <span className="font-body text-[12px] leading-[17px] text-on-surface-variant text-pretty">
                    Requires a {MIN_VAULT_PASSPHRASE_LENGTH}+ character passphrase. Plaintext exports and unencrypted imports are rejected.
                  </span>
                </div>
              </div>

              <input
                type="password"
                value={backupPassphrase}
                onChange={(e) => {
                  setBackupError(null);
                  setBackupPassphrase(e.target.value);
                }}
                placeholder={`Backup passphrase (${MIN_VAULT_PASSPHRASE_LENGTH}+ characters)`}
                aria-label="Backup encryption passphrase"
                className="w-full bg-surface-container-low border border-outline-variant rounded-md px-3 py-2 font-body text-[13px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none"
              />

              {backupError && (
                <div className="flex items-start gap-1.5 text-[12px] text-error">
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{backupError}</span>
                </div>
              )}

              <input
                ref={importFileRef}
                type="file"
                accept=".vesperkey,application/json"
                className="hidden"
                onChange={handleImportFileChange}
              />

              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  disabled={exportState === 'busy' || importBusy}
                  onClick={handleExport}
                  className="inline-flex items-center justify-center gap-1.5 bg-primary text-on-primary font-label text-[13px] font-semibold px-4 py-2.5 rounded-full hover:opacity-90 active:scale-[0.98] transition-all"
                >
                  {exportState === 'done' ? (
                    <>
                      <Check className="w-4 h-4" />
                      <span>Exported</span>
                    </>
                  ) : (
                    <>
                      <Download className="w-4 h-4" />
                      <span>{exportState === 'busy' ? 'Encrypting…' : 'Export'}</span>
                    </>
                  )}
                </button>

                <button
                  type="button"
                  disabled={exportState === 'busy' || importBusy}
                  onClick={() => importFileRef.current?.click()}
                  className="inline-flex items-center justify-center gap-1.5 bg-surface-container-high text-on-surface border border-outline-variant font-label text-[13px] font-semibold px-4 py-2.5 rounded-full hover:bg-surface-container-highest active:scale-[0.98] transition-all"
                >
                  <Upload className="w-4 h-4 text-primary" />
                  <span>{importBusy ? 'Decrypting…' : 'Import'}</span>
                </button>
              </div>

              {settings.lastExportedAt && (
                <span className="font-label text-[12px] text-on-surface-variant text-center tabular-nums">
                  Last exported locally at {settings.lastExportedAt}
                </span>
              )}
            </div>
          </section>

          {/* PBKDF2 Vault Derivation Strength */}
          <section className="flex flex-col gap-2">
            <span className="font-label text-[12px] font-medium text-on-surface-variant px-1">
              Vault Derivation Strength
            </span>
            <div className="flex flex-col gap-3 p-4 rounded-md bg-surface-container border border-outline-variant">
              <div className="flex items-center justify-between gap-2">
                <span className="font-body text-[14px] font-medium text-on-surface">
                  PBKDF2-SHA256 Iterations
                </span>
                <span className="font-mono text-[12px] text-primary tabular-nums">
                  {settings.kdfIterations.toLocaleString()}
                </span>
              </div>

              <SegmentedControl
                options={KDF_OPTIONS}
                value={pendingKdfStrength ?? currentKdfStrength}
                onChange={(next) => {
                  setRekeyError(null);
                  if (next === currentKdfStrength) {
                    setPendingKdfStrength(null);
                  } else {
                    setPendingKdfStrength(next);
                  }
                }}
                ariaLabel="PBKDF2 vault derivation strength"
                surfaceClass="bg-surface-container-low"
              />

              {pendingKdfStrength && (
                <form onSubmit={handleConfirmRekey} className="flex flex-col gap-2 pt-1">
                  <input
                    type="password"
                    required
                    value={rekeyPassphrase}
                    onChange={(e) => {
                      setRekeyError(null);
                      setRekeyPassphrase(e.target.value);
                    }}
                    placeholder="Confirm current vault passphrase to re-seal"
                    className="w-full bg-surface-container-low border border-outline-variant rounded-md px-3 py-2 font-body text-[13px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none"
                  />
                  {rekeyError && (
                    <span className="font-label text-[12px] text-error">{rekeyError}</span>
                  )}
                  <div className="flex items-center gap-2 justify-end">
                    <button
                      type="button"
                      onClick={() => {
                        setPendingKdfStrength(null);
                        setRekeyPassphrase('');
                      }}
                      className="px-3 py-1.5 rounded-full border border-outline-variant text-on-surface-variant font-label text-[12px]"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={rekeyBusy}
                      className="px-4 py-1.5 rounded-full bg-primary text-on-primary font-label text-[12px] font-semibold"
                    >
                      {rekeyBusy ? 'Re-sealing…' : 'Apply & Re-seal'}
                    </button>
                  </div>
                </form>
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
              description="Blur window content when tab loses focus."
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

            <ToggleSwitchRow
              id="settings-typing-indicators"
              label="Ephemeral Typing Indicators"
              description="Share live typing presence over authenticated WebSocket. Disabled by default."
              checked={Boolean(settings.typingIndicatorsEnabled)}
              onChange={(next) => {
                onUpdateSettings({ typingIndicatorsEnabled: next });
                onNotify(
                  next
                    ? 'Ephemeral typing indicators enabled'
                    : 'Typing indicators disabled for metadata privacy'
                );
              }}
            />

            <ToggleSwitchRow
              id="settings-push-wake"
              label="Wake-Only Push Notifications"
              description={
                relayConfigured
                  ? 'Receive generic encrypted wake alerts via notification-only service worker (zero plaintext).'
                  : 'Configure VITE_VESPER_RELAY_URL with PUSH_ENABLED to enable generic wake alerts.'
              }
              checked={Boolean(settings.pushWakeEnabled)}
              onChange={(next) => {
                if (!relayConfigured && next) {
                  onNotify('Relay URL not configured — running in local vault mode');
                  return;
                }
                if (onTogglePushWake) {
                  void onTogglePushWake(next);
                } else {
                  onUpdateSettings({ pushWakeEnabled: next });
                }
              }}
            />

            <div className="flex flex-col gap-3 p-4 rounded-md bg-surface-container border border-outline-variant">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Lock className="w-[18px] h-[18px] text-primary shrink-0" />
                  <span className="font-body text-[14px] font-medium text-on-surface">
                    Vault Auto-Lock Timeout
                  </span>
                </div>
                <span className="font-label text-[12px] font-medium text-primary">
                  Passphrase Vault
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

              {/* Optional Non-Cryptographic Quick UI Cover PIN */}
              <div className="pt-2 border-t border-outline-variant flex flex-col gap-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-label text-[13px] font-semibold text-on-surface">
                    Quick UI Lock PIN (Non-Cryptographic Cover)
                  </span>
                  {settings.uiPinEnabled && (
                    <button
                      type="button"
                      onClick={() => {
                        onUpdateSettings({ uiPinEnabled: false, uiPinHash: undefined });
                        onNotify('Quick UI cover PIN disabled');
                      }}
                      className="font-label text-[12px] text-on-surface-variant hover:text-error"
                    >
                      Disable
                    </button>
                  )}
                </div>
                <p className="font-body text-[12px] text-on-surface-variant">
                  Covers the screen with a 4-digit keypad only. Cryptographic keys remain protected exclusively by your vault passphrase.
                </p>

                {!settings.uiPinEnabled ? (
                  <form onSubmit={handleSaveUiPin} className="flex items-center gap-2">
                    <input
                      type="password"
                      inputMode="numeric"
                      maxLength={4}
                      value={pinDraft}
                      onChange={(e) => {
                        setPinError(null);
                        setPinDraft(e.target.value.replace(/\D/g, '').slice(0, 4));
                      }}
                      placeholder="Set 4-digit UI cover PIN"
                      aria-label="4-digit non-cryptographic UI cover PIN"
                      className="flex-1 bg-surface-container-low border border-outline-variant rounded-md px-3 py-1.5 font-mono text-[13px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none"
                    />
                    <button
                      type="submit"
                      className="px-3.5 py-1.5 rounded-full bg-surface-container-high border border-outline-variant text-on-surface font-label text-[12px] font-semibold hover:bg-surface-container-highest"
                    >
                      Enable
                    </button>
                  </form>
                ) : (
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-label text-[12px] text-success">
                      Quick UI cover active (salted hash)
                    </span>
                    <button
                      type="button"
                      onClick={onQuickUiLockNow}
                      className="font-label text-[12px] font-semibold text-on-surface hover:text-primary"
                    >
                      Test UI cover
                    </button>
                  </div>
                )}

                {pinError && <span className="font-label text-[12px] text-error">{pinError}</span>}
              </div>

              <div className="flex items-center justify-end pt-1">
                <button
                  type="button"
                  onClick={onLockVaultNow}
                  className="font-label text-[12px] font-semibold text-primary hover:opacity-85 transition-opacity"
                >
                  Lock cryptographic vault now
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

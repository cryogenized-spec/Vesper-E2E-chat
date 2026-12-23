import React, { useState } from 'react';
import {
  AlertTriangle,
  Database,
  Delete,
  Eye,
  EyeOff,
  Loader2,
  Lock,
  ShieldCheck,
} from 'lucide-react';
import type { KdfStrength } from '../types/vesper';
import {
  HIGH_KDF_ITERATIONS,
  MIN_VAULT_PASSPHRASE_LENGTH,
  STANDARD_KDF_ITERATIONS,
  verifyUiPrivacyPin,
} from '../lib/security/secret-codec';
import { BrandShieldIcon, SegmentedControl } from './ui/Primitives';

export type LockScreenMode = 'setup' | 'vault-unlock' | 'ui-pin';

type LockScreenProps = {
  mode: LockScreenMode;
  storedIterations?: number;
  uiPinHash?: string;
  onCreateVault: (params: {
    passphrase: string;
    iterations: number;
    loadDemoWorkspace: boolean;
  }) => Promise<void>;
  onUnlockVault: (passphrase: string) => Promise<void>;
  onUnlockUiPin: () => void;
  onEscalateToVaultLock: () => void;
};

const KDF_PRESETS: Array<{ value: KdfStrength; label: string }> = [
  { value: 'standard', label: 'Standard · 310k' },
  { value: 'high', label: 'High · 600k' },
];

export function LockScreen({
  mode,
  storedIterations = HIGH_KDF_ITERATIONS,
  uiPinHash,
  onCreateVault,
  onUnlockVault,
  onUnlockUiPin,
  onEscalateToVaultLock,
}: LockScreenProps) {
  // Passphrase setup / unlock state
  const [passphrase, setPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [kdfStrength, setKdfStrength] = useState<KdfStrength>('high');
  const [loadDemo, setLoadDemo] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Optional non-cryptographic 4-digit UI privacy cover PIN state
  const [enteredPin, setEnteredPin] = useState('');
  const [pinError, setPinError] = useState(false);

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (passphrase.length < MIN_VAULT_PASSPHRASE_LENGTH) {
      setError(`Passphrase must be at least ${MIN_VAULT_PASSPHRASE_LENGTH} characters.`);
      return;
    }
    if (passphrase !== confirmPassphrase) {
      setError('Passphrases do not match.');
      return;
    }
    setBusy(true);
    try {
      const iterations =
        kdfStrength === 'high' ? HIGH_KDF_ITERATIONS : STANDARD_KDF_ITERATIONS;
      await onCreateVault({
        passphrase,
        iterations,
        loadDemoWorkspace: loadDemo,
      });
      setPassphrase('');
      setConfirmPassphrase('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to initialize encrypted vault.');
    } finally {
      setBusy(false);
    }
  };

  const handleUnlockSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!passphrase) {
      setError('Enter your vault passphrase.');
      return;
    }
    setBusy(true);
    try {
      await onUnlockVault(passphrase);
      setPassphrase('');
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Incorrect vault passphrase or corrupted metadata.'
      );
    } finally {
      setBusy(false);
    }
  };

  const handlePinDigit = async (digit: string) => {
    if (enteredPin.length >= 4 || !uiPinHash) return;
    const next = enteredPin + digit;
    setEnteredPin(next);
    setPinError(false);
    if (next.length === 4) {
      const ok = await verifyUiPrivacyPin(next, uiPinHash);
      if (ok) {
        window.setTimeout(() => {
          setEnteredPin('');
          onUnlockUiPin();
        }, 100);
      } else {
        setPinError(true);
        window.setTimeout(() => setEnteredPin(''), 420);
      }
    }
  };

  if (mode === 'ui-pin') {
    return (
      <div className="fixed inset-0 z-[100] bg-surface flex flex-col items-center justify-center p-6 select-none">
        <div className="w-full max-w-xs flex flex-col items-center gap-6">
          <div className="flex flex-col items-center gap-2 text-center">
            <div className="w-12 h-12 rounded-2xl bg-primary-container border border-primary/50 flex items-center justify-center text-primary">
              <BrandShieldIcon className="w-7 h-7" />
            </div>
            <h1 className="font-headline text-[24px] font-semibold text-on-surface mt-1">
              Screen Privacy Cover
            </h1>
            <p className="font-body text-[13px] text-on-surface-variant text-pretty">
              Non-cryptographic 4-digit UI lock indicator only. Vault keys are protected by your passphrase.
            </p>
          </div>

          <div
            className="flex items-center gap-4"
            aria-label={`${enteredPin.length} of 4 digits entered`}
          >
            {[0, 1, 2, 3].map((idx) => {
              const filled = idx < enteredPin.length;
              return (
                <span
                  key={idx}
                  className={`w-3.5 h-3.5 rounded-full border transition-all duration-150 ${
                    pinError
                      ? 'bg-error border-error scale-110'
                      : filled
                        ? 'bg-primary border-primary scale-110'
                        : 'bg-surface-container border-outline'
                  }`}
                />
              );
            })}
          </div>

          {pinError && (
            <span className="font-label text-[12px] font-medium text-error -mt-2">
              Incorrect UI cover PIN
            </span>
          )}

          <div className="grid grid-cols-3 gap-3 w-full">
            {['1', '2', '3', '4', '5', '6', '7', '8', '9'].map((digit) => (
              <button
                key={digit}
                type="button"
                onClick={() => handlePinDigit(digit)}
                className="h-14 rounded-full bg-surface-container border border-outline-variant text-on-surface font-headline text-[20px] font-semibold hover:bg-surface-container-high active:scale-95 transition-all tabular-nums"
              >
                {digit}
              </button>
            ))}
            <div className="flex items-center justify-center text-on-surface-variant">
              <Lock className="w-4 h-4" />
            </div>
            <button
              type="button"
              onClick={() => handlePinDigit('0')}
              className="h-14 rounded-full bg-surface-container border border-outline-variant text-on-surface font-headline text-[20px] font-semibold hover:bg-surface-container-high active:scale-95 transition-all tabular-nums"
            >
              0
            </button>
            <button
              type="button"
              onClick={() => {
                setPinError(false);
                setEnteredPin((prev) => prev.slice(0, -1));
              }}
              aria-label="Delete digit"
              className="h-14 rounded-full bg-surface-container-low border border-outline-variant text-on-surface-variant hover:text-on-surface hover:bg-surface-container active:scale-95 transition-all flex items-center justify-center"
            >
              <Delete className="w-5 h-5" />
            </button>
          </div>

          <button
            type="button"
            onClick={onEscalateToVaultLock}
            className="font-label text-[12px] font-medium text-primary hover:opacity-85 transition-opacity"
          >
            Lock cryptographic vault instead
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="fixed inset-0 z-[100] bg-surface flex flex-col items-center justify-center p-6">
      <div className="w-full max-w-md bg-surface-container-low border border-outline-variant rounded-xl p-6 flex flex-col gap-5 shadow-2xl">
        <div className="flex flex-col items-center gap-2 text-center">
          <div className="w-12 h-12 rounded-2xl bg-primary-container border border-primary/50 flex items-center justify-center text-primary">
            <BrandShieldIcon className="w-7 h-7" />
          </div>
          <h1 className="font-headline text-[24px] font-semibold text-on-surface mt-1">
            {mode === 'setup' ? 'Create Encrypted Vault' : 'Unlock Vesper Vault'}
          </h1>
          <p className="font-body text-[13px] text-on-surface-variant text-pretty">
            {mode === 'setup'
              ? 'Your passphrase derives a non-extractable AES-256-GCM vault key via PBKDF2-SHA256 in a dedicated Web Worker.'
              : `Enter your passphrase to derive the local vault key (${storedIterations.toLocaleString()} PBKDF2 iterations).`}
          </p>
        </div>

        {mode === 'setup' ? (
          <form onSubmit={handleCreateSubmit} className="flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <label
                htmlFor="vault-pass-create"
                className="font-label text-[12px] font-medium text-on-surface-variant"
              >
                Vault Passphrase (min {MIN_VAULT_PASSPHRASE_LENGTH} characters)
              </label>
              <div className="relative flex items-center">
                <input
                  id="vault-pass-create"
                  type={showPassphrase ? 'text' : 'password'}
                  required
                  minLength={MIN_VAULT_PASSPHRASE_LENGTH}
                  autoComplete="new-password"
                  value={passphrase}
                  onChange={(e) => {
                    setError(null);
                    setPassphrase(e.target.value);
                  }}
                  placeholder="Enter a strong passphrase..."
                  className="w-full bg-surface-container border border-outline-variant rounded-lg pl-3.5 pr-10 py-2.5 font-body text-[14px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowPassphrase((v) => !v)}
                  aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                  className="absolute right-2.5 text-on-surface-variant hover:text-on-surface p-1"
                >
                  {showPassphrase ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              <span className="font-mono text-[11px] text-on-surface-variant tabular-nums">
                {passphrase.length} / {MIN_VAULT_PASSPHRASE_LENGTH}+ characters
              </span>
            </div>

            <div className="flex flex-col gap-1.5">
              <label
                htmlFor="vault-pass-confirm"
                className="font-label text-[12px] font-medium text-on-surface-variant"
              >
                Confirm Passphrase
              </label>
              <input
                id="vault-pass-confirm"
                type={showPassphrase ? 'text' : 'password'}
                required
                autoComplete="new-password"
                value={confirmPassphrase}
                onChange={(e) => {
                  setError(null);
                  setConfirmPassphrase(e.target.value);
                }}
                placeholder="Re-enter passphrase..."
                className="w-full bg-surface-container border border-outline-variant rounded-lg px-3.5 py-2.5 font-body text-[14px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none"
              />
            </div>

            <div className="flex flex-col gap-1.5">
              <span className="font-label text-[12px] font-medium text-on-surface-variant">
                PBKDF2 Key Derivation Strength
              </span>
              <SegmentedControl
                options={KDF_PRESETS}
                value={kdfStrength}
                onChange={setKdfStrength}
                ariaLabel="Initial PBKDF2 key strength"
                surfaceClass="bg-surface-container"
              />
            </div>

            <label className="flex items-start gap-3 p-3 rounded-lg bg-surface-container border border-outline-variant cursor-pointer">
              <input
                type="checkbox"
                checked={loadDemo}
                onChange={(e) => setLoadDemo(e.target.checked)}
                className="mt-0.5 rounded border-outline bg-surface-container-low text-primary focus:ring-primary"
              />
              <div className="flex flex-col gap-0.5">
                <span className="font-label text-[13px] font-semibold text-on-surface flex items-center gap-1.5">
                  <Database className="w-3.5 h-3.5 text-primary" />
                  Load Demo Workspace
                </span>
                <span className="font-body text-[12px] text-on-surface-variant">
                  Seed clearly labeled local demo threads encrypted into your new vault. Uncheck to start empty.
                </span>
              </div>
            </label>

            {error && (
              <div className="flex items-start gap-2 p-3 rounded-lg bg-error/10 border border-error/40 text-error">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span className="font-body text-[12px]">{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={busy}
              className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-6 rounded-full bg-primary text-on-primary font-label text-[14px] font-semibold hover:opacity-90 active:scale-[0.98] transition-all disabled:opacity-60"
            >
              {busy ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Deriving AES-256-GCM Vault Key…</span>
                </>
              ) : (
                <>
                  <ShieldCheck className="w-4 h-4" />
                  <span>Initialize Encrypted Vault</span>
                </>
              )}
            </button>
          </form>
        ) : (
          <form onSubmit={handleUnlockSubmit} className="flex flex-col gap-4">
            <div className="flex flex-col gap-1.5">
              <label
                htmlFor="vault-pass-unlock"
                className="font-label text-[12px] font-medium text-on-surface-variant"
              >
                Vault Passphrase
              </label>
              <div className="relative flex items-center">
                <input
                  id="vault-pass-unlock"
                  type={showPassphrase ? 'text' : 'password'}
                  required
                  autoComplete="current-password"
                  autoFocus
                  value={passphrase}
                  onChange={(e) => {
                    setError(null);
                    setPassphrase(e.target.value);
                  }}
                  placeholder="Enter vault passphrase..."
                  className="w-full bg-surface-container border border-outline-variant rounded-lg pl-3.5 pr-10 py-2.5 font-body text-[14px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowPassphrase((v) => !v)}
                  aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                  className="absolute right-2.5 text-on-surface-variant hover:text-on-surface p-1"
                >
                  {showPassphrase ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            {error && (
              <div className="flex items-start gap-2 p-3 rounded-lg bg-error/10 border border-error/40 text-error">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span className="font-body text-[12px]">{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={busy}
              className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-6 rounded-full bg-primary text-on-primary font-label text-[14px] font-semibold hover:opacity-90 active:scale-[0.98] transition-all disabled:opacity-60"
            >
              {busy ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Unlocking Vault…</span>
                </>
              ) : (
                <>
                  <Lock className="w-4 h-4" />
                  <span>Unlock Vault</span>
                </>
              )}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}

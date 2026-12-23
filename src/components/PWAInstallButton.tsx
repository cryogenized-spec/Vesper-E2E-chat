import React, { useState } from 'react';
import { Check, Download, Share } from 'lucide-react';
import { usePWAInstall } from '../hooks/usePWAInstall';

type PWAInstallButtonProps = {
  onNotify?: (message: string) => void;
};

export function PWAInstallButton({ onNotify }: PWAInstallButtonProps) {
  const { canInstall, isInstalled, isIOS, triggerInstall } = usePWAInstall();
  const [showIOSGuide, setShowIOSGuide] = useState(false);

  if (isInstalled) {
    return (
      <div className="flex items-center justify-between gap-3 p-3.5 rounded-md bg-surface-container border border-outline-variant">
        <div className="flex items-center gap-2.5 min-w-0">
          <Check className="w-4 h-4 text-success shrink-0" />
          <div className="flex flex-col min-w-0">
            <span className="font-body text-[14px] font-medium text-on-surface">
              Offline App Installed
            </span>
            <span className="font-body text-[12px] text-on-surface-variant">
              Running in standalone PWA mode with self-hosted assets.
            </span>
          </div>
        </div>
      </div>
    );
  }

  if (!canInstall && !isIOS) {
    return (
      <div className="flex items-center justify-between gap-3 p-3.5 rounded-md bg-surface-container border border-outline-variant">
        <div className="flex flex-col min-w-0">
          <span className="font-body text-[14px] font-medium text-on-surface">
            Offline PWA Ready
          </span>
          <span className="font-body text-[12px] text-on-surface-variant">
            Self-hosted fonts and offline shell active. Use your browser menu to install Vesper.
          </span>
        </div>
      </div>
    );
  }

  if (canInstall) {
    return (
      <div className="flex items-center justify-between gap-3 p-3.5 rounded-md bg-surface-container border border-outline-variant">
        <div className="flex flex-col min-w-0">
          <span className="font-body text-[14px] font-medium text-on-surface">
            Install Vesper App
          </span>
          <span className="font-body text-[12px] text-on-surface-variant">
            Launch offline from your home screen or desktop with zero external fonts.
          </span>
        </div>
        <button
          type="button"
          onClick={async () => {
            const accepted = await triggerInstall();
            if (accepted) {
              onNotify?.('Vesper installed for offline use');
            }
          }}
          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-primary text-on-primary font-label text-[12px] font-semibold hover:opacity-90 transition-opacity shrink-0"
        >
          <Download className="w-3.5 h-3.5" />
          <span>Install</span>
        </button>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-2 p-3.5 rounded-md bg-surface-container border border-outline-variant">
      <div className="flex items-center justify-between gap-3">
        <div className="flex flex-col min-w-0">
          <span className="font-body text-[14px] font-medium text-on-surface">
            Add Vesper to Home Screen
          </span>
          <span className="font-body text-[12px] text-on-surface-variant">
            Run standalone with offline vault support on iOS Safari.
          </span>
        </div>
        <button
          type="button"
          onClick={() => setShowIOSGuide((v) => !v)}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-surface-container-high border border-outline-variant text-on-surface font-label text-[12px] font-semibold hover:border-primary shrink-0"
        >
          <Share className="w-3.5 h-3.5 text-primary" />
          <span>{showIOSGuide ? 'Hide' : 'How to'}</span>
        </button>
      </div>
      {showIOSGuide && (
        <p className="font-body text-[12px] leading-[17px] text-on-surface-variant pt-1 border-t border-outline-variant">
          Tap the Safari <strong>Share</strong> icon, then choose{' '}
          <strong>Add to Home Screen</strong>.
        </p>
      )}
    </div>
  );
}

import React, { useState } from 'react';
import { Delete, Lock } from 'lucide-react';
import { BrandShieldIcon } from './ui/Primitives';

type LockScreenProps = {
  expectedPin: string;
  onUnlock: () => void;
};

export function LockScreen({ expectedPin, onUnlock }: LockScreenProps) {
  const [entered, setEntered] = useState('');
  const [error, setError] = useState(false);

  const handleDigit = (digit: string) => {
    if (entered.length >= 4) return;
    const next = entered + digit;
    setEntered(next);
    setError(false);
    if (next.length === 4) {
      if (next === expectedPin) {
        window.setTimeout(onUnlock, 120);
      } else {
        setError(true);
        window.setTimeout(() => {
          setEntered('');
        }, 420);
      }
    }
  };

  const handleBackspace = () => {
    setError(false);
    setEntered((prev) => prev.slice(0, -1));
  };

  return (
    <div className="fixed inset-0 z-[100] bg-surface flex flex-col items-center justify-center p-6 select-none">
      <div className="w-full max-w-xs flex flex-col items-center gap-6">
        <div className="flex flex-col items-center gap-2 text-center">
          <div className="w-12 h-12 rounded-2xl bg-primary-container border border-primary/50 flex items-center justify-center text-primary">
            <BrandShieldIcon className="w-7 h-7" />
          </div>
          <h1 className="font-headline text-[24px] font-semibold text-on-surface mt-1">
            Vesper Locked
          </h1>
          <p className="font-body text-[13px] text-on-surface-variant">
            Enter your 4-digit PIN to decrypt workspace
          </p>
        </div>

        {/* PIN Indicators */}
        <div className="flex items-center gap-4" aria-label={`${entered.length} of 4 digits entered`}>
          {[0, 1, 2, 3].map((idx) => {
            const filled = idx < entered.length;
            return (
              <span
                key={idx}
                className={`w-3.5 h-3.5 rounded-full border transition-all duration-150 ${
                  error
                    ? 'bg-error border-error scale-110'
                    : filled
                      ? 'bg-primary border-primary scale-110'
                      : 'bg-surface-container border-outline'
                }`}
              />
            );
          })}
        </div>

        {error ? (
          <span className="font-label text-[12px] font-medium text-error -mt-2">
            Incorrect PIN · Try {expectedPin}
          </span>
        ) : (
          <span className="font-mono text-[12px] text-on-surface-variant/80 -mt-2 tabular-nums">
            Hint: {expectedPin}
          </span>
        )}

        {/* Keypad */}
        <div className="grid grid-cols-3 gap-3 w-full">
          {['1', '2', '3', '4', '5', '6', '7', '8', '9'].map((digit) => (
            <button
              key={digit}
              type="button"
              onClick={() => handleDigit(digit)}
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
            onClick={() => handleDigit('0')}
            className="h-14 rounded-full bg-surface-container border border-outline-variant text-on-surface font-headline text-[20px] font-semibold hover:bg-surface-container-high active:scale-95 transition-all tabular-nums"
          >
            0
          </button>
          <button
            type="button"
            onClick={handleBackspace}
            aria-label="Delete digit"
            className="h-14 rounded-full bg-surface-container-low border border-outline-variant text-on-surface-variant hover:text-on-surface hover:bg-surface-container active:scale-95 transition-all flex items-center justify-center"
          >
            <Delete className="w-5 h-5" />
          </button>
        </div>
      </div>
    </div>
  );
}

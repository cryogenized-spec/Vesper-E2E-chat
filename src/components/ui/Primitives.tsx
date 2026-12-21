import React, { useMemo } from 'react';
import { Server, Users } from 'lucide-react';
import { buildQrCells } from '../../utils/crypto';

/**
 * Geometric filled shield-lock brand mark matching the Vesper header emblem.
 */
export function BrandShieldIcon({ className = 'w-[22px] h-[22px]' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <path
        d="M12 2.25L4.5 5.6V11.35C4.5 16.25 7.7 20.65 12 22C16.3 20.65 19.5 16.25 19.5 11.35V5.6L12 2.25Z"
        fill="currentColor"
      />
      <rect x="9.1" y="11" width="5.8" height="4.8" rx="1.1" fill="#111518" />
      <path
        d="M10.2 11V9.7C10.2 8.7 11 7.9 12 7.9C13 7.9 13.8 8.7 13.8 9.7V11"
        stroke="#111518"
        strokeWidth="1.5"
        strokeLinecap="round"
      />
      <circle cx="12" cy="13.3" r="0.85" fill="currentColor" />
    </svg>
  );
}

/**
 * Filled verification shield check icon.
 */
export function VerifiedShieldIcon({ className = 'w-4 h-4' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <path
        d="M12 2.25L4.5 5.6V11.35C4.5 16.25 7.7 20.65 12 22C16.3 20.65 19.5 16.25 19.5 11.35V5.6L12 2.25Z"
        fill="currentColor"
      />
      <path
        d="M9.1 12.1L11.05 14.05L15.1 9.8"
        stroke="#111518"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

type AvatarProps = {
  initials: string;
  size?: 'sm' | 'md' | 'lg';
  accent?: boolean;
  isGroup?: boolean;
  groupIcon?: 'group' | 'server';
  online?: boolean;
  onlineBorderClass?: string;
  selected?: boolean;
};

export function Avatar({
  initials,
  size = 'md',
  accent = false,
  isGroup = false,
  groupIcon = 'group',
  online = false,
  onlineBorderClass = 'border-surface-container-low',
  selected = false,
}: AvatarProps) {
  const dims =
    size === 'sm'
      ? 'w-9 h-9 text-[12px]'
      : size === 'lg'
        ? 'w-12 h-12 text-[16px]'
        : 'w-10 h-10 text-[14px]';

  if (isGroup) {
    return (
      <div
        className={`shrink-0 ${dims} rounded-md bg-surface-container-high border border-outline-variant flex items-center justify-center text-on-surface-variant`}
      >
        {groupIcon === 'server' ? (
          <Server className={size === 'lg' ? 'w-5 h-5' : 'w-[18px] h-[18px]'} />
        ) : (
          <Users className={size === 'lg' ? 'w-5 h-5' : 'w-[18px] h-[18px]'} />
        )}
      </div>
    );
  }

  const surfaceClasses =
    accent || selected
      ? 'bg-primary-container border-primary text-on-primary-container'
      : 'bg-surface-container-highest border-outline text-on-surface';

  return (
    <div
      className={`relative shrink-0 ${dims} rounded-full border flex items-center justify-center font-label font-semibold ${surfaceClasses}`}
    >
      <span className="leading-none">{initials}</span>
      {online && (
        <span
          className={`absolute bottom-0 right-0 ${size === 'lg' ? 'w-3 h-3' : 'w-2.5 h-2.5'} rounded-full bg-success border-2 ${onlineBorderClass}`}
          aria-hidden="true"
        />
      )}
    </div>
  );
}

/**
 * Deterministic high-contrast geometric QR matrix with brass center emblem.
 */
export function QrMatrix({
  seed,
  size = 112,
  label = 'Safety number QR code',
}: {
  seed: string;
  size?: number;
  label?: string;
}) {
  const cells = useMemo(() => buildQrCells(seed), [seed]);

  return (
    <div className="p-2.5 rounded-md bg-on-surface flex items-center justify-center shrink-0">
      <svg
        width={size}
        height={size}
        viewBox="0 0 24 24"
        fill="none"
        aria-label={label}
        role="img"
      >
        <rect width="24" height="24" fill="#EEF1F5" />
        {/* Top-left finder */}
        <rect x="2" y="2" width="5.5" height="5.5" fill="#111518" />
        <rect x="3" y="3" width="3.5" height="3.5" fill="#EEF1F5" />
        <rect x="3.9" y="3.9" width="1.7" height="1.7" fill="#111518" />
        {/* Top-right finder */}
        <rect x="16.5" y="2" width="5.5" height="5.5" fill="#111518" />
        <rect x="17.5" y="3" width="3.5" height="3.5" fill="#EEF1F5" />
        <rect x="18.4" y="3.9" width="1.7" height="1.7" fill="#111518" />
        {/* Bottom-left finder */}
        <rect x="2" y="16.5" width="5.5" height="5.5" fill="#111518" />
        <rect x="3" y="17.5" width="3.5" height="3.5" fill="#EEF1F5" />
        <rect x="3.9" y="18.4" width="1.7" height="1.7" fill="#111518" />
        {/* Brass center seal */}
        <rect x="9.75" y="9.75" width="4.5" height="4.5" rx="0.6" fill="#B58952" />
        <rect x="11" y="11" width="2" height="2" rx="0.3" fill="#111518" />
        {/* Deterministic data modules */}
        {cells.map((cell, idx) => (
          <rect
            key={idx}
            x={cell.x}
            y={cell.y}
            width={cell.size}
            height={cell.size}
            fill="#111518"
          />
        ))}
      </svg>
    </div>
  );
}

type ToggleSwitchRowProps = {
  id: string;
  label: string;
  description: string;
  checked: boolean;
  onChange: (next: boolean) => void;
};

export function ToggleSwitchRow({
  id,
  label,
  description,
  checked,
  onChange,
}: ToggleSwitchRowProps) {
  const descId = `${id}-desc`;
  return (
    <div
      onClick={() => onChange(!checked)}
      className="flex items-center justify-between gap-4 bg-surface-container px-4 py-3.5 rounded-md border border-outline-variant cursor-pointer hover:bg-surface-container-high/70 transition-colors duration-100"
    >
      <div className="flex flex-col gap-1 min-w-0">
        <span className="font-label text-[14px] leading-5 font-semibold text-on-surface">
          {label}
        </span>
        <span id={descId} className="font-body text-[13px] leading-[18px] text-on-surface-variant">
          {description}
        </span>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-describedby={descId}
        aria-label={label}
        onClick={(e) => {
          e.stopPropagation();
          onChange(!checked);
        }}
        className={`relative inline-flex h-7 w-12 shrink-0 cursor-pointer items-center rounded-full border transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary ${
          checked
            ? 'bg-primary border-primary'
            : 'bg-surface-container-highest border-outline'
        }`}
      >
        <span
          className={`pointer-events-none inline-block h-5 w-5 rounded-full transition-transform duration-150 ${
            checked
              ? 'translate-x-6 bg-on-primary'
              : 'translate-x-1 bg-on-surface-variant'
          }`}
        />
      </button>
    </div>
  );
}

type SegmentedOption<T extends string> = {
  value: T;
  label: string;
};

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  surfaceClass = 'bg-surface-container',
  size = 'sm',
}: {
  options: Array<SegmentedOption<T>>;
  value: T;
  onChange: (next: T) => void;
  ariaLabel: string;
  surfaceClass?: string;
  size?: 'sm' | 'md';
}) {
  return (
    <div
      role="radiogroup"
      aria-label={ariaLabel}
      className={`grid grid-cols-4 gap-1 p-1 ${surfaceClass} rounded-full border border-outline-variant`}
    >
      {options.map((opt) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            role="radio"
            aria-checked={active}
            onClick={() => onChange(opt.value)}
            className={`${
              size === 'md' ? 'py-2 text-[14px]' : 'py-1.5 text-[12px]'
            } rounded-full font-label font-semibold transition-colors duration-100 whitespace-nowrap focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-primary ${
              active
                ? 'bg-primary text-on-primary'
                : 'text-on-surface-variant hover:text-on-surface'
            }`}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}

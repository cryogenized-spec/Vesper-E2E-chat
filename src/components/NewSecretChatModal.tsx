import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  ChevronRight,
  Copy,
  Link2,
  Lock,
  Plus,
  ScanLine,
  Search,
  X,
} from 'lucide-react';
import type { Contact, UserIdentity } from '../types/vesper';
import {
  defaultCryptoProvider,
} from '../lib/crypto/webcrypto-adapter';
import {
  buildPublicGuestInviteLink,
  parsePublicGuestInviteLink,
  type PublicGuestInvitePayload,
} from '../lib/network/public-guest-link';
import {
  formatFingerprint,
  generateSafetyNumber,
  getInitials,
  sha256Hex,
} from '../utils/crypto';
import {
  Avatar,
  QrMatrix,
  ToggleSwitchRow,
  VerifiedShieldIcon,
} from './ui/Primitives';
import { QrScannerModal } from './QrScannerModal';

type NewSecretChatModalProps = {
  identity: UserIdentity;
  contacts: Contact[];
  onClose: () => void;
  onStartChat: (
    contact: Contact,
    options: { burnAfterReading: boolean; explicitSessionKey?: Uint8Array; threadId?: string }
  ) => Promise<void> | void;
  onAddContact: (contact: Contact) => Promise<void> | void;
  onNotify: (message: string) => void;
  isMobileLayout?: boolean;
};

export function NewSecretChatModal({
  identity,
  contacts,
  onClose,
  onStartChat,
  onAddContact,
  onNotify,
  isMobileLayout = false,
}: NewSecretChatModalProps) {
  const [query, setQuery] = useState('');
  const [burnAfterReading, setBurnAfterReading] = useState(false);

  const [addingCustom, setAddingCustom] = useState(false);
  const [customName, setCustomName] = useState('');
  const [customKey, setCustomKey] = useState('');

  // Fragment-only invite link (#k=) state
  const [inviteTab, setInviteTab] = useState<'none' | 'create' | 'join'>('none');
  const [generatedInviteUrl, setGeneratedInviteUrl] = useState<string | null>(null);
  const [generatedThreadId, setGeneratedThreadId] = useState<string | null>(null);
  const [generatedKey, setGeneratedKey] = useState<Uint8Array | null>(null);
  const [invitePeerName, setInvitePeerName] = useState('');
  const [copiedInvite, setCopiedInvite] = useState(false);

  const [incomingLink, setIncomingLink] = useState('');
  const [linkError, setLinkError] = useState<string | null>(null);
  const [qrScannerOpen, setQrScannerOpen] = useState(false);

  const filteredContacts = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return contacts;
    return contacts.filter(
      (c) =>
        c.name.toLowerCase().includes(q) ||
        c.keyFingerprint.toLowerCase().includes(q)
    );
  }, [contacts, query]);

  const handleCreateCustom = async (e: React.FormEvent) => {
    e.preventDefault();
    const name = customName.trim();
    if (!name) return;
    const rawHex = customKey.replace(/[^A-Fa-f0-9]/g, '');
    const fp =
      rawHex.length >= 16
        ? formatFingerprint(rawHex)
        : formatFingerprint(await sha256Hex(`VESPER_CONTACT_SEED:${name}:${Date.now()}`));

    const safetyNumber = await generateSafetyNumber(identity.keyFingerprint, fp);
    const contact: Contact = {
      id: `c-${Date.now()}`,
      name,
      initials: getInitials(name),
      verified: false,
      keyFingerprint: fp,
      safetyNumber,
      isDemo: false,
    };
    await onAddContact(contact);
    await onStartChat(contact, { burnAfterReading });
  };

  const handleGenerateInvite = async () => {
    setLinkError(null);
    try {
      const sessionKey = await defaultCryptoProvider.createSessionKey();
      const threadId = `thr-${Date.now().toString(36)}`;
      const originUrl =
        typeof window !== 'undefined' && window.location.origin.startsWith('http')
          ? `${window.location.origin}${window.location.pathname}`
          : 'https://vesper.local/';
      const url = buildPublicGuestInviteLink({
        originUrl,
        threadId,
        sessionKey,
        senderName: identity.name,
        senderFingerprint: identity.keyFingerprint,
      });
      setGeneratedKey(sessionKey);
      setGeneratedThreadId(threadId);
      setGeneratedInviteUrl(url);
      setInviteTab('create');
    } catch (err) {
      setLinkError(err instanceof Error ? err.message : 'Unable to generate invite link.');
    }
  };

  const handleCopyInvite = async () => {
    if (!generatedInviteUrl) return;
    try {
      await navigator.clipboard.writeText(generatedInviteUrl);
      setCopiedInvite(true);
      onNotify('Fragment-only invite link copied');
      window.setTimeout(() => setCopiedInvite(false), 1800);
    } catch {
      onNotify('Copy unavailable in this browser context');
    }
  };

  const handleOpenGeneratedThread = async () => {
    if (!generatedKey || !generatedThreadId) return;
    const label = invitePeerName.trim() || `Invite Thread ${generatedThreadId.slice(-4).toUpperCase()}`;
    const derivedFp = formatFingerprint(await sha256Hex(generatedKey));
    const safetyNumber = await generateSafetyNumber(identity.keyFingerprint, derivedFp);
    const contact: Contact = {
      id: `c-inv-${Date.now()}`,
      name: label,
      initials: getInitials(label),
      verified: false,
      keyFingerprint: derivedFp,
      safetyNumber,
      isDemo: false,
    };
    await onAddContact(contact);
    await onStartChat(contact, {
      burnAfterReading,
      explicitSessionKey: generatedKey,
      threadId: generatedThreadId,
    });
  };

  const handleAcceptInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    setLinkError(null);
    let parsed: PublicGuestInvitePayload;
    try {
      parsed = parsePublicGuestInviteLink(incomingLink);
    } catch (err) {
      setLinkError(err instanceof Error ? err.message : 'Invalid invite link.');
      return;
    }

    const formattedFp = formatFingerprint(parsed.senderFingerprint);
    const safetyNumber = await generateSafetyNumber(identity.keyFingerprint, formattedFp);
    const contact: Contact = {
      id: `c-join-${Date.now()}`,
      name: parsed.senderName,
      initials: getInitials(parsed.senderName),
      verified: false,
      keyFingerprint: formattedFp,
      safetyNumber,
      isDemo: false,
    };
    await onAddContact(contact);
    await onStartChat(contact, {
      burnAfterReading,
      explicitSessionKey: parsed.sessionKey,
      threadId: parsed.threadId,
    });
  };

  const content = (
    <div
      className={
        isMobileLayout
          ? 'min-h-screen w-full flex flex-col bg-surface'
          : 'w-full max-w-lg max-h-[88vh] bg-surface-container-low border border-outline-variant rounded-xl overflow-hidden flex flex-col shadow-2xl animate-vesper-enter'
      }
    >
      {/* Header */}
      <header
        className={`sticky top-0 z-20 ${
          isMobileLayout ? 'bg-surface' : 'bg-surface-container'
        } border-b border-outline-variant px-4 py-3 flex flex-col gap-3 shrink-0`}
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            {isMobileLayout && (
              <button
                type="button"
                onClick={onClose}
                aria-label="Back to chat list"
                className="inline-flex items-center justify-center w-10 h-10 -ml-2 rounded-full text-on-surface hover:bg-surface-container-high transition-colors"
              >
                <ArrowLeft className="w-5 h-5" />
              </button>
            )}
            <h1 className="font-headline text-[20px] leading-[26px] tracking-[-0.2px] font-semibold text-on-surface">
              New Secret Chat
            </h1>
          </div>

          {!isMobileLayout && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close new secret chat dialog"
              className="inline-flex items-center justify-center w-8 h-8 rounded-full text-on-surface-variant hover:bg-surface-container-high hover:text-on-surface transition-colors"
            >
              <X className="w-[18px] h-[18px]" />
            </button>
          )}
        </div>

        <form
          role="search"
          onSubmit={(e) => e.preventDefault()}
          className="relative flex items-center w-full bg-surface-container border border-outline-variant rounded-full px-3.5 py-2 focus-within:border-primary transition-colors"
        >
          <Search className="w-4 h-4 text-on-surface-variant shrink-0 mr-2" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Search by name or public key fingerprint"
            placeholder="Search name or key fingerprint..."
            className="w-full bg-transparent border-none p-0 font-body text-[14px] text-on-surface placeholder:text-on-surface-variant focus:outline-none focus:ring-0"
          />
        </form>
      </header>

      {/* Content */}
      <div className="flex-1 overflow-y-auto px-4 py-4 flex flex-col gap-5">
        {/* Session Parameters */}
        <section className="flex flex-col gap-2">
          <span className="font-label text-[12px] font-medium text-on-surface-variant px-1">
            Session Parameters
          </span>
          <ToggleSwitchRow
            id="new-chat-burn"
            label="Burn After Reading"
            description="Enable quick manual message purge on this thread."
            checked={burnAfterReading}
            onChange={setBurnAfterReading}
          />
          <p className="font-body text-[12px] text-on-surface-variant px-1">
            New threads start unverified using static HKDF-SHA256 + AES-256-GCM keys until safety numbers are verified out-of-band.
          </p>
        </section>

        {/* Fragment-Only Secret Invite Link (#k=) */}
        <section className="flex flex-col gap-2">
          <div className="flex items-center justify-between px-1">
            <span className="font-label text-[12px] font-medium text-on-surface-variant">
              Fragment-Only Invite Link
            </span>
            <span className="font-mono text-[11px] text-primary">#k= only</span>
          </div>

          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={handleGenerateInvite}
              className={`inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg border font-label text-[13px] font-semibold transition-colors ${
                inviteTab === 'create'
                  ? 'bg-primary-container border-primary text-on-primary-container'
                  : 'bg-surface-container border-outline-variant text-on-surface hover:bg-surface-container-high'
              }`}
            >
              <Link2 className="w-4 h-4 text-primary" />
              <span>Create invite</span>
            </button>
            <button
              type="button"
              onClick={() => {
                setLinkError(null);
                setInviteTab((prev) => (prev === 'join' ? 'none' : 'join'));
              }}
              className={`inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg border font-label text-[13px] font-semibold transition-colors ${
                inviteTab === 'join'
                  ? 'bg-primary-container border-primary text-on-primary-container'
                  : 'bg-surface-container border-outline-variant text-on-surface hover:bg-surface-container-high'
              }`}
            >
              <Lock className="w-4 h-4 text-primary" />
              <span>Join via link</span>
            </button>
          </div>

          {linkError && (
            <div className="flex items-start gap-2 p-3 rounded-lg bg-error/10 border border-error/40 text-error">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span className="font-body text-[12px]">{linkError}</span>
            </div>
          )}

          {inviteTab === 'create' && generatedInviteUrl && (
            <div className="flex flex-col gap-3 p-3.5 rounded-lg bg-surface-container border border-outline-variant">
              <div className="flex items-center gap-3">
                <QrMatrix seed={generatedInviteUrl} size={96} label="Invite link QR code" />
                <div className="flex flex-col gap-2 flex-1 min-w-0">
                  <span className="font-body text-[12px] text-on-surface-variant">
                    Key lives strictly in the #fragment hash and is never sent to a server.
                  </span>
                  <input
                    type="text"
                    value={invitePeerName}
                    onChange={(e) => setInvitePeerName(e.target.value)}
                    placeholder="Label for recipient (optional)"
                    className="w-full bg-surface-container-low border border-outline-variant rounded-md px-2.5 py-1.5 font-body text-[13px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none"
                  />
                </div>
              </div>
              <div className="font-mono text-[11px] text-on-surface-variant bg-surface-container-low border border-outline-variant rounded-md p-2 break-all max-h-16 overflow-y-auto">
                {generatedInviteUrl}
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleCopyInvite}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 rounded-full bg-surface-container-high border border-outline-variant text-on-surface font-label text-[12px] font-semibold hover:bg-surface-container-highest transition-colors"
                >
                  {copiedInvite ? <Check className="w-3.5 h-3.5 text-success" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedInvite ? 'Copied' : 'Copy link'}</span>
                </button>
                <button
                  type="button"
                  onClick={handleOpenGeneratedThread}
                  className="flex-1 py-2 rounded-full bg-primary text-on-primary font-label text-[12px] font-semibold hover:opacity-90 transition-opacity"
                >
                  Open thread
                </button>
              </div>
            </div>
          )}

          {inviteTab === 'join' && (
            <form
              onSubmit={handleAcceptInvite}
              className="flex flex-col gap-2.5 p-3.5 rounded-lg bg-surface-container border border-outline-variant"
            >
              <div className="flex items-center gap-2">
                <input
                  type="url"
                  required
                  value={incomingLink}
                  onChange={(e) => {
                    setLinkError(null);
                    setIncomingLink(e.target.value);
                  }}
                  placeholder="Paste https://.../#k=... invite URL"
                  aria-label="Secret invite link URL"
                  className="flex-1 min-w-0 bg-surface-container-low border border-outline-variant rounded-md px-3 py-2 font-mono text-[12px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => {
                    setLinkError(null);
                    setQrScannerOpen(true);
                  }}
                  aria-label="Scan invite QR code"
                  title="Scan invite QR code"
                  className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-md bg-surface-container-high border border-outline-variant text-on-surface hover:border-primary font-label text-[12px] font-semibold shrink-0"
                >
                  <ScanLine className="w-4 h-4 text-primary" />
                  <span>Scan</span>
                </button>
              </div>
              <button
                type="submit"
                className="w-full py-2 rounded-full bg-primary text-on-primary font-label text-[13px] font-semibold hover:opacity-90 transition-opacity"
              >
                Import Key & Start Chat
              </button>
            </form>
          )}
        </section>

        {/* Contacts List */}
        <section className="flex flex-col gap-2">
          <div className="flex items-center justify-between px-1">
            <span className="font-label text-[12px] font-medium text-on-surface-variant">
              Saved Contacts
            </span>
            <button
              type="button"
              onClick={() => setAddingCustom((v) => !v)}
              className="inline-flex items-center gap-1 font-label text-[12px] font-medium text-primary hover:opacity-85 transition-opacity"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>{addingCustom ? 'Cancel' : 'Add key'}</span>
            </button>
          </div>

          {addingCustom && (
            <form
              onSubmit={handleCreateCustom}
              className="flex flex-col gap-2.5 p-3.5 rounded-lg bg-surface-container border border-primary/50"
            >
              <input
                type="text"
                required
                value={customName}
                onChange={(e) => setCustomName(e.target.value)}
                placeholder="Contact display name"
                className="w-full bg-surface-container-low border border-outline-variant rounded-md px-3 py-2 font-body text-[14px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none"
              />
              <input
                type="text"
                value={customKey}
                onChange={(e) => setCustomKey(e.target.value)}
                placeholder="Public fingerprint hex (min 16 hex chars, optional)"
                className="w-full bg-surface-container-low border border-outline-variant rounded-md px-3 py-2 font-mono text-[13px] text-on-surface placeholder:text-on-surface-variant focus:border-primary focus:outline-none"
              />
              <button
                type="submit"
                className="w-full py-2 rounded-full bg-primary text-on-primary font-label text-[13px] font-semibold hover:opacity-90 transition-opacity"
              >
                Start Encrypted Chat
              </button>
            </form>
          )}

          <div className="flex flex-col gap-2">
            {filteredContacts.length === 0 ? (
              <div className="p-5 text-center rounded-lg bg-surface-container border border-outline-variant">
                <p className="font-body text-[13px] text-on-surface-variant">
                  {query
                    ? `No contacts match “${query}”.`
                    : 'No contacts saved yet. Create a fragment invite link or click “Add key”.'}
                </p>
              </div>
            ) : (
              filteredContacts.map((contact) => (
                <button
                  key={contact.id}
                  type="button"
                  onClick={() => onStartChat(contact, { burnAfterReading })}
                  className="w-full text-left flex items-center justify-between gap-3 p-3 rounded-lg bg-surface-container-low border border-outline-variant hover:bg-surface-container transition-colors focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-primary"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <Avatar initials={contact.initials} size="md" accent={contact.accent} />
                    <div className="flex flex-col min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="font-title text-[15px] font-semibold text-on-surface truncate">
                          {contact.name}
                        </span>
                        {contact.verified ? (
                          <VerifiedShieldIcon className="w-4 h-4 text-primary shrink-0" />
                        ) : (
                          <Lock className="w-3.5 h-3.5 text-on-surface-variant shrink-0" />
                        )}
                        {contact.isDemo && (
                          <span className="font-label text-[11px] text-on-surface-variant">
                            · Demo
                          </span>
                        )}
                      </div>
                      <span className="font-mono text-[12px] text-on-surface-variant tabular-nums truncate">
                        {contact.keyFingerprint}
                      </span>
                    </div>
                  </div>
                  <ChevronRight className="w-5 h-5 text-on-surface-variant shrink-0" />
                </button>
              ))
            )}
          </div>
        </section>
      </div>
    </div>
  );

  if (isMobileLayout) {
    return (
      <>
        {content}
        {qrScannerOpen && (
          <QrScannerModal
            title="Scan Invite QR"
            description="Scan a Vesper #k= secret invite QR code to import the session key."
            onScan={(decoded) => {
              setQrScannerOpen(false);
              setIncomingLink(decoded.trim());
              setInviteTab('join');
              onNotify('Scanned invite QR payload');
            }}
            onClose={() => setQrScannerOpen(false)}
          />
        )}
      </>
    );
  }

  return (
    <div
      className="fixed inset-0 z-50 bg-surface/80 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="New secret chat"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      {content}
      {qrScannerOpen && (
        <QrScannerModal
          title="Scan Invite QR"
          description="Scan a Vesper #k= secret invite QR code to import the session key."
          onScan={(decoded) => {
            setQrScannerOpen(false);
            setIncomingLink(decoded.trim());
            setInviteTab('join');
            onNotify('Scanned invite QR payload');
          }}
          onClose={() => setQrScannerOpen(false)}
        />
      )}
    </div>
  );
}

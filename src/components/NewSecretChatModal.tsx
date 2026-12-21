import React, { useMemo, useState } from 'react';
import { ArrowLeft, ChevronRight, Lock, Plus, Search, X } from 'lucide-react';
import type { Contact } from '../types/vesper';
import { formatFingerprint, generateSafetyNumber, getInitials } from '../utils/crypto';
import { Avatar, ToggleSwitchRow, VerifiedShieldIcon } from './ui/Primitives';

type NewSecretChatModalProps = {
  contacts: Contact[];
  onClose: () => void;
  onStartChat: (
    contact: Contact,
    options: { p2pDirect: boolean; burnAfterReading: boolean }
  ) => void;
  onAddContact: (contact: Contact) => void;
  isMobileLayout?: boolean;
};

export function NewSecretChatModal({
  contacts,
  onClose,
  onStartChat,
  onAddContact,
  isMobileLayout = false,
}: NewSecretChatModalProps) {
  const [query, setQuery] = useState('');
  const [p2pDirect, setP2pDirect] = useState(true);
  const [burnAfterReading, setBurnAfterReading] = useState(false);

  const [addingCustom, setAddingCustom] = useState(false);
  const [customName, setCustomName] = useState('');
  const [customKey, setCustomKey] = useState('');

  const filteredContacts = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return contacts;
    return contacts.filter(
      (c) =>
        c.name.toLowerCase().includes(q) ||
        c.keyFingerprint.toLowerCase().includes(q)
    );
  }, [contacts, query]);

  const handleCreateCustom = (e: React.FormEvent) => {
    e.preventDefault();
    const name = customName.trim();
    if (!name) return;
    const rawHex = customKey.replace(/[^A-Fa-f0-9]/g, '');
    const fp =
      rawHex.length >= 4
        ? formatFingerprint(rawHex)
        : formatFingerprint(
            Array.from(name)
              .map((ch) => ch.charCodeAt(0).toString(16))
              .join('')
          );
    const contact: Contact = {
      id: `c-${Date.now()}`,
      name,
      initials: getInitials(name),
      verified: false,
      keyFingerprint: fp,
      safetyNumber: generateSafetyNumber(`${name}:${fp}`),
    };
    onAddContact(contact);
    onStartChat(contact, { p2pDirect, burnAfterReading });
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
            id="new-chat-p2p"
            label="Peer-to-Peer Direct Mode"
            description="Bypass relay servers; exposes IP to verified contact."
            checked={p2pDirect}
            onChange={setP2pDirect}
          />
          <ToggleSwitchRow
            id="new-chat-burn"
            label="Burn After Reading"
            description="Delete messages immediately after recipient reads."
            checked={burnAfterReading}
            onChange={setBurnAfterReading}
          />
        </section>

        {/* Verified Contacts */}
        <section className="flex flex-col gap-2">
          <div className="flex items-center justify-between px-1">
            <span className="font-label text-[12px] font-medium text-on-surface-variant">
              Verified Contacts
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
                placeholder="Optional hex fingerprint (e.g. 9F2A 4C11 ...)"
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
              <div className="p-6 text-center rounded-lg bg-surface-container border border-outline-variant">
                <p className="font-body text-[13px] text-on-surface-variant">
                  No contacts match “{query}”. Use “Add key” to start a new thread.
                </p>
              </div>
            ) : (
              filteredContacts.map((contact) => (
                <button
                  key={contact.id}
                  type="button"
                  onClick={() => onStartChat(contact, { p2pDirect, burnAfterReading })}
                  className="w-full text-left flex items-center justify-between gap-3 p-3 rounded-lg bg-surface-container-low border border-outline-variant hover:bg-surface-container transition-colors focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-primary"
                >
                  <div className="flex items-center gap-3 min-w-0">
                    <Avatar
                      initials={contact.initials}
                      size="md"
                      accent={contact.accent}
                    />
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

  if (isMobileLayout) return content;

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
    </div>
  );
}

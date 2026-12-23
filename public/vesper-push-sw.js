/**
 * Vesper Notification-Only Service Worker (public/vesper-push-sw.js)
 *
 * Security invariants:
 * - Zero secrets, zero cryptographic keys, zero message plaintext.
 * - Zero Cache Storage (`caches`) or fetch interception (no offline HTML/key caching).
 * - Displays only a generic wake notification and focuses an existing Vesper window.
 */

self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', (event) => {
  // Never trust or render arbitrary text from push payloads; always show a generic wake notice.
  let isValidWake = true;
  if (event.data) {
    try {
      const parsed = event.data.json();
      isValidWake = parsed && parsed.v === 1 && parsed.type === 'vesper_wake';
    } catch {
      isValidWake = true;
    }
  }

  if (!isValidWake) {
    return;
  }

  event.waitUntil(
    self.registration.showNotification('Vesper', {
      body: 'New encrypted activity',
      tag: 'vesper-wake',
      renotify: false,
      silent: false,
      data: { url: '/' },
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((windowClients) => {
      for (const client of windowClients) {
        if ('focus' in client) {
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow('/');
      }
      return undefined;
    })
  );
});

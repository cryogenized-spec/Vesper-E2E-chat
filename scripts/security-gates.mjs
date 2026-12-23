#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const SRC_DIR = path.join(ROOT, 'src');

function walkFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (/\.(ts|tsx|js|mjs|css|html)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

const RELAY_SRC_DIR = path.join(ROOT, 'relay', 'src');
const files = [...walkFiles(SRC_DIR), ...walkFiles(RELAY_SRC_DIR)];
const indexHtml = path.join(ROOT, 'index.html');
if (fs.existsSync(indexHtml)) files.push(indexHtml);
const pushSw = path.join(ROOT, 'public', 'vesper-push-sw.js');
if (fs.existsSync(pushSw)) files.push(pushSw);

const violations = [];

function checkPattern(file, content, regex, ruleName, message) {
  const lines = content.split('\n');
  lines.forEach((line, idx) => {
    if (regex.test(line)) {
      violations.push({
        rule: ruleName,
        file: path.relative(ROOT, file),
        line: idx + 1,
        message,
        snippet: line.trim().slice(0, 120),
      });
    }
  });
}

for (const file of files) {
  const rel = path.relative(ROOT, file);
  const content = fs.readFileSync(file, 'utf8');

  // Gate 1: No hardcoded secrets or private keys
  checkPattern(
    file,
    content,
    /(AIza[0-9A-Za-z_-]{20,}|sk-[0-9A-Za-z]{20,}|ghp_[0-9A-Za-z]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/,
    'NO_HARDCODED_SECRETS',
    'Detected hardcoded secret or private key material.'
  );

  // Gate 2: Never encode a salt array with TextEncoder.encode(salt)
  checkPattern(
    file,
    content,
    /TextEncoder\(\)\.encode\(\s*salt\b/,
    'NO_STRINGIFIED_SALT',
    'Salts must be passed as raw Uint8Array/ArrayBuffer, never encoded with TextEncoder.encode(salt).'
  );

  // Gate 3: No secret invite/pairing tokens placed in URL query strings
  checkPattern(
    file,
    content,
    /[?&](?:k|pair|secret|sk)=\$\{/,
    'NO_QUERY_SECRET_LEAK',
    'Secrets must reside strictly in URL #fragments, never in query parameters.'
  );

  // Gate 4: No plaintext workspace or secret persistence via localStorage/sessionStorage.setItem
  checkPattern(
    file,
    content,
    /(?:localStorage|sessionStorage)\.setItem\s*\(/,
    'NO_PLAIN_WEBSTORAGE_PERSISTENCE',
    'Persistent state must be encrypted in IndexedDB via Dexie + SecretCodec, not written to localStorage/sessionStorage.'
  );

  // Gate 5: No legacy plaintext keyfile or fake hardware seal fallbacks
  checkPattern(
    file,
    content,
    /(vesper-local-keyfile|LOCAL_HARDWARE_SEAL|Unwrapped-Device-Attestation)/,
    'NO_PLAINTEXT_KEY_BACKUP',
    'Legacy unencrypted keyfile or mock hardware seal token detected.'
  );

  // Gate 6: No plaintext pinCode storage
  checkPattern(
    file,
    content,
    /\bpinCode\b/,
    'NO_PLAINTEXT_PIN',
    'Plaintext pinCode field is forbidden; use non-cryptographic salted uiPinHash only for optional UI cover.'
  );

  // Gate 7: No extractable: true on WebCrypto key generation/derivation
  if (rel.startsWith('src/lib/')) {
    checkPattern(
      file,
      content,
      /(?:generateKey|deriveKey)\([\s\S]{0,140}?,\s*true\s*,/,
      'NON_EXTRACTABLE_KEYS',
      'Crypto keys generated or derived in src/lib/ must be non-extractable (false).'
    );
  }

  // Gate 8: No unused template imports (@google/genai, express, dotenv)
  checkPattern(
    file,
    content,
    /from\s+['"](?:@google\/genai|express|dotenv)['"]/,
    'NO_UNUSED_TEMPLATE_IMPORTS',
    'Unused template package imported in application source.'
  );

  // Gate 9: No raw HTML injection sinks (dangerouslySetInnerHTML / innerHTML / document.write)
  checkPattern(
    file,
    content,
    /\b(?:dangerouslySetInnerHTML|innerHTML|outerHTML|document\.write)\b/,
    'NO_UNSAFE_HTML_INJECTION',
    'Raw HTML injection sink detected; render untrusted text/filenames safely through React bindings.'
  );

  // Gate 10: No leftover noema branding/identifiers anywhere
  checkPattern(
    file,
    content,
    /\bnoema\b/i,
    'NO_NOEMA_IDENTIFIERS',
    'All identifiers and bindings must use Vesper naming exclusively.'
  );

  // Gate 11: Notification-only push SW must never use Cache Storage or fetch interception
  if (rel === 'public/vesper-push-sw.js') {
    checkPattern(
      file,
      content,
      /\b(?:caches\.open|caches\.match|addEventListener\(\s*['"]fetch['"])\b/,
      'PUSH_SW_NOTIFICATION_ONLY',
      'vesper-push-sw.js must be strictly notification-only with zero caches or fetch interception.'
    );
  }

  // Gate 12: Never construct WebSocket URLs carrying bearer tokens in query string
  if (rel.startsWith('src/lib/network/')) {
    checkPattern(
      file,
      content,
      /\/v1\/ws\?[^\n]*(?:token|bearer|authorization)=/i,
      'NO_WS_QUERY_BEARER_TOKEN',
      'WebSocket upgrades must use single-use tickets from POST /v1/ws/ticket, never bearer tokens in query strings.'
    );
  }

  // Gate 15: No external Google Fonts links or CDN font requests
  checkPattern(
    file,
    content,
    /fonts\.(?:googleapis|gstatic)\.com/i,
    'NO_EXTERNAL_FONTS',
    'Fonts must be self-hosted under public/fonts/ with zero external Google Fonts requests.'
  );
}

// Gate 13: Verify package.json does not include removed unused template deps
const pkgPath = path.join(ROOT, 'package.json');
const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
for (const forbiddenDep of ['@google/genai', 'express', 'dotenv', '@types/express']) {
  if (forbiddenDep in allDeps) {
    violations.push({
      rule: 'MINIMAL_DEPENDENCIES',
      file: 'package.json',
      line: 1,
      message: `Unused template dependency "${forbiddenDep}" must be removed from package.json.`,
      snippet: forbiddenDep,
    });
  }
}

// Gate 14: Verify required crypto, media, relay & networking modules exist
const requiredFiles = [
  'src/lib/db/client.ts',
  'src/lib/identity/device-identity.ts',
  'src/lib/security/secret-codec.ts',
  'src/lib/crypto/provider.ts',
  'src/lib/crypto/webcrypto-adapter.ts',
  'src/lib/crypto/vodozemac-adapter.ts',
  'src/lib/crypto/media-crypto.ts',
  'src/lib/crypto/worker-client.ts',
  'src/workers/crypto.worker.ts',
  'src/lib/qr/qrcodegen.ts',
  'src/lib/identity/pairing-link.ts',
  'src/lib/network/public-guest-link.ts',
  'src/lib/network/session-recovery.ts',
  'src/lib/network/contact-outbox.ts',
  'src/lib/network/relay-client.ts',
  'src/lib/network/ws-client.ts',
  'src/components/QrScannerModal.tsx',
  'src/components/PWAInstallButton.tsx',
  'public/vesper-push-sw.js',
  'public/icon.svg',
  'public/pwa-192x192.png',
  'public/pwa-512x512.png',
  'public/pwa-maskable-512x512.png',
  'public/apple-touch-icon.png',
  'public/fonts/instrument-sans-latin.woff2',
  'public/fonts/spline-sans-mono-latin.woff2',
  'public/fonts/wix-madefor-display-latin.woff2',
  'vercel.json',
  'tsconfig.hardening.json',
  '.github/workflows/verify.yml',
  'relay/wrangler.jsonc',
  'relay/src/index.mjs',
  'relay/src/room-do.mjs',
  'relay/src/auth.mjs',
  'relay/src/cors.mjs',
  'relay/src/rate-limit.mjs',
  'relay/src/web-push.mjs',
];
for (const reqFile of requiredFiles) {
  if (!fs.existsSync(path.join(ROOT, reqFile))) {
    violations.push({
      rule: 'REQUIRED_SECURITY_MODULE',
      file: reqFile,
      line: 0,
      message: `Required security module missing: ${reqFile}`,
      snippet: reqFile,
    });
  }
}

if (violations.length > 0) {
  console.error(`\n[security-gates] FAILED with ${violations.length} violation(s):\n`);
  for (const v of violations) {
    console.error(`  - [${v.rule}] ${v.file}:${v.line} — ${v.message}`);
    if (v.snippet) console.error(`      > ${v.snippet}`);
  }
  console.error('');
  process.exit(1);
}

console.log(`[security-gates] PASSED (${files.length} files scanned, 15 gates verified).`);

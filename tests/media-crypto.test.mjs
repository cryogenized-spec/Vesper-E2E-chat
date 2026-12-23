import test from 'node:test';
import assert from 'node:assert/strict';
import {
  encryptMediaBlob,
  decryptMediaBlob,
  encodeMediaPointerPayload,
  decodeMediaPointerPayload,
  sanitizeFileName,
  getSafeDownloadMimeType,
  MemoryMediaStore,
  RemoteR2MediaStoreStub,
  MEDIA_CHUNK_SIZE,
  MAX_MEDIA_FILE_BYTES,
} from '../src/lib/crypto/media-crypto.ts';
import { WebCryptoStaticAdapter } from '../src/lib/crypto/webcrypto-adapter.ts';
import { MemoryDeviceIdentityStore } from '../src/lib/identity/device-identity.ts';

function makeDeterministicBytes(length) {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    out[i] = (i * 73 + 19) & 0xff;
  }
  return out;
}

test('Multi-chunk AES-256-GCM media encrypt/decrypt round-trip with CryptoProvider pointer envelope', async () => {
  // 2.5 chunks (> 512 KiB) at default 256 KiB chunk size -> 3 chunks
  const payload = makeDeterministicBytes(MEDIA_CHUNK_SIZE * 2 + 17_321);
  const threadId = 'thread-media-alpha';

  const { blobRecord, descriptor } = await encryptMediaBlob({
    threadId,
    kind: 'file',
    bytes: payload,
    fileName: 'Q4-security-report.pdf',
    mimeType: 'application/pdf',
  });

  assert.equal(descriptor.chunkCount, 3);
  assert.equal(blobRecord.chunks.length, 3);
  assert.equal(descriptor.size, payload.byteLength);
  assert.match(descriptor.manifestSha256, /^[A-F0-9]{64}$/);
  assert.ok(descriptor.mediaId.startsWith('m_'));

  // Persist in MemoryMediaStore and round-trip pointer strictly inside CryptoProvider.encryptText()
  const store = new MemoryMediaStore();
  await store.putCipherBlob(blobRecord);

  const crypto = new WebCryptoStaticAdapter({
    identityStore: new MemoryDeviceIdentityStore(),
  });
  const sessionKey = await crypto.createSessionKey();
  const pointerPlain = encodeMediaPointerPayload({ kind: 'file', descriptor });
  const encryptedEnvelope = await crypto.encryptText({
    sessionKey,
    threadId,
    clientId: 'dev-media-test',
    plaintext: pointerPlain,
  });

  assert.ok(!encryptedEnvelope.includes(descriptor.cek));
  assert.ok(!encryptedEnvelope.includes('Q4-security-report.pdf'));

  const decryptedPointer = decodeMediaPointerPayload(
    await crypto.decryptText({
      sessionKey,
      threadId,
      clientId: 'dev-media-test',
      envelope: encryptedEnvelope,
    })
  );

  const fetchedBlob = await store.getCipherBlob(decryptedPointer.mediaId);
  assert.ok(fetchedBlob);

  const restored = await decryptMediaBlob({
    threadId,
    descriptor: {
      mediaId: decryptedPointer.mediaId,
      cek: decryptedPointer.cek,
      mimeType: decryptedPointer.mimeType,
      fileName: decryptedPointer.fileName,
      size: decryptedPointer.size,
      chunkCount: decryptedPointer.chunkCount,
      manifestSha256: decryptedPointer.manifestSha256,
    },
    blobRecord: fetchedBlob,
  });

  assert.deepEqual(restored, payload);

  // Verify deleteCipherBlob removes the encrypted chunks completely
  await store.deleteCipherBlob(descriptor.mediaId);
  assert.equal(await store.getCipherBlob(descriptor.mediaId), null);
});

test('Chunk reordering is rejected by index & AAD & manifest checks', async () => {
  const payload = makeDeterministicBytes(MEDIA_CHUNK_SIZE * 2 + 512);
  const threadId = 'thread-order-check';

  const { blobRecord, descriptor } = await encryptMediaBlob({
    threadId,
    kind: 'file',
    bytes: payload,
    fileName: 'archive.bin',
    mimeType: 'application/octet-stream',
  });

  // Case 1: Swap chunk 0 and chunk 1 directly
  const swappedBlob = {
    ...blobRecord,
    chunks: [blobRecord.chunks[1], blobRecord.chunks[0], blobRecord.chunks[2]],
  };
  await assert.rejects(
    () => decryptMediaBlob({ threadId, descriptor, blobRecord: swappedBlob }),
    /chunk ordering tampered|manifest digest mismatch/i
  );

  // Case 2: Swap ciphertext/IVs while re-numbering indices so only manifest & AAD catch it
  const renumberedSwapped = {
    ...blobRecord,
    chunks: [
      { ...blobRecord.chunks[1], index: 0 },
      { ...blobRecord.chunks[0], index: 1 },
      blobRecord.chunks[2],
    ],
  };
  await assert.rejects(
    () => decryptMediaBlob({ threadId, descriptor, blobRecord: renumberedSwapped }),
    /manifest digest mismatch|authentication failed/i
  );
});

test('Wrong threadId AAD is rejected even with valid CEK and valid manifest', async () => {
  const payload = makeDeterministicBytes(MEDIA_CHUNK_SIZE + 4096);
  const { blobRecord, descriptor } = await encryptMediaBlob({
    threadId: 'thread-origin-1',
    kind: 'voice',
    bytes: payload,
    fileName: 'voice.webm',
    mimeType: 'audio/webm;codecs=opus',
  });

  await assert.rejects(
    () =>
      decryptMediaBlob({
        threadId: 'thread-attacker-replay-2',
        descriptor,
        blobRecord,
      }),
    /AES-256-GCM authentication failed/i
  );
});

test('Truncated media (missing final chunk or truncated ciphertext bytes) is rejected', async () => {
  const payload = makeDeterministicBytes(MEDIA_CHUNK_SIZE * 2 + 2048);
  const threadId = 'thread-truncation';

  const { blobRecord, descriptor } = await encryptMediaBlob({
    threadId,
    kind: 'file',
    bytes: payload,
    fileName: 'report.dat',
    mimeType: 'application/octet-stream',
  });

  // Missing final chunk
  const missingFinal = {
    ...blobRecord,
    chunks: blobRecord.chunks.slice(0, 2),
  };
  await assert.rejects(
    () => decryptMediaBlob({ threadId, descriptor, blobRecord: missingFinal }),
    /truncated or incomplete/i
  );

  // Truncated bytes inside chunk 1
  const truncatedChunkBytes = {
    ...blobRecord,
    chunks: blobRecord.chunks.map((c, idx) =>
      idx === 1 ? { ...c, ciphertext: c.ciphertext.slice(0, c.ciphertext.byteLength - 10) } : c
    ),
  };
  await assert.rejects(
    () => decryptMediaBlob({ threadId, descriptor, blobRecord: truncatedChunkBytes }),
    /manifest digest mismatch|authentication failed/i
  );
});

test('Filename sanitization strips path traversal, BiDi spoofing, control chars, and unsafe MIME types', () => {
  assert.equal(sanitizeFileName('../../etc/passwd'), 'passwd');
  assert.equal(sanitizeFileName('C:\\Users\\evil\\..\\payload<script>.svg'), 'payload_script_.svg');
  assert.equal(sanitizeFileName('invoice\u202Efdp.exe'), 'invoicefdp.exe');
  assert.equal(sanitizeFileName('clean\u0000name.txt'), 'cleanname.txt');
  assert.equal(sanitizeFileName('....'), 'attachment.bin');
  assert.equal(sanitizeFileName('   '), 'attachment.bin');

  // Executable/inline-XSS MIME types forced to application/octet-stream
  assert.equal(getSafeDownloadMimeType('text/html'), 'application/octet-stream');
  assert.equal(getSafeDownloadMimeType('image/svg+xml'), 'application/octet-stream');
  assert.equal(getSafeDownloadMimeType('application/javascript'), 'application/octet-stream');
  assert.equal(getSafeDownloadMimeType('application/pdf'), 'application/pdf');
});

test('Media size cap (25 MiB) and RemoteR2MediaStoreStub fail closed', async () => {
  // Oversized allocation check without allocating >25MiB unnecessarily: construct a 25MiB + 1 byte Uint8Array
  const oversized = new Uint8Array(MAX_MEDIA_FILE_BYTES + 1);
  await assert.rejects(
    () =>
      encryptMediaBlob({
        threadId: 'thread-cap',
        kind: 'file',
        bytes: oversized,
        fileName: 'huge.bin',
        mimeType: 'application/octet-stream',
      }),
    /25 MiB/i
  );

  const stub = new RemoteR2MediaStoreStub('https://relay.vesper.example/r2');
  await assert.rejects(() => stub.getCipherBlob('m_test'), /Prompt 3/i);
  assert.throws(
    () => new RemoteR2MediaStoreStub('http://insecure.example.com/r2'),
    /must use https/i
  );
});

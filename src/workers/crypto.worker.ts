import {
  batchAesGcmDecrypt,
  batchAesGcmEncrypt,
  derivePbkdf2AesGcmKey,
  pbkdf2AesGcmDecrypt,
  pbkdf2AesGcmEncrypt,
  type BatchAesItem,
} from '../lib/crypto/worker-core';

export type CryptoWorkerRequestPayload =
  | {
      op: 'deriveVaultKey';
      passphrase: string;
      salt: ArrayBuffer;
      iterations: number;
    }
  | {
      op: 'pbkdf2Encrypt';
      passphrase: string;
      salt: ArrayBuffer;
      iterations: number;
      iv: ArrayBuffer;
      plaintext: ArrayBuffer;
      aad?: ArrayBuffer;
    }
  | {
      op: 'pbkdf2Decrypt';
      passphrase: string;
      salt: ArrayBuffer;
      iterations: number;
      iv: ArrayBuffer;
      ciphertext: ArrayBuffer;
      aad?: ArrayBuffer;
    }
  | {
      op: 'batchEncrypt';
      key: CryptoKey;
      items: BatchAesItem[];
    }
  | {
      op: 'batchDecrypt';
      key: CryptoKey;
      items: BatchAesItem[];
    };

export type CryptoWorkerRequest = CryptoWorkerRequestPayload & { id: number };

export type CryptoWorkerResponse =
  | { id: number; ok: true; result: unknown }
  | { id: number; ok: false; error: string };

type WorkerPostScope = {
  addEventListener(
    type: 'message',
    listener: (event: MessageEvent<CryptoWorkerRequest>) => void
  ): void;
  postMessage(message: CryptoWorkerResponse, transfer?: Transferable[]): void;
};

const workerScope = self as unknown as WorkerPostScope;

workerScope.addEventListener('message', async (event: MessageEvent<CryptoWorkerRequest>) => {
  const req = event.data;
  try {
    switch (req.op) {
      case 'deriveVaultKey': {
        const key = await derivePbkdf2AesGcmKey(req.passphrase, req.salt, req.iterations);
        const res: CryptoWorkerResponse = { id: req.id, ok: true, result: key };
        workerScope.postMessage(res);
        return;
      }
      case 'pbkdf2Encrypt': {
        const ciphertext = await pbkdf2AesGcmEncrypt({
          passphrase: req.passphrase,
          salt: req.salt,
          iterations: req.iterations,
          iv: req.iv,
          plaintext: req.plaintext,
          ...(req.aad !== undefined ? { aad: req.aad } : {}),
        });
        const res: CryptoWorkerResponse = { id: req.id, ok: true, result: ciphertext };
        workerScope.postMessage(res, [ciphertext]);
        return;
      }
      case 'pbkdf2Decrypt': {
        const plaintext = await pbkdf2AesGcmDecrypt({
          passphrase: req.passphrase,
          salt: req.salt,
          iterations: req.iterations,
          iv: req.iv,
          ciphertext: req.ciphertext,
          ...(req.aad !== undefined ? { aad: req.aad } : {}),
        });
        const res: CryptoWorkerResponse = { id: req.id, ok: true, result: plaintext };
        workerScope.postMessage(res, [plaintext]);
        return;
      }
      case 'batchEncrypt': {
        const results = await batchAesGcmEncrypt(req.key, req.items);
        const transfer = results.map((r) => r.data);
        const res: CryptoWorkerResponse = { id: req.id, ok: true, result: results };
        workerScope.postMessage(res, transfer);
        return;
      }
      case 'batchDecrypt': {
        const results = await batchAesGcmDecrypt(req.key, req.items);
        const transfer = results.map((r) => r.data);
        const res: CryptoWorkerResponse = { id: req.id, ok: true, result: results };
        workerScope.postMessage(res, transfer);
        return;
      }
      default: {
        const exhaustive: never = req;
        throw new Error(`Unsupported crypto worker operation: ${String(exhaustive)}`);
      }
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Crypto worker operation failed.';
    const res: CryptoWorkerResponse = { id: req.id, ok: false, error: message };
    workerScope.postMessage(res);
  }
});

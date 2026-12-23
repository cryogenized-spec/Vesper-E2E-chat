import {
  batchAesGcmDecrypt,
  batchAesGcmEncrypt,
  derivePbkdf2AesGcmKey,
  pbkdf2AesGcmDecrypt,
  pbkdf2AesGcmEncrypt,
  type BatchAesItem,
  type BatchAesResult,
} from './worker-core';
import type {
  CryptoWorkerRequestPayload,
  CryptoWorkerResponse,
} from '../../workers/crypto.worker';

type PendingCall = {
  resolve: (value: unknown) => void;
  reject: (reason: Error) => void;
};

function cloneToTransferableBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

class CryptoWorkerClient {
  private worker: Worker | null = null;
  private workerFailed = false;
  private nextId = 1;
  private pending = new Map<number, PendingCall>();

  private getWorker(): Worker | null {
    if (this.workerFailed) return null;
    if (typeof Worker === 'undefined') return null;
    if (this.worker) return this.worker;

    try {
      const worker = new Worker(
        new URL('../../workers/crypto.worker.ts', import.meta.url),
        { type: 'module' }
      );
      worker.addEventListener('message', (event: MessageEvent<CryptoWorkerResponse>) => {
        const msg = event.data;
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        this.pending.delete(msg.id);
        if (msg.ok) {
          entry.resolve(msg.result);
        } else {
          entry.reject(new Error(msg.error));
        }
      });
      worker.addEventListener('error', (event) => {
        this.workerFailed = true;
        const err = new Error(event.message || 'Crypto worker terminated unexpectedly.');
        for (const entry of this.pending.values()) {
          entry.reject(err);
        }
        this.pending.clear();
        this.worker = null;
      });
      this.worker = worker;
      return worker;
    } catch {
      this.workerFailed = true;
      return null;
    }
  }

  private callWorker<T>(
    payload: CryptoWorkerRequestPayload,
    transferables: Transferable[]
  ): Promise<T> {
    const worker = this.getWorker();
    if (!worker) {
      return Promise.reject(new Error('CRYPTO_WORKER_UNAVAILABLE'));
    }
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: (val) => resolve(val as T),
        reject,
      });
      worker.postMessage({ ...payload, id }, transferables);
    });
  }

  async deriveVaultKey(
    passphrase: string,
    salt: Uint8Array,
    iterations: number
  ): Promise<CryptoKey> {
    if (!(salt instanceof Uint8Array) || salt.byteLength < 16) {
      throw new Error('Salt must be a Uint8Array of at least 16 raw bytes.');
    }
    const saltBuf = cloneToTransferableBuffer(salt);
    if (this.getWorker()) {
      return this.callWorker<CryptoKey>(
        {
          op: 'deriveVaultKey',
          passphrase,
          salt: saltBuf,
          iterations,
        },
        [saltBuf]
      );
    }
    return derivePbkdf2AesGcmKey(passphrase, saltBuf, iterations);
  }

  async pbkdf2Encrypt(params: {
    passphrase: string;
    salt: Uint8Array;
    iterations: number;
    iv: Uint8Array;
    plaintext: Uint8Array;
    aad?: Uint8Array;
  }): Promise<Uint8Array> {
    const saltBuf = cloneToTransferableBuffer(params.salt);
    const ivBuf = cloneToTransferableBuffer(params.iv);
    const plainBuf = cloneToTransferableBuffer(params.plaintext);
    const aadBuf = params.aad ? cloneToTransferableBuffer(params.aad) : undefined;
    const transfer: Transferable[] = [saltBuf, ivBuf, plainBuf];
    if (aadBuf) transfer.push(aadBuf);

    if (this.getWorker()) {
      const cipherBuf = await this.callWorker<ArrayBuffer>(
        {
          op: 'pbkdf2Encrypt',
          passphrase: params.passphrase,
          salt: saltBuf,
          iterations: params.iterations,
          iv: ivBuf,
          plaintext: plainBuf,
          ...(aadBuf ? { aad: aadBuf } : {}),
        },
        transfer
      );
      return new Uint8Array(cipherBuf);
    }

    const cipherBuf = await pbkdf2AesGcmEncrypt({
      passphrase: params.passphrase,
      salt: saltBuf,
      iterations: params.iterations,
      iv: ivBuf,
      plaintext: plainBuf,
      ...(aadBuf ? { aad: aadBuf } : {}),
    });
    return new Uint8Array(cipherBuf);
  }

  async pbkdf2Decrypt(params: {
    passphrase: string;
    salt: Uint8Array;
    iterations: number;
    iv: Uint8Array;
    ciphertext: Uint8Array;
    aad?: Uint8Array;
  }): Promise<Uint8Array> {
    const saltBuf = cloneToTransferableBuffer(params.salt);
    const ivBuf = cloneToTransferableBuffer(params.iv);
    const cipherBuf = cloneToTransferableBuffer(params.ciphertext);
    const aadBuf = params.aad ? cloneToTransferableBuffer(params.aad) : undefined;
    const transfer: Transferable[] = [saltBuf, ivBuf, cipherBuf];
    if (aadBuf) transfer.push(aadBuf);

    if (this.getWorker()) {
      const plainBuf = await this.callWorker<ArrayBuffer>(
        {
          op: 'pbkdf2Decrypt',
          passphrase: params.passphrase,
          salt: saltBuf,
          iterations: params.iterations,
          iv: ivBuf,
          ciphertext: cipherBuf,
          ...(aadBuf ? { aad: aadBuf } : {}),
        },
        transfer
      );
      return new Uint8Array(plainBuf);
    }

    const plainBuf = await pbkdf2AesGcmDecrypt({
      passphrase: params.passphrase,
      salt: saltBuf,
      iterations: params.iterations,
      iv: ivBuf,
      ciphertext: cipherBuf,
      ...(aadBuf ? { aad: aadBuf } : {}),
    });
    return new Uint8Array(plainBuf);
  }

  async batchEncrypt(
    key: CryptoKey,
    items: Array<{ id: string; iv: Uint8Array; data: Uint8Array; aad?: Uint8Array }>
  ): Promise<Array<{ id: string; data: Uint8Array }>> {
    const transfer: Transferable[] = [];
    const wireItems: BatchAesItem[] = items.map((item) => {
      const ivBuf = cloneToTransferableBuffer(item.iv);
      const dataBuf = cloneToTransferableBuffer(item.data);
      const aadBuf = item.aad ? cloneToTransferableBuffer(item.aad) : undefined;
      transfer.push(ivBuf, dataBuf);
      if (aadBuf) transfer.push(aadBuf);
      return { id: item.id, iv: ivBuf, data: dataBuf, ...(aadBuf ? { aad: aadBuf } : {}) };
    });

    const results = this.getWorker()
      ? await this.callWorker<BatchAesResult[]>(
          { op: 'batchEncrypt', key, items: wireItems },
          transfer
        )
      : await batchAesGcmEncrypt(key, wireItems);

    return results.map((r) => ({ id: r.id, data: new Uint8Array(r.data) }));
  }

  async batchDecrypt(
    key: CryptoKey,
    items: Array<{ id: string; iv: Uint8Array; data: Uint8Array; aad?: Uint8Array }>
  ): Promise<Array<{ id: string; data: Uint8Array }>> {
    const transfer: Transferable[] = [];
    const wireItems: BatchAesItem[] = items.map((item) => {
      const ivBuf = cloneToTransferableBuffer(item.iv);
      const dataBuf = cloneToTransferableBuffer(item.data);
      const aadBuf = item.aad ? cloneToTransferableBuffer(item.aad) : undefined;
      transfer.push(ivBuf, dataBuf);
      if (aadBuf) transfer.push(aadBuf);
      return { id: item.id, iv: ivBuf, data: dataBuf, ...(aadBuf ? { aad: aadBuf } : {}) };
    });

    const results = this.getWorker()
      ? await this.callWorker<BatchAesResult[]>(
          { op: 'batchDecrypt', key, items: wireItems },
          transfer
        )
      : await batchAesGcmDecrypt(key, wireItems);

    return results.map((r) => ({ id: r.id, data: new Uint8Array(r.data) }));
  }

  terminate(): void {
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
    }
    this.pending.clear();
  }
}

export const cryptoWorkerClient = new CryptoWorkerClient();

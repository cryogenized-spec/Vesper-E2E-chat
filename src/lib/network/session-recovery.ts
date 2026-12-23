/**
 * Single-flight 401 session recovery strictly bound to the local deviceId.
 *
 * Guarantees:
 * - Concurrent 401 responses coalesce into a single ECDSA P-256 challenge-verify handshake.
 * - A renewed session token is rejected if its `deviceId` does not match the pinned local `deviceId`.
 * - Each caller retries at most once with the refreshed bearer token (no infinite retry loops).
 */

export type RelayAuthSession = {
  token: string;
  deviceId: string;
  fingerprintHex?: string;
  expiresAt: number;
};

export class SessionDeviceBindingError extends Error {
  readonly expectedDeviceId: string;
  readonly receivedDeviceId: string;

  constructor(expectedDeviceId: string, receivedDeviceId: string) {
    super(
      `Relay session renewal rejected: deviceId mismatch (expected ${expectedDeviceId}, got ${receivedDeviceId}).`
    );
    this.name = 'SessionDeviceBindingError';
    this.expectedDeviceId = expectedDeviceId;
    this.receivedDeviceId = receivedDeviceId;
  }
}

export class RelayHttpError extends Error {
  readonly status: number;
  readonly code: string | undefined;
  readonly retryAfterSec: number | undefined;

  constructor(status: number, message: string, options?: { code?: string; retryAfterSec?: number }) {
    super(message);
    this.name = 'RelayHttpError';
    this.status = status;
    this.code = options?.code;
    this.retryAfterSec = options?.retryAfterSec;
  }
}

export type AuthenticateDeviceFn = () => Promise<RelayAuthSession>;

export class SessionRecoveryManager {
  private readonly expectedDeviceId: string;
  private readonly authenticateFn: AuthenticateDeviceFn;
  private readonly skewMs: number;
  private session: RelayAuthSession | null = null;
  private inFlightRenewal: Promise<RelayAuthSession> | null = null;

  constructor(options: {
    expectedDeviceId: string;
    authenticateFn: AuthenticateDeviceFn;
    initialSession?: RelayAuthSession | null;
    skewMs?: number;
  }) {
    if (!options.expectedDeviceId || !options.expectedDeviceId.trim()) {
      throw new Error('SessionRecoveryManager requires a non-empty expectedDeviceId.');
    }
    this.expectedDeviceId = options.expectedDeviceId.trim();
    this.authenticateFn = options.authenticateFn;
    this.skewMs = options.skewMs ?? 15_000;

    if (options.initialSession) {
      this.assertDeviceBinding(options.initialSession);
      this.session = options.initialSession;
    }
  }

  get currentSession(): RelayAuthSession | null {
    return this.session;
  }

  clearSession(): void {
    this.session = null;
  }

  private assertDeviceBinding(candidate: RelayAuthSession): void {
    if (!candidate || typeof candidate.token !== 'string' || !candidate.token.trim()) {
      throw new Error('Relay authentication returned an empty session token.');
    }
    if (candidate.deviceId !== this.expectedDeviceId) {
      throw new SessionDeviceBindingError(this.expectedDeviceId, String(candidate.deviceId ?? ''));
    }
    if (typeof candidate.expiresAt !== 'number' || !Number.isFinite(candidate.expiresAt)) {
      throw new Error('Relay authentication returned an invalid session expiry.');
    }
  }

  /**
   * Returns a valid bearer session, initiating a single-flight renewal if missing or expiring soon.
   */
  async getValidSession(nowMs: number = Date.now()): Promise<RelayAuthSession> {
    if (this.session && this.session.expiresAt - this.skewMs > nowMs) {
      return this.session;
    }
    return this.singleFlightRenew(this.session?.token ?? null);
  }

  /**
   * Deduplicates concurrent renewal calls so only one challenge-response runs in flight.
   * If another caller already replaced `staleToken`, returns the fresh session immediately.
   */
  async singleFlightRenew(staleToken: string | null = null): Promise<RelayAuthSession> {
    if (
      staleToken !== null &&
      this.session !== null &&
      this.session.token !== staleToken &&
      this.session.expiresAt - this.skewMs > Date.now()
    ) {
      return this.session;
    }

    if (this.inFlightRenewal) {
      return this.inFlightRenewal;
    }

    const renewalPromise = (async () => {
      const fresh = await this.authenticateFn();
      this.assertDeviceBinding(fresh);
      this.session = fresh;
      return fresh;
    })();

    this.inFlightRenewal = renewalPromise;
    try {
      return await renewalPromise;
    } finally {
      if (this.inFlightRenewal === renewalPromise) {
        this.inFlightRenewal = null;
      }
    }
  }

  /**
   * Executes an authenticated operation with automatic single-flight 401 session recovery.
   */
  async executeWithRecovery<T>(
    operation: (session: RelayAuthSession) => Promise<T>
  ): Promise<T> {
    const activeSession = await this.getValidSession();
    try {
      return await operation(activeSession);
    } catch (err) {
      if (err instanceof RelayHttpError && err.status === 401) {
        const renewed = await this.singleFlightRenew(activeSession.token);
        return operation(renewed);
      }
      throw err;
    }
  }
}

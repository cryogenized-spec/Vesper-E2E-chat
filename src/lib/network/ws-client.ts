import type { TransportMode } from '../../types/vesper';
import type { RelayWireMessage, VesperRelayClient } from './relay-client';

export type WsReceiptEvent = {
  clientMessageId: string;
  receiptType: 'delivered' | 'read';
  senderDeviceId: string;
  at: number;
};

export type WsTypingEvent = {
  senderDeviceId: string;
  isTyping: boolean;
  at: number;
};

export type VesperWsCallbacks = {
  onModeChange?: (mode: TransportMode) => void;
  onMessages?: (messages: RelayWireMessage[], lastSeq: number) => void;
  onReceipt?: (receipt: WsReceiptEvent) => void;
  onTyping?: (typing: WsTypingEvent) => void;
  onError?: (error: Error) => void;
};

const WS_PING_INTERVAL_MS = 25_000;
const REST_POLL_INTERVAL_MS = 6_000;
const BASE_RECONNECT_MS = 1_000;
const MAX_RECONNECT_MS = 30_000;
const MAX_WS_FAILURES_BEFORE_POLL = 2;

export function buildWsUpgradeUrl(baseUrl: string, threadId: string, ticket: string, afterSeq: number): string {
  const parsed = new URL(baseUrl);
  parsed.protocol = parsed.protocol === 'https:' ? 'wss:' : 'ws:';
  parsed.pathname = '/v1/ws';
  parsed.search = new URLSearchParams({
    threadId,
    ticket,
    after: String(Math.max(0, Math.floor(afterSeq))),
  }).toString();
  return parsed.toString();
}

export function computeBackoffWithJitter(attempt: number, randomFn: () => number = Math.random): number {
  const exp = Math.min(MAX_RECONNECT_MS, BASE_RECONNECT_MS * Math.pow(2, Math.max(0, attempt)));
  const jitter = Math.floor(randomFn() * Math.min(1_000, exp * 0.35));
  return exp + jitter;
}

/**
 * Real-time thread transport over Cloudflare Durable Object WebSocket Hibernation API
 * with automatic exponential-backoff reconnect, sequence catch-up, and REST polling fallback.
 *
 * Security:
 * - Authenticates WebSocket upgrades ONLY via single-use ticket from `POST /v1/ws/ticket`.
 * - Never sends bearer tokens in WebSocket query strings.
 */
export class VesperWsClient {
  private readonly relayClient: VesperRelayClient;
  private readonly threadId: string;
  private readonly callbacks: VesperWsCallbacks;
  private readonly wsFactory: (url: string) => WebSocket;
  private lastSeq: number;
  private socket: WebSocket | null = null;
  private mode: TransportMode = 'polling';
  private closed = false;
  private reconnectAttempts = 0;
  private consecutiveWsFailures = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private onlineHandler: (() => void) | null = null;
  private offlineHandler: (() => void) | null = null;

  constructor(options: {
    relayClient: VesperRelayClient;
    threadId: string;
    initialLastSeq?: number;
    callbacks?: VesperWsCallbacks;
    wsFactory?: (url: string) => WebSocket;
  }) {
    this.relayClient = options.relayClient;
    this.threadId = options.threadId;
    this.lastSeq = Math.max(0, options.initialLastSeq ?? 0);
    this.callbacks = options.callbacks ?? {};
    this.wsFactory = options.wsFactory ?? ((url) => new WebSocket(url));
  }

  get currentMode(): TransportMode {
    return this.mode;
  }

  get currentSeq(): number {
    return this.lastSeq;
  }

  private setMode(next: TransportMode): void {
    if (this.mode === next) return;
    this.mode = next;
    this.callbacks.onModeChange?.(next);
  }

  start(): void {
    this.closed = false;

    if (typeof window !== 'undefined') {
      this.onlineHandler = () => {
        if (this.closed) return;
        this.reconnectAttempts = 0;
        void this.catchUpViaRest();
        void this.connectWebSocket();
      };
      this.offlineHandler = () => {
        if (this.closed) return;
        this.teardownSocket();
        this.stopPolling();
        this.setMode('offline');
      };
      window.addEventListener('online', this.onlineHandler);
      window.addEventListener('offline', this.offlineHandler);
    }

    if (typeof navigator !== 'undefined' && navigator.onLine === false) {
      this.setMode('offline');
      return;
    }

    void this.connectWebSocket();
  }

  stop(): void {
    this.closed = true;
    this.clearReconnectTimer();
    this.stopPolling();
    this.teardownSocket();

    if (typeof window !== 'undefined') {
      if (this.onlineHandler) {
        window.removeEventListener('online', this.onlineHandler);
        this.onlineHandler = null;
      }
      if (this.offlineHandler) {
        window.removeEventListener('offline', this.offlineHandler);
        this.offlineHandler = null;
      }
    }
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private stopPing(): void {
    if (this.pingTimer !== null) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
  }

  private stopPolling(): void {
    if (this.pollTimer !== null) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  private teardownSocket(): void {
    this.stopPing();
    if (this.socket) {
      try {
        this.socket.onopen = null;
        this.socket.onmessage = null;
        this.socket.onclose = null;
        this.socket.onerror = null;
        if (
          this.socket.readyState === WebSocket.OPEN ||
          this.socket.readyState === WebSocket.CONNECTING
        ) {
          this.socket.close(1000, 'client_disconnect');
        }
      } catch {
        // Ignore close errors
      }
      this.socket = null;
    }
  }

  private async connectWebSocket(): Promise<void> {
    if (this.closed) return;
    if (typeof navigator !== 'undefined' && navigator.onLine === false) {
      this.setMode('offline');
      return;
    }

    this.teardownSocket();

    try {
      const ticketData = await this.relayClient.issueWsTicket(this.threadId);
      if (this.closed) return;

      const wsUrl = buildWsUpgradeUrl(
        this.relayClient.baseUrl,
        this.threadId,
        ticketData.ticket,
        this.lastSeq
      );

      const ws = this.wsFactory(wsUrl);
      this.socket = ws;

      ws.onopen = () => {
        if (this.closed || this.socket !== ws) return;
        this.reconnectAttempts = 0;
        this.consecutiveWsFailures = 0;
        this.stopPolling();
        this.setMode('direct-ws');

        // Start lightweight ping heartbeat matched by DO auto-response
        this.stopPing();
        this.pingTimer = setInterval(() => {
          if (this.socket && this.socket.readyState === WebSocket.OPEN) {
            this.socket.send('ping');
          }
        }, WS_PING_INTERVAL_MS);
      };

      ws.onmessage = (event) => {
        if (this.closed) return;
        const raw = typeof event.data === 'string' ? event.data : '';
        if (!raw || raw === 'pong') return;

        try {
          const frame = JSON.parse(raw) as Record<string, unknown>;
          this.handleIncomingFrame(frame);
        } catch {
          // Ignore malformed frames safely
        }
      };

      ws.onerror = () => {
        // `onclose` handles recovery and fallback cleanly
      };

      ws.onclose = () => {
        if (this.socket === ws) {
          this.socket = null;
        }
        this.stopPing();
        if (this.closed) return;

        if (typeof navigator !== 'undefined' && navigator.onLine === false) {
          this.setMode('offline');
          return;
        }

        this.consecutiveWsFailures += 1;
        if (this.consecutiveWsFailures >= MAX_WS_FAILURES_BEFORE_POLL) {
          this.startPollingFallback();
        }
        this.scheduleReconnect();
      };
    } catch (err) {
      if (this.closed) return;
      this.callbacks.onError?.(err instanceof Error ? err : new Error('WebSocket connect failed.'));
      if (typeof navigator !== 'undefined' && navigator.onLine === false) {
        this.setMode('offline');
        return;
      }
      this.consecutiveWsFailures += 1;
      if (this.consecutiveWsFailures >= MAX_WS_FAILURES_BEFORE_POLL) {
        this.startPollingFallback();
      }
      this.scheduleReconnect();
    }
  }

  private handleIncomingFrame(frame: Record<string, unknown>): void {
    const type = frame.type;
    if (type === 'connected' || type === 'ready' || type === 'catchup') {
      const list = Array.isArray(frame.missed)
        ? (frame.missed as RelayWireMessage[])
        : Array.isArray(frame.messages)
          ? (frame.messages as RelayWireMessage[])
          : [];
      const reportedLastSeq =
        typeof frame.latestSeq === 'number'
          ? frame.latestSeq
          : typeof frame.lastSeq === 'number'
            ? frame.lastSeq
            : this.lastSeq;
      if (list.length > 0) {
        for (const msg of list) {
          if (typeof msg.seq === 'number' && msg.seq > this.lastSeq) {
            this.lastSeq = msg.seq;
          }
        }
        this.callbacks.onMessages?.(list, Math.max(this.lastSeq, reportedLastSeq));
      } else if (reportedLastSeq > this.lastSeq) {
        this.lastSeq = reportedLastSeq;
      }
      return;
    }

    if (type === 'message') {
      const rawMsg =
        frame.message && typeof frame.message === 'object'
          ? (frame.message as RelayWireMessage)
          : typeof frame.cipherEnvelope === 'string' && typeof frame.clientMessageId === 'string'
            ? ({
                seq: Number(frame.seq ?? 0),
                clientMessageId: frame.clientMessageId,
                senderDeviceId: String(frame.senderDeviceId ?? ''),
                cipherEnvelope: frame.cipherEnvelope,
                createdAt: Number(frame.createdAt ?? Date.now()),
              } as RelayWireMessage)
            : null;
      if (!rawMsg) return;
      if (typeof rawMsg.seq === 'number' && rawMsg.seq > this.lastSeq) {
        this.lastSeq = rawMsg.seq;
      }
      this.callbacks.onMessages?.([rawMsg], this.lastSeq);
      return;
    }

    if (type === 'receipt') {
      const receiptType = frame.kind ?? frame.receiptType;
      const senderDeviceId = frame.fromDeviceId ?? frame.senderDeviceId;
      const clientMessageId =
        typeof frame.clientMessageId === 'string'
          ? frame.clientMessageId
          : typeof frame.seq === 'number'
            ? String(frame.seq)
            : '';
      if (
        clientMessageId &&
        (receiptType === 'delivered' || receiptType === 'read') &&
        typeof senderDeviceId === 'string'
      ) {
        this.callbacks.onReceipt?.({
          clientMessageId,
          receiptType,
          senderDeviceId,
          at: typeof frame.ts === 'number' ? frame.ts : typeof frame.at === 'number' ? frame.at : Date.now(),
        });
      }
      return;
    }

    if (type === 'typing') {
      const senderDeviceId = frame.fromDeviceId ?? frame.senderDeviceId;
      const isTyping = typeof frame.active === 'boolean' ? frame.active : Boolean(frame.isTyping);
      if (typeof senderDeviceId === 'string') {
        this.callbacks.onTyping?.({
          senderDeviceId,
          isTyping,
          at: typeof frame.ts === 'number' ? frame.ts : typeof frame.at === 'number' ? frame.at : Date.now(),
        });
      }
    }
  }

  private startPollingFallback(): void {
    this.setMode('polling');
    if (this.pollTimer !== null) return;
    void this.catchUpViaRest();
    this.pollTimer = setInterval(() => {
      if (this.closed) return;
      if (typeof navigator !== 'undefined' && navigator.onLine === false) {
        this.stopPolling();
        this.setMode('offline');
        return;
      }
      void this.catchUpViaRest();
    }, REST_POLL_INTERVAL_MS);
  }

  private scheduleReconnect(): void {
    this.clearReconnectTimer();
    const delayMs = computeBackoffWithJitter(this.reconnectAttempts);
    this.reconnectAttempts += 1;
    this.reconnectTimer = setTimeout(() => {
      if (this.closed) return;
      void this.catchUpViaRest();
      void this.connectWebSocket();
    }, delayMs);
  }

  /**
   * Pull any missed encrypted messages since `lastSeq` via authenticated REST catch-up.
   */
  async catchUpViaRest(): Promise<void> {
    if (this.closed) return;
    if (typeof navigator !== 'undefined' && navigator.onLine === false) {
      this.setMode('offline');
      return;
    }
    try {
      const result = await this.relayClient.getMessages(this.threadId, this.lastSeq);
      if (result.messages.length > 0) {
        for (const msg of result.messages) {
          if (msg.seq > this.lastSeq) {
            this.lastSeq = msg.seq;
          }
        }
        this.callbacks.onMessages?.(result.messages, Math.max(this.lastSeq, result.lastSeq));
      } else if (result.lastSeq > this.lastSeq) {
        this.lastSeq = result.lastSeq;
      }
    } catch (err) {
      this.callbacks.onError?.(err instanceof Error ? err : new Error('REST catch-up failed.'));
    }
  }

  sendReceipt(clientMessageId: string, receiptType: 'delivered' | 'read', seq?: number): void {
    if (!this.socket || this.socket.readyState !== WebSocket.OPEN) return;
    this.socket.send(
      JSON.stringify({
        type: 'receipt',
        clientMessageId,
        ...(typeof seq === 'number' ? { seq } : {}),
        kind: receiptType,
      })
    );
  }

  sendTyping(isTyping: boolean, typingIndicatorsEnabled: boolean): void {
    if (!typingIndicatorsEnabled) return;
    if (!this.socket || this.socket.readyState !== WebSocket.OPEN) return;
    this.socket.send(
      JSON.stringify({
        type: 'typing',
        active: Boolean(isTyping),
      })
    );
  }
}

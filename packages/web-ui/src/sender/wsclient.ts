/**
 * Sender room WebSocket client (Sender ТЗ §5): JSON frames over the
 * DO socket, exponential-backoff reconnect with seq catch-up.
 *
 * Reconnect contract: on `close` the client retries after 1→8 s and
 * re-sends `hello` with `after = lastSeq`; the DO replays the retained
 * history, the client dedupes by seq.
 */
import {
  b64uEncode,
  joinMessagePayload,
  type SenderClientMessage,
  type SenderEnvelope,
  type SenderServerMessage,
} from '@t2em/protocol';
import type { DeviceIdentity } from './identity.js';

/** Local literal regex — CodeQL barrier before WebSocket URL construction. */
const ROOM_CODE_RE = /^[0-9A-HJKMNP-TV-Z]{6}$/;

export interface RoomHandlers {
  onWelcome(msg: Extract<SenderServerMessage, { type: 'welcome' }>): void;
  onHistory(msg: Extract<SenderServerMessage, { type: 'history' }>): void;
  onMemberJoined(msg: Extract<SenderServerMessage, { type: 'member_joined' }>): void;
  onMemberLeft(msg: Extract<SenderServerMessage, { type: 'member_left' }>): void;
  onMemberUpdated(msg: Extract<SenderServerMessage, { type: 'member_updated' }>): void;
  onPaste(msg: Extract<SenderServerMessage, { type: 'paste' }>): void;
  onRewrap(msg: Extract<SenderServerMessage, { type: 'rewrap' }>): void;
  onRewrapReq(msg: Extract<SenderServerMessage, { type: 'rewrap_req' }>): void;
  onError(code: string, message: string): void;
  onStatus(status: 'connecting' | 'online' | 'reconnecting'): void;
}

const BACKOFF_MS = [1000, 2000, 4000, 8000];

/** Liveness probe interval (see `ping` in @t2em/protocol). */
const PING_INTERVAL_MS = 45_000;
/** No inbound frame for this long ⇒ the socket is silently dead. */
const STALE_MS = 100_000;
/** Watchdog granularity. */
const WATCHDOG_TICK_MS = 5_000;
/** Stricter staleness check when the page returns from the background. */
const VISIBLE_STALE_MS = 20_000;

export class RoomClient {
  #code: string;
  #identity: DeviceIdentity;
  #handlers: RoomHandlers;
  #ws: WebSocket | null = null;
  #stopped = false;
  #retries = 0;
  #lastSeq = 0;
  #timer: ReturnType<typeof setTimeout> | null = null;
  #lastFrameAt = 0;
  #pingTimer: ReturnType<typeof setInterval> | null = null;
  #watchdogTimer: ReturnType<typeof setInterval> | null = null;

  constructor(code: string, identity: DeviceIdentity, handlers: RoomHandlers) {
    this.#code = code;
    this.#identity = identity;
    this.#handlers = handlers;
    // Backgrounded mobile pages suspend sockets without a `close`
    // event — the moment the page is visible again, a stale socket is
    // dropped so the backoff reconnect + seq catch-up runs immediately.
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', () => {
        if (document.visibilityState !== 'visible') return;
        if (this.connected && Date.now() - this.#lastFrameAt > VISIBLE_STALE_MS) this.#ws?.close();
      });
    }
  }

  /** Highest seq acknowledged by this client (for reconnect catch-up). */
  setLastSeq(seq: number): void {
    if (seq > this.#lastSeq) this.#lastSeq = seq;
  }

  get connected(): boolean {
    return this.#ws !== null && this.#ws.readyState === WebSocket.OPEN;
  }

  start(): void {
    this.#stopped = false;
    this.#connect();
  }

  stop(): void {
    this.#stopped = true;
    if (this.#timer !== null) clearTimeout(this.#timer);
    this.#stopTimers();
    this.#ws?.close();
  }

  sendPaste(envelope: SenderEnvelope): void {
    this.#send({ type: 'paste', envelope });
  }

  sendRewrap(seq: number, to: string, iv: string, ct: string): void {
    this.#send({ type: 'rewrap', seq, to, iv, ct });
  }

  /** Ask present members to re-wrap locked seqs for me (late catch-up). */
  sendRewrapReq(seqs: number[]): void {
    this.#send({ type: 'rewrap_req', seqs });
  }

  /** Update this device's display name room-wide. */
  sendRename(name: string): void {
    this.#send({ type: 'rename', name });
  }

  #send(msg: SenderClientMessage): void {
    if (this.connected) this.#ws!.send(JSON.stringify(msg));
  }

  #stopTimers(): void {
    if (this.#pingTimer !== null) {
      clearInterval(this.#pingTimer);
      this.#pingTimer = null;
    }
    if (this.#watchdogTimer !== null) {
      clearInterval(this.#watchdogTimer);
      this.#watchdogTimer = null;
    }
  }

  /** Periodic probe + stale-socket watchdog (runs while connected). */
  #startTimers(): void {
    this.#stopTimers();
    this.#pingTimer = setInterval(() => {
      this.#send({ type: 'ping' });
    }, PING_INTERVAL_MS);
    this.#watchdogTimer = setInterval(() => {
      if (this.connected && Date.now() - this.#lastFrameAt > STALE_MS) {
        // Half-dead socket (no close event from the network): force the
        // onclose path so the backoff reconnect with seq catch-up runs.
        this.#ws?.close();
      }
    }, WATCHDOG_TICK_MS);
  }

  #connect(): void {
    if (this.#stopped) return;
    if (!ROOM_CODE_RE.test(this.#code)) return;
    this.#handlers.onStatus(this.#retries === 0 ? 'connecting' : 'reconnecting');
    const url = new URL('/sender/ws', location.origin);
    url.searchParams.set('room', this.#code);
    url.protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(url);
    this.#ws = ws;

    ws.onopen = () => {
      this.#lastFrameAt = Date.now();
      this.#startTimers();
      void this.#hello();
    };

    ws.onmessage = (ev) => {
      this.#lastFrameAt = Date.now();
      let msg: SenderServerMessage;
      try {
        msg = JSON.parse(String(ev.data)) as SenderServerMessage;
      } catch {
        return;
      }
      switch (msg.type) {
        case 'welcome':
          this.#retries = 0;
          this.#handlers.onWelcome(msg);
          break;
        case 'history':
          this.#handlers.onHistory(msg);
          break;
        case 'member_joined':
          this.#handlers.onMemberJoined(msg);
          break;
        case 'member_left':
          this.#handlers.onMemberLeft(msg);
          break;
        case 'member_updated':
          this.#handlers.onMemberUpdated(msg);
          break;
        case 'pong':
          break; // liveness only — #lastFrameAt already updated
        case 'paste':
          this.setLastSeq(msg.seq);
          this.#handlers.onPaste(msg);
          break;
        case 'rewrap':
          this.#handlers.onRewrap(msg);
          break;
        case 'rewrap_req':
          this.#handlers.onRewrapReq(msg);
          break;
        case 'error':
          this.#handlers.onError(msg.code, msg.message ?? msg.code);
          break;
        default:
          break;
      }
    };

    ws.onclose = () => {
      this.#ws = null;
      this.#stopTimers();
      if (this.#stopped) return;
      const delay = BACKOFF_MS[Math.min(this.#retries, BACKOFF_MS.length - 1)];
      this.#retries += 1;
      this.#handlers.onStatus('reconnecting');
      this.#timer = setTimeout(() => this.#connect(), delay);
    };

    ws.onerror = () => {
      // onclose follows; nothing to do here.
    };
  }

  async #hello(): Promise<void> {
    const ts = Date.now();
    const sig = await this.#identity.handle.sign(joinMessagePayload(this.#code, this.#identity.deviceId, ts));
    this.#send({
      type: 'hello',
      deviceId: this.#identity.deviceId,
      pubkey: this.#identity.pubkey,
      name: this.#identity.name,
      ts,
      sig: b64uEncode(sig),
    });
  }
}

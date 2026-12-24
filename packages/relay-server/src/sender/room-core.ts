/**
 * Sender room state machine — pure, runtime-agnostic core (Sender ТЗ
 * §5). Deliberately free of any Workers-only API so vitest can drive
 * the full join/leave/paste/expiry logic; the Durable Object
 * (`./do.js`) is a thin persistence + WebSocket wrapper around it.
 */
import {
  SENDER_GRACE_MS,
  SENDER_MAX_HISTORY,
  SENDER_MAX_LIFETIME_MS,
  SENDER_MAX_MEMBERS,
  roomFingerprint,
  type SenderEnvelope,
} from '@t2em/protocol';

export interface SenderMemberRecord {
  deviceId: string;
  pubkey: string;
  name: string;
  joinedAt: number;
}

export interface SenderHistoryRecord {
  seq: number;
  senderId: string;
  ts: number;
  envelope: SenderEnvelope;
}

export type SenderRoomErrorCode =
  | 'ROOM_NOT_FOUND'
  | 'ROOM_FULL'
  | 'ROOM_EXPIRED'
  | 'BAD_SIG'
  | 'MALFORMED'
  | 'PAYLOAD_TOO_LARGE';

export type RoomExpiry = 'none' | 'grace' | 'hard';

export type JoinResult = { ok: true; replaced: boolean } | { ok: false; code: SenderRoomErrorCode };

/** Injectable clock — tests pin time explicitly. */
export type NowFn = () => number;

export class SenderRoomCore {
  createdAt: number | null = null;
  lastLeaveAt: number | null = null;
  readonly members = new Map<string, SenderMemberRecord>();
  readonly history: SenderHistoryRecord[] = [];
  lastSeq = 0;

  #now: NowFn;

  constructor(now: NowFn = Date.now) {
    this.#now = now;
  }

  now(): number {
    return this.#now();
  }

  /** True once the room was explicitly created (via /sender/api/create). */
  exists(): boolean {
    return this.createdAt !== null;
  }

  create(): void {
    if (this.createdAt === null) this.createdAt = this.#now();
    this.lastLeaveAt = null;
  }

  /**
   * Stage-2 revival: recreate a wiped room from the durable registry
   * (membership was pre-verified by the caller). Fresh lifetime clock,
   * empty history (clients hydrate from their local archives), but seq
   * CONTINUES after the previous incarnation so clients never confuse
   * new entries with archived ones.
   */
  revive(lastSeq: number): void {
    this.createdAt = this.#now();
    this.lastLeaveAt = null;
    this.members.clear();
    this.history.length = 0;
    this.lastSeq = Math.max(0, Math.floor(lastSeq));
  }

  /**
   * Membership join. A duplicate deviceId (same device reconnecting,
   * e.g. two tabs) replaces the previous entry — callers evict its old
   * socket. Revives a room inside the grace window.
   */
  join(member: SenderMemberRecord): JoinResult {
    if (this.createdAt === null) return { ok: false, code: 'ROOM_NOT_FOUND' };
    const expiry = this.expiry();
    if (expiry !== 'none') return { ok: false, code: 'ROOM_EXPIRED' };
    const replaced = this.members.has(member.deviceId);
    if (!replaced && this.members.size >= SENDER_MAX_MEMBERS) return { ok: false, code: 'ROOM_FULL' };
    this.members.set(member.deviceId, { ...member });
    this.lastLeaveAt = null;
    return { ok: true, replaced };
  }

  /** Remove a member. Returns true when the device was present. */
  leave(deviceId: string): boolean {
    if (!this.members.delete(deviceId)) return false;
    if (this.members.size === 0) this.lastLeaveAt = this.#now();
    return true;
  }

  /**
   * Room expiry state: `grace` = empty beyond the grace window
   * (joinable state decayed), `hard` = 7-day lifetime cap exceeded —
   * the relay wipes the room either way. Afterwards the durable
   * registry lets a signed member revive the same code.
   */
  expiry(): RoomExpiry {
    if (this.createdAt === null) return 'grace'; // never created → nothing to keep
    const now = this.#now();
    if (now >= this.createdAt + SENDER_MAX_LIFETIME_MS) return 'hard';
    if (this.members.size === 0 && this.lastLeaveAt !== null && now >= this.lastLeaveAt + SENDER_GRACE_MS) {
      return 'grace';
    }
    return 'none';
  }

  /** Store a validated paste; enforces the FIFO history cap. */
  addPaste(envelope: SenderEnvelope): number {
    const seq = ++this.lastSeq;
    this.history.push({ seq, senderId: envelope.senderId, ts: this.#now(), envelope });
    if (this.history.length > SENDER_MAX_HISTORY) this.history.splice(0, this.history.length - SENDER_MAX_HISTORY);
    return seq;
  }

  /** History entries with `seq > after` (or all when `after` omitted). */
  historyAfter(after?: number): SenderHistoryRecord[] {
    if (after === undefined) return [...this.history];
    return this.history.filter((h) => h.seq > after);
  }

  /** SAS over the current membership set (Sender ТЗ §4). */
  fingerprint(): Promise<string> {
    return roomFingerprint([...this.members.keys()]);
  }

  /** Drop all state — expiry wipe (alarm) or room reset. */
  wipe(): void {
    this.createdAt = null;
    this.lastLeaveAt = null;
    this.members.clear();
    this.history.length = 0;
    this.lastSeq = 0;
  }
}

/** Defensive display-name sanitizer (server-side cap, no trust). */
export function sanitizeName(raw: unknown): string {
  if (typeof raw !== 'string') return 'Device';
  // Filter control characters without a regex (no-control-regex lint).
  const cleaned = [...raw]
    .filter((ch) => {
      const c = ch.charCodeAt(0);
      return c > 31 && c !== 127;
    })
    .join('')
    .trim()
    .slice(0, 32);
  return cleaned.length > 0 ? cleaned : 'Device';
}

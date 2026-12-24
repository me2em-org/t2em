/**
 * Sender room registry — pure, runtime-agnostic core (stage-2 room
 * persistence, see sender-backlog.md §1 discussion). Deliberately free
 * of any Workers-only API so vitest can drive the full claim / death /
 * revive logic; the Durable Object (`./registry-do.js`) is a thin
 * SQLite wrapper around it.
 *
 * Why a registry exists: room codes must survive the room's own TTL
 * wipe, but they are PUBLIC routing metadata — anyone who knows a dead
 * code must NOT be able to recreate the room and wait for the owner's
 * devices to reconnect (squatting = metadata leak). The registry keeps
 * the device ids that ever joined; only a hello from one of them
 * (signature-verified in the room DO before this check) revives the
 * code. The founder is claimed by the first member that joins after
 * /sender/api/create, so codes never claimed stay deletable garbage.
 *
 * The registry stores NO plaintext and no keys — device ids ARE
 * base64url public keys (they are published in every hello anyway).
 */
import { isB64uOfLength } from '@t2em/protocol';

/** Injectable clock — tests pin time explicitly. */
export type NowFn = () => number;

export interface RegistryEntry {
  /** First device that joined; null until then. */
  founder: string | null;
  /** Device ids that ever joined (deviceId IS the base64url pubkey). */
  members: string[];
  /** Highest seq the room reached in its last incarnation. */
  lastSeq: number;
  /** When the room's alarm wiped it (null = alive or never joined). */
  diedAt: number | null;
  createdAt: number;
}

export type ReviveResult = { ok: true; lastSeq: number } | { ok: false };

export class SenderRegistryCore {
  #entry: RegistryEntry | null = null;
  #now: NowFn;

  constructor(now: NowFn = Date.now) {
    this.#now = now;
  }

  now(): number {
    return this.#now();
  }

  entry(): Readonly<RegistryEntry> | null {
    return this.#entry ? { ...this.#entry, members: [...this.#entry.members] } : null;
  }

  /** Allocate the registry entry (from /sender/api/create). Idempotent. */
  init(): void {
    if (this.#entry === null) {
      this.#entry = { founder: null, members: [], lastSeq: 0, diedAt: null, createdAt: this.#now() };
    }
  }

  /** DO rehydration: restore a persisted entry verbatim. */
  restore(entry: RegistryEntry): void {
    this.#entry = {
      founder: typeof entry.founder === 'string' ? entry.founder : null,
      members: Array.isArray(entry.members) ? entry.members.filter((m) => isB64uOfLength(m, 32)) : [],
      lastSeq: Number.isSafeInteger(entry.lastSeq) && entry.lastSeq > 0 ? entry.lastSeq : 0,
      diedAt: typeof entry.diedAt === 'number' ? entry.diedAt : null,
      createdAt: typeof entry.createdAt === 'number' ? entry.createdAt : this.#now(),
    };
  }

  /** True when the entry exists at all. */
  exists(): boolean {
    return this.#entry !== null;
  }

  /**
   * Record a successful join. The first joiner claims founder ship.
   * Never creates the entry — unallocated codes must not become
   * claimable by whoever connects first (anti-squatting).
   */
  addMember(deviceId: string): boolean {
    if (this.#entry === null || !isB64uOfLength(deviceId, 32)) return false;
    if (!this.#entry.members.includes(deviceId)) this.#entry.members.push(deviceId);
    if (this.#entry.founder === null) this.#entry.founder = deviceId;
    return true;
  }

  /** The room's alarm wiped it: freeze seq, start the revive window. */
  recordDeath(lastSeq: number): void {
    if (this.#entry === null) return;
    this.#entry.lastSeq = Math.max(0, Math.floor(lastSeq));
    this.#entry.diedAt = this.#now();
  }

  /**
   * Bring the same code back. ONLY a device that joined the room
   * before (registry-checked membership; the hello signature was
   * verified by the room DO) may revive it — a stranger with the code
   * alone cannot.
   */
  revive(deviceId: string): ReviveResult {
    if (this.#entry === null || !this.#entry.members.includes(deviceId)) return { ok: false };
    this.#entry.diedAt = null;
    return { ok: true, lastSeq: this.#entry.lastSeq };
  }

  /**
   * True once the revive window (lifetime of the registry entry after
   * the room died, or after allocation when never claimed) is over —
   * the DO alarm deletes the entry then and the code is fully dead.
   */
  expired(): boolean {
    if (this.#entry === null) return false;
    const since =
      this.#entry.diedAt ?? (this.#entry.founder === null ? this.#entry.createdAt : null);
    if (since === null) return false; // claimed, still alive — no clock
    return this.#now() >= since + REGISTRY_LIFETIME_MS;
  }
}

/**
 * How long a dead room keeps its code revivable (and how long an
 * unclaimed allocation lingers before cleanup), ms: 7 days.
 */
export const REGISTRY_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000;

/**
 * SenderRegistry — Durable Object holding the durable room registry
 * (stage-2 room persistence). One instance per room code
 * (`idFromName(code)` in the SENDER_REGISTRY namespace — a separate
 * namespace from SENDER_ROOM, so the room's TTL wipe never touches
 * this state). SQLite-backed, single JSON row.
 *
 * Contract with SenderRoomDO (all calls are worker→DO loopback POSTs
 * on `https://registry.internal/<op>?room=<code>`):
 *   POST /init    {}                        → { ok: true }   (create-only)
 *   POST /member  { deviceId }              → { ok: true }   (never creates)
 *   POST /revive  { deviceId }              → { ok, lastSeq } (members only)
 *   POST /death   { lastSeq }               → { ok: true }   (from the room alarm)
 *
 * Anti-squatting: /revive accepts only device ids that ever joined
 * (the room DO verifies the hello Ed25519 signature BEFORE calling).
 * The alarm deletes the entry when the revive window is over (room
 * death + REGISTRY_LIFETIME_MS) or when an allocation was never
 * claimed — the code becomes fully dead then.
 */
import { isRoomCode } from '@t2em/protocol';
import { REGISTRY_LIFETIME_MS, SenderRegistryCore } from './registry-core.js';

interface RegistryBody {
  deviceId?: unknown;
  lastSeq?: unknown;
}

export class SenderRegistryDO {
  #state: DurableObjectState;
  #core = new SenderRegistryCore();
  #ready: Promise<void> | null = null;

  constructor(state: DurableObjectState, _env: Record<string, unknown>) {
    this.#state = state;
  }

  /** Lazy one-shot state load (DO wakes cold after hibernation). */
  #ensureInit(): Promise<void> {
    if (!this.#ready) {
      this.#ready = this.#load().catch((err) => {
        this.#ready = null;
        throw err;
      });
    }
    return this.#ready;
  }

  async #load(): Promise<void> {
    this.#state.storage.sql.exec(
      `CREATE TABLE IF NOT EXISTS registry (k TEXT PRIMARY KEY, v TEXT NOT NULL);`,
    );
    for (const row of this.#state.storage.sql.exec<{ v: string }>(`SELECT v FROM registry WHERE k = 'main'`)) {
      try {
        const parsed = JSON.parse(row.v) as Parameters<SenderRegistryCore['restore']>[0];
        this.#core.restore(parsed);
      } catch {
        // A corrupt persisted row must not brick the registry — start empty.
      }
    }
  }

  #persist(): void {
    const entry = this.#core.entry();
    const sql = this.#state.storage.sql;
    if (entry === null) {
      sql.exec(`DELETE FROM registry WHERE k = 'main'`);
      return;
    }
    sql.exec(
      `INSERT INTO registry (k, v) VALUES ('main', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`,
      JSON.stringify(entry),
    );
  }

  async #alarmAt(at: number): Promise<void> {
    const existing = await this.#state.storage.getAlarm();
    if (existing === null || existing > at) await this.#state.storage.setAlarm(at);
  }

  async fetch(request: Request): Promise<Response> {
    await this.#ensureInit();
    const url = new URL(request.url);
    if (!isRoomCode(url.searchParams.get('room') ?? '')) {
      return Response.json({ ok: false, error: 'MALFORMED' }, { status: 400 });
    }
    if (request.method !== 'POST') {
      return Response.json({ ok: false, error: 'MALFORMED' }, { status: 405 });
    }

    let body: RegistryBody;
    try {
      body = (await request.json()) as RegistryBody;
    } catch {
      body = {};
    }
    const deviceId = typeof body.deviceId === 'string' ? body.deviceId : '';
    const lastSeq = typeof body.lastSeq === 'number' && Number.isInteger(body.lastSeq) ? body.lastSeq : 0;

    switch (url.pathname) {
      case '/init': {
        this.#core.init();
        this.#persist();
        // Unclaimed allocations die after the revive window (cleanup).
        await this.#alarmAt(this.#core.now() + REGISTRY_LIFETIME_MS);
        return Response.json({ ok: true });
      }
      case '/member': {
        if (!this.#core.addMember(deviceId)) {
          return Response.json({ ok: false, error: 'ROOM_NOT_FOUND' }, { status: 404 });
        }
        this.#persist();
        await this.#state.storage.deleteAlarm(); // claimed → lives until death
        return Response.json({ ok: true });
      }
      case '/revive': {
        const res = this.#core.revive(deviceId);
        if (!res.ok) return Response.json({ ok: false, error: 'ROOM_NOT_FOUND' }, { status: 403 });
        this.#persist();
        await this.#state.storage.deleteAlarm(); // revived → alive again
        return Response.json({ ok: true, lastSeq: res.lastSeq });
      }
      case '/death': {
        this.#core.recordDeath(lastSeq);
        this.#persist();
        await this.#alarmAt(this.#core.now() + REGISTRY_LIFETIME_MS);
        return Response.json({ ok: true });
      }
      default:
        return Response.json({ ok: false, error: 'MALFORMED' }, { status: 404 });
    }
  }

  async alarm(): Promise<void> {
    try {
      await this.#ensureInit();
    } catch {
      return;
    }
    if (this.#core.expired()) {
      // Revive window over (or unclaimed allocation): the code is dead.
      this.#core = new SenderRegistryCore();
      this.#persist();
      return;
    }
    // Defensive re-arm: an entry that is claimed-and-alive must not sit
    // on a stale alarm (e.g. /member raced a pending alarm).
    const entry = this.#core.entry();
    if (entry && entry.founder !== null && entry.diedAt === null) {
      await this.#state.storage.deleteAlarm();
    }
  }
}
